//! Build DER-encoded OCSP requests suitable for HTTP POST to a responder.
//!
//! RFC 6960 §4.1.1 specifies the `OCSPRequest` ASN.1 structure; §A.1
//! specifies the HTTP transport (`POST` with `Content-Type:
//! application/ocsp-request`). [`build_ocsp_request`] produces both.

use der::Encode;
use der::asn1::{Null, OctetString};
use der::oid::AssociatedOid;
use pkix_path::TrustAnchor;
use sha1::Digest;
use x509_cert::Certificate;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::AlgorithmIdentifierOwned;
use x509_ocsp::{CertId, Request, builder::OcspRequestBuilder};

/// Hash algorithm used in the `CertID.hashAlgorithm` field of an OCSP
/// request (RFC 6960 §4.1.1).
///
/// RFC 6960 §4.3 designates SHA-1 as the MUST-implement algorithm; nearly
/// all responders accept SHA-256 in practice. Other hashes (SHA-384,
/// SHA-512) are deployed too but are not yet exposed here — extending
/// the enum is a non-breaking change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OcspHashAlg {
    /// SHA-1 (RFC 3174). MUST-implement per RFC 6960 §4.3.
    Sha1,
    /// SHA-256 (FIPS 180-4). Widely supported in modern responders.
    Sha256,
}

/// DER bytes of an OCSP request, the matching `Content-Type` header for an
/// HTTP POST per RFC 6960 §A.1, and the `CertID` fields that identify the
/// certificate being asked about.
///
/// The `CertID` fields are carried alongside the body because the builder
/// has just computed them. A consumer that needs to identify the request
/// — to key a cache, or to correlate a response — must otherwise re-decode
/// the body it was just handed, which both duplicates the work and
/// introduces a failure path for bytes this crate itself produced.
#[derive(Debug, Clone)]
pub struct OcspRequestBytes {
    /// DER-encoded `OCSPRequest`. Suitable as the body of an HTTP POST.
    pub body: Vec<u8>,
    /// Always `"application/ocsp-request"` (RFC 6960 §A.1).
    pub content_type: &'static str,
    /// `CertID.serialNumber` of the single `Request` in `body`, as the DER
    /// `INTEGER` content bytes.
    pub cert_serial: Vec<u8>,
    /// `CertID.issuerKeyHash` of the single `Request` in `body` — the
    /// issuer `subjectPublicKey` BIT STRING value hashed under the
    /// [`OcspHashAlg`] this request was built with.
    pub issuer_key_hash: Vec<u8>,
}

/// Errors returned by [`build_ocsp_request`].
#[derive(Debug)]
#[non_exhaustive]
pub enum BuildError {
    /// DER encoding of the request or its inputs failed.
    ///
    /// In practice this means the issuer certificate's
    /// `subject` distinguished name or `subjectPublicKeyInfo` failed to
    /// re-encode for hashing — both are pulled out of an already-parsed
    /// `Certificate`, so the failure mode is rare and indicates a
    /// structurally broken input.
    Asn1(der::Error),
}

impl core::fmt::Display for BuildError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Asn1(e) => write!(f, "OCSP request encoding error: {e}"),
        }
    }
}

impl std::error::Error for BuildError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Asn1(e) => Some(e),
        }
    }
}

impl From<der::Error> for BuildError {
    fn from(e: der::Error) -> Self {
        Self::Asn1(e)
    }
}

/// Build an OCSP request DER body and matching HTTP `Content-Type`.
///
/// Produces a single-`Request` `OCSPRequest` whose `CertID` is computed
/// from `(issuer.subject, issuer.spki, cert.serial)` per RFC 6960 §4.1.1.
/// # No nonce
///
/// No nonce extension is added, so a response to this request is bound to
/// nothing and may be a replay of an earlier one — see `OcspChecker`'s
/// "Limitations", which records what does and does not bound that.
///
/// When one is added, the sizes come from [RFC 9654][rfc9654] §2.1 and not
/// from RFC 8954, which it obsoletes:
///
/// ```text
/// Nonce ::= OCTET STRING(SIZE(1..128))
/// ```
///
/// RFC 8954 capped it at 32 octets. RFC 9654 raised the ceiling to 128
/// because some environments generate longer values, and adds a floor for
/// whoever builds the request: "An OCSP requester that implements the
/// extension in this document MUST use a minimum length of 32 octets for
/// Nonce in the Nonce extension." A responder need only accept 16 to 32
/// octets, and MAY answer without a nonce outside that range, so 32 is
/// both the requester's minimum and the largest value every conforming
/// responder must handle.
///
/// The value "MUST be generated using a cryptographically strong
/// pseudorandom number generator", which is a dependency this crate does
/// not currently have.
///
/// [rfc9654]: https://www.rfc-editor.org/rfc/rfc9654#section-2.1
///
/// # Hashing
///
/// `hash_alg` controls the `CertID.hashAlgorithm`:
///
/// - [`OcspHashAlg::Sha1`] uses OID `1.3.14.3.2.26`.
/// - [`OcspHashAlg::Sha256`] uses OID `2.16.840.1.101.3.4.2.1`.
///
/// `AlgorithmIdentifier.parameters` is `NULL` in both cases, matching
/// `openssl ocsp -reqout`'s output (verified by the unit tests).
///
/// # Errors
///
/// Returns [`BuildError::Asn1`] if re-encoding the issuer's
/// `subject` DN or `subjectPublicKeyInfo` for hashing fails, or if the
/// resulting `OCSPRequest` cannot be DER-encoded. Both failure modes
/// require a structurally broken input cert.
pub fn build_ocsp_request(
    cert: &Certificate,
    issuer: &Certificate,
    hash_alg: OcspHashAlg,
) -> Result<OcspRequestBytes, BuildError> {
    // Same CertID derivation as x509-ocsp's `Request::from_cert::<D>`:
    // hash the issuer's DN and SPKI bits with D, take the serial from cert.
    let issuer_tbs = issuer.tbs_certificate();
    build_for_issuer_identity(
        cert,
        issuer_tbs.subject(),
        issuer_tbs
            .subject_public_key_info()
            .subject_public_key
            .raw_bytes(),
        hash_alg,
    )
}

/// Build an OCSP request for `cert` issued directly by a trust anchor.
///
/// Identical to [`build_ocsp_request`] except that the `CertID`'s
/// `issuerNameHash` / `issuerKeyHash` are computed from `anchor.subject`
/// and `anchor.subject_public_key_info` (RFC 6960 §4.1.1), because a
/// [`TrustAnchor`] has no issuer `Certificate`. Used by the HTTP OCSP
/// fetchers' `check_revocation_against_anchor`.
///
/// # Errors
///
/// Returns [`BuildError::Asn1`] if the anchor's subject DN cannot be
/// re-encoded for hashing or the request cannot be DER-encoded.
pub fn build_ocsp_request_for_anchor(
    cert: &Certificate,
    anchor: &TrustAnchor,
    hash_alg: OcspHashAlg,
) -> Result<OcspRequestBytes, BuildError> {
    build_for_issuer_identity(
        cert,
        &anchor.subject,
        anchor
            .subject_public_key_info
            .subject_public_key
            .raw_bytes(),
        hash_alg,
    )
}

/// Shared body of [`build_ocsp_request`] / [`build_ocsp_request_for_anchor`].
fn build_for_issuer_identity(
    cert: &Certificate,
    issuer_name: &Name,
    issuer_key: &[u8],
    hash_alg: OcspHashAlg,
) -> Result<OcspRequestBytes, BuildError> {
    let serial = cert.tbs_certificate().serial_number().clone();
    let cert_id = match hash_alg {
        OcspHashAlg::Sha1 => cert_id::<sha1::Sha1>(issuer_name, issuer_key, serial),
        OcspHashAlg::Sha256 => cert_id::<sha2::Sha256>(issuer_name, issuer_key, serial),
    }?;

    // Capture the CertID identity before the builder consumes it. These
    // are the exact bytes a cache key or a response correlator needs, and
    // taking them here means nothing has to re-decode `body` to recover
    // what we already had in hand.
    let cert_serial = cert_id.serial_number.as_bytes().to_vec();
    let issuer_key_hash = cert_id.issuer_key_hash.as_bytes().to_vec();

    let req = OcspRequestBuilder::default()
        .with_request(Request::new(cert_id))
        .build();

    let body = req.to_der()?;

    Ok(OcspRequestBytes {
        body,
        content_type: "application/ocsp-request",
        cert_serial,
        issuer_key_hash,
    })
}

/// RFC 6960 §4.1.1 `CertID` from an issuer identity. Mirrors x509-ocsp's
/// `CertId::from_issuer::<D>` (which needs a whole issuer `Certificate`),
/// including `AlgorithmIdentifier.parameters = NULL`.
fn cert_id<D: Digest + AssociatedOid>(
    issuer_name: &Name,
    issuer_key: &[u8],
    serial_number: SerialNumber,
) -> Result<CertId, der::Error> {
    Ok(CertId {
        hash_algorithm: AlgorithmIdentifierOwned {
            oid: D::OID,
            parameters: Some(Null.into()),
        },
        issuer_name_hash: OctetString::new(D::digest(issuer_name.to_der()?).to_vec())?,
        issuer_key_hash: OctetString::new(D::digest(issuer_key).to_vec())?,
        serial_number,
    })
}

#[cfg(test)]
mod tests {
    //! OCSP request encoding tests.
    //!
    //! Independent oracle: `openssl ocsp -no_nonce -reqout` against the
    //! same cert + issuer pair, with `-sha1` and `-sha256` variants.
    //! Reference DER files committed under `tests/fixtures/`. The
    //! generation recipe is `tests/fixtures/gen.sh`. A re-run produces
    //! identical bytes for the request files even if the cert serial
    //! changes — `-no_nonce` removes the only random part.
    //!
    //! Stability rationale: the `CertID.hashAlgorithm` field is encoded
    //! with `parameters: NULL` by both x509-ocsp and openssl, so the
    //! `AlgorithmIdentifier` matches byte-for-byte. The remaining
    //! `CertID` fields (issuerNameHash, issuerKeyHash, serial) are
    //! deterministic functions of the input certs.
    use super::*;
    use der::Decode;

    const CA: &[u8] = include_bytes!("../tests/fixtures/ca.der");
    const LEAF: &[u8] = include_bytes!("../tests/fixtures/leaf.der");
    const REQ_SHA1: &[u8] = include_bytes!("../tests/fixtures/req-sha1.der");
    const REQ_SHA256: &[u8] = include_bytes!("../tests/fixtures/req-sha256.der");

    fn fixtures() -> (Certificate, Certificate) {
        let ca = Certificate::from_der(CA).expect("CA fixture parses");
        let leaf = Certificate::from_der(LEAF).expect("leaf fixture parses");
        (ca, leaf)
    }

    #[test]
    fn sha1_request_matches_openssl_byte_for_byte() {
        let (ca, leaf) = fixtures();
        let out = build_ocsp_request(&leaf, &ca, OcspHashAlg::Sha1).unwrap();
        assert_eq!(out.content_type, "application/ocsp-request");
        assert_eq!(
            out.body,
            REQ_SHA1,
            "SHA-1 OCSP request does not match openssl reference (len {} vs {})",
            out.body.len(),
            REQ_SHA1.len()
        );
    }

    #[test]
    fn sha256_request_matches_openssl_byte_for_byte() {
        let (ca, leaf) = fixtures();
        let out = build_ocsp_request(&leaf, &ca, OcspHashAlg::Sha256).unwrap();
        assert_eq!(out.content_type, "application/ocsp-request");
        assert_eq!(
            out.body,
            REQ_SHA256,
            "SHA-256 OCSP request does not match openssl reference (len {} vs {})",
            out.body.len(),
            REQ_SHA256.len()
        );
    }

    #[test]
    fn output_round_trips_through_x509_ocsp_parser() {
        // Sanity check: whatever bytes we emit must decode as an OCSPRequest.
        // Independent of openssl. Any time we emit something the parser
        // rejects, this catches it.
        let (ca, leaf) = fixtures();
        for alg in [OcspHashAlg::Sha1, OcspHashAlg::Sha256] {
            let out = build_ocsp_request(&leaf, &ca, alg).unwrap();
            x509_ocsp::OcspRequest::<x509_cert::certificate::Rfc5280>::from_der(&out.body)
                .expect("emitted bytes must round-trip");
        }
    }

    /// `BuildError` must report the DER failure it wraps, in its message
    /// and through [`std::error::Error::source`].
    ///
    /// The same gap as `ExtractError`'s, one layer along. `BuildError`
    /// reaches a caller as the text inside
    /// `pkix_revocation::Error::RevocationFetchFailed`, by way of
    /// `crate::ocsp::request_build_failed`, which interpolates this
    /// `Display` with `{e}`. The variant is only produced when an
    /// issuer's `subject` DN or `subjectPublicKeyInfo` will not re-encode
    /// for hashing — a structurally broken certificate that nevertheless
    /// parsed — so the wrapped `der::Error` is the only thing that says
    /// which field it was, and an operator who loses it has nothing left
    /// to look at.
    #[test]
    fn build_error_reports_the_der_failure_it_wraps() {
        let inner = der::Error::from(der::ErrorKind::Failed);
        let inner_message = inner.to_string();
        let err = BuildError::Asn1(inner);

        let shown = format!("{err}");
        assert!(
            shown.contains("OCSP request encoding error"),
            "Display must say which stage failed: {shown:?}"
        );
        assert!(
            shown.contains(&inner_message),
            "Display must carry the wrapped der::Error's own message \
             ({inner_message:?}): {shown:?}"
        );

        let source = std::error::Error::source(&err)
            .expect("BuildError::Asn1 must expose its der::Error as source()");
        assert_eq!(
            source.to_string(),
            inner_message,
            "source() must be the der::Error the variant carries"
        );
    }

    #[test]
    fn cert_id_uses_issuer_subject_not_self() {
        // Regression guard: the CertID's issuerNameHash MUST be over the
        // issuer's subject DN, not the leaf's subject DN. If we ever
        // accidentally swap arguments, this catches it.
        let (ca, leaf) = fixtures();
        let with_correct = build_ocsp_request(&leaf, &ca, OcspHashAlg::Sha256).unwrap();
        let with_swapped = build_ocsp_request(&ca, &leaf, OcspHashAlg::Sha256).unwrap();
        assert_ne!(
            with_correct.body, with_swapped.body,
            "swapping (cert, issuer) must produce different CertIDs"
        );
    }
}
