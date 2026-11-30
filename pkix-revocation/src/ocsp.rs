//! Offline OCSP-based revocation checker.
//!
//! Enabled by the `ocsp` feature.

use crate::{Error, RevocationChecker};
use der::{Decode as _, Encode as _};
use pkix_path::{names_match, CertificateWithDer, SignatureVerifier, TrustAnchor};
use spki::der::referenced::OwnedToRef as _;
use x509_cert::Certificate;
use x509_ocsp::{BasicOcspResponse, CertStatus, OcspResponse, OcspResponseStatus, ResponderId};

// OID 1.3.6.1.5.5.7.48.1.1 — id-pkix-ocsp-basic
const OID_PKIX_OCSP_BASIC: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.1");

// Hash algorithm OIDs used in CertID (RFC 6960 §4.1.1)
const OID_SHA1: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
const OID_SHA256: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const OID_SHA384: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const OID_SHA512: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");

// OID 2.5.29.37 — id-ce-extKeyUsage (RFC 5280 §4.2.1.12)
const OID_EXTENDED_KEY_USAGE: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("2.5.29.37");

// OID 1.3.6.1.5.5.7.3.9 — id-kp-OCSPSigning (RFC 6960 §4.2.2.2)
const OID_KP_OCSP_SIGNING: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.9");

/// Offline OCSP-based revocation checker.
///
/// Parses a pre-fetched DER-encoded OCSP response, verifies its signature
/// against the issuer's SPKI, checks the validity window of the matching
/// [`SingleResponse`][x509_ocsp::SingleResponse], and reports the certificate's
/// revocation status.
///
/// # Feature
///
/// Only available when the `ocsp` feature is enabled.
///
/// # Supported responder shapes
///
/// - **Direct** (RFC 6960 §4.2.2.2): the response is signed by the cert's
///   issuer CA. `ResponderId` matches the issuer's name or SHA-1(SPKI);
///   the response signature verifies against the issuer's SPKI.
/// - **CA Designated Responder** (RFC 6960 §4.2.2.2, "delegated"): the
///   response is signed by a separate responder certificate embedded in
///   the response's `certs` field. The responder cert MUST be issued
///   directly by the same CA, MUST carry `id-kp-OCSPSigning` Extended Key
///   Usage, MUST have a validity period containing the response's
///   `producedAt`, and the issuer's signature on it MUST verify against
///   the issuer's SPKI. Failures map to distinct error variants
///   ([`Error::OcspResponderEkuMissing`],
///   [`Error::OcspResponderEkuMalformed`],
///   [`Error::OcspResponderCertNotIssuedByCa`],
///   [`Error::OcspResponderCertExpired`],
///   [`Error::OcspResponderCertSigInvalid`]).
/// - The `id-pkix-ocsp-nocheck` extension on a delegate cert (RFC 6960
///   §4.2.2.2.1) is **not** parsed by this crate: the checker is
///   single-shot and never recurses into the delegate's revocation
///   regardless of the extension. Callers wrapping this checker in a
///   chain validator MUST honor `ocsp-nocheck` themselves to prevent
///   infinite recursion.
///
/// # Limitations
///
/// - **Trusted Responder** (third RFC 6960 case — a responder whose key
///   the requester trusts out-of-band) is not modeled. Passing the trusted
///   responder's cert as the `issuer` argument does **not** work:
///   `check_revocation` requires `issuer` to be the certificate's actual
///   issuer ([`Error::OcspIssuerCertMismatch`]) and hashes it into the
///   `CertID` comparison. Such responses are rejected (fail-closed), usually
///   with [`Error::OcspResponderIdMismatch`].
/// - No OCSP request generation. The response DER must be supplied at
///   construction time; the checker is offline. The OCSP `nonce`
///   extension ([RFC 9654][rfc9654], which obsoletes RFC 8954 and updates
///   RFC 6960) is therefore neither generated nor checked, and the
///   consequence is worth stating rather than leaving as an absence.
///
///   RFC 9654 §3.1: "Since the OCSP responder may choose not to send the
///   Nonce extension in the OCSP response even if the requester has sent
///   the Nonce extension in the request, an on-path attacker can
///   intercept the OCSP request and respond with an earlier response from
///   the server without the Nonce extension." Without a nonce there is
///   nothing binding a response to a particular request, so a response
///   that was valid when the responder signed it can be replayed for as
///   long as it remains within its own validity window.
///
///   That window is the only bound, and this checker enforces it: a
///   response is refused before `thisUpdate` and after `nextUpdate`, and
///   a response carrying **no** `nextUpdate` is refused outright as stale
///   rather than treated as valid indefinitely — see
///   [`Error::OcspExpired`]. RFC 9654 §3.1 names the same mitigation from
///   the other side, "configuring the server to use a short time interval
///   between the thisUpdate and nextUpdate fields". A relying party
///   cannot shorten an interval the responder chose, so the replay window
///   here is exactly the responder's `nextUpdate - thisUpdate` and no
///   tighter.
///
///   [rfc9654]: https://www.rfc-editor.org/rfc/rfc9654#section-3.1
/// - No AIA-based responder discovery (RFC 6960 §3.1). The
///   `AuthorityInfoAccess` extension's `id-ad-ocsp` URL is not consulted —
///   the caller is responsible for fetching the response out-of-band. See
///   the planned `pkix-revocation-http` crate for online responder support.
///
/// # Behavior
///
/// - `SingleResponse` matching uses both serial number and the `CertID`
///   `issuerNameHash`/`issuerKeyHash` fields (RFC 6960 §4.1.1). An OCSP
///   response from a different CA with the same serial number will be rejected
///   by the hash checks.
/// - The `ResponderId` field is verified against the issuer identity per
///   RFC 6960 §2.2: `byName` is compared against the issuer's subject DN using
///   [`pkix_path::names_match`]; `byKey` is compared against SHA-1 of the
///   issuer's SPKI `subjectPublicKey` bit string.
/// - If no `SingleResponse` matches the certificate's serial number,
///   `OcspStatusUnknown` is returned (hard-fail).
/// - [`RevocationChecker::check_revocation_against_anchor`] is overridden.
///   For the certificate issued directly by a trust anchor, the checker
///   uses the anchor's subject DN and SPKI to verify the OCSP response.
///   The response DER must be supplied at construction time; this method
///   always attempts to verify it against the anchor.
///
/// [`check_revocation`]: crate::RevocationChecker::check_revocation
/// [`RevocationChecker::check_revocation_against_anchor`]: crate::RevocationChecker::check_revocation_against_anchor
#[derive(Clone, Debug)]
pub struct OcspChecker<V> {
    /// Pre-parsed `BasicOCSPResponse`, decoded once at construction time and
    /// reused on every check. Signature verification still happens per-call
    /// because the issuer SPKI varies between
    /// [`RevocationChecker::check_revocation`] (issuer cert) and
    /// [`RevocationChecker::check_revocation_against_anchor`] (anchor SPKI).
    basic: BasicOcspResponse,
    /// The response's embedded responder certificates, each carrying the
    /// DER it was decoded from. See [`embedded_responder_certs`] for why
    /// the bytes are kept rather than rebuilt from `basic.certs`.
    certs: Vec<CertificateWithDer<Vec<u8>>>,
    now_unix: u64,
    verifier: V,
}

impl<V: SignatureVerifier> OcspChecker<V> {
    /// Create a new `OcspChecker`.
    ///
    /// - `response_der` — DER-encoded `OCSPResponse` (any `AsRef<[u8]>`, e.g. `Vec<u8>` or `&[u8]`)
    /// - `now_unix`     — current time as seconds since the Unix epoch
    /// - `verifier`     — signature verifier used to authenticate the OCSP response
    ///
    /// The response is parsed once at construction time; subsequent
    /// [`RevocationChecker::check_revocation`] calls reuse the cached
    /// [`BasicOcspResponse`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::OcspParseError`] if `response_der` cannot be DER-decoded
    /// or [`Error::OcspMalformed`] if the response status is non-`Successful`,
    /// `responseBytes` is absent, or the inner `responseType` is not
    /// `id-pkix-ocsp-basic`.
    pub fn new(response_der: impl AsRef<[u8]>, now_unix: u64, verifier: V) -> crate::Result<Self> {
        let (basic, certs) = parse_basic_response(response_der.as_ref())?;
        Ok(Self {
            basic,
            certs,
            now_unix,
            verifier,
        })
    }

    /// Check `cert` against the cached response, given the identity of the CA
    /// that issued it.
    ///
    /// This is the whole of the checker's RFC 6960 processing: step (0)
    /// issuer agreement, step (6) signer resolution and signature
    /// verification, step (7) `SingleResponse` selection and `CertID`
    /// binding, step (8) freshness, step (9) status. Steps (1)–(5) ran in
    /// [`OcspChecker::new`].
    ///
    /// Both [`RevocationChecker::check_revocation`] and
    /// [`RevocationChecker::check_revocation_against_anchor`] delegate here.
    /// They differ *only* in where the issuer identity comes from — a
    /// [`Certificate`]'s `subject` and `subjectPublicKeyInfo`, or a
    /// [`TrustAnchor`]'s — and nothing downstream of that distinction
    /// cares which, so a change to the flow reaches both paths at once.
    /// `tests/ocsp_entry_points_agree.rs` asserts that the two still agree
    /// for an anchor built from the issuer certificate.
    ///
    /// The `issuerKeyHash` input is derived from `issuer_spki` rather than
    /// passed beside it, so a caller cannot hand in a subject from one
    /// identity and a key from another.
    fn check_against_issuer_identity<'a>(
        &self,
        cert: &Certificate,
        issuer_subject: &'a x509_cert::name::Name,
        issuer_spki: spki::SubjectPublicKeyInfoRef<'a>,
    ) -> crate::Result<()> {
        // (0) Verify that the given identity is actually the issuer of `cert`.
        //
        // Defense-in-depth: a caller could pass a mismatched issuer whose key
        // happens to verify the OCSP response signature, but which did not
        // actually issue `cert`. Rejecting early prevents the downstream
        // signature and CertID hash checks from operating on the wrong
        // identity.
        if !names_match(issuer_subject, cert.tbs_certificate().issuer()) {
            return Err(Error::OcspIssuerCertMismatch);
        }

        // (1)-(5) parsing was performed in `new()`; reuse the cached
        // `BasicOcspResponse`.
        let basic = &self.basic;
        let issuer_spki_raw = issuer_spki.subject_public_key.raw_bytes();
        let produced_at = produced_at_unix_secs(basic);

        // (6) RFC 6960 §4.2.2.2: resolve which key signs this response —
        // either the issuer (direct) or a CA Designated Responder cert
        // embedded in `basic.certs` (delegated). The resolver also
        // performs the ResponderId match (step 6b in the legacy flow)
        // because for delegated responses the ResponderId must match the
        // delegate, not the issuer.
        let signing_spki = resolve_signing_key_for_response(
            basic,
            &self.certs,
            issuer_subject,
            issuer_spki,
            issuer_spki_raw,
            &self.verifier,
            produced_at,
        )?;

        // (6 cont.) Verify the response signature using the resolved key.
        let tbs_bytes = basic
            .tbs_response_data
            .to_der()
            .map_err(|e| Error::OcspParseError(crate::DerError::new(e)))?;
        self.verifier
            .verify_signature(
                basic.signature_algorithm.owned_to_ref(),
                signing_spki,
                &tbs_bytes,
                basic.signature.raw_bytes(),
            )
            .map_err(|_| Error::OcspSignatureInvalid)?;

        // (7) Find the SingleResponse for this certificate (match by serial number).
        let cert_serial = cert.tbs_certificate().serial_number();
        let single = basic
            .tbs_response_data
            .responses
            .iter()
            .find(|r| &r.cert_id.serial_number == cert_serial)
            .ok_or(Error::OcspStatusUnknown)?;

        // (7a) Verify CertID issuer hashes (RFC 6960 §4.1.1).
        //
        // issuerNameHash = hash(DER(issuer.subject))
        // issuerKeyHash  = hash(issuer.spki.subject_public_key.raw_bytes())
        //
        // Without this check a response produced for a cert with the same serial
        // number issued by a *different* CA could pass serial-only matching.
        let hash_oid = &single.cert_id.hash_algorithm.oid;
        let name_der = issuer_subject
            .to_der()
            .map_err(|e| Error::OcspParseError(crate::DerError::new(e)))?;
        let expected_name_hash = hash_certid_input(hash_oid, &name_der)?;
        let expected_key_hash = hash_certid_input(hash_oid, issuer_spki_raw)?;
        if single.cert_id.issuer_name_hash.as_bytes() != expected_name_hash.as_slice()
            || single.cert_id.issuer_key_hash.as_bytes() != expected_key_hash.as_slice()
        {
            // The response was produced for a certificate from a different CA;
            // this is not a responder-reported "unknown" — it is an identity mismatch.
            return Err(Error::OcspCertIdMismatch);
        }

        // (8) Check validity windows. See `check_response_freshness`,
        // which holds all three comparisons so they can be tested
        // without a signed response — the absent-`nextUpdate` case
        // cannot be reached any other way.
        check_response_freshness(
            self.now_unix,
            produced_at,
            single.this_update.as_ref().to_unix_duration().as_secs(),
            single
                .next_update
                .as_ref()
                .map(|t| t.as_ref().to_unix_duration().as_secs()),
        )?;

        // (9) Return based on certStatus.
        match single.cert_status {
            CertStatus::Good(_) => Ok(()),
            CertStatus::Revoked(ref info) => Err(Error::Revoked {
                serial: cert_serial.clone(),
                reason_code: info.revocation_reason,
            }),
            CertStatus::Unknown(_) => Err(Error::OcspStatusUnknown),
        }
    }
}

impl<V: SignatureVerifier> RevocationChecker for OcspChecker<V> {
    fn check_revocation(&self, cert: &Certificate, issuer: &Certificate) -> crate::Result<()> {
        let spki = issuer.tbs_certificate().subject_public_key_info();
        self.check_against_issuer_identity(
            cert,
            issuer.tbs_certificate().subject(),
            spki.owned_to_ref(),
        )
    }

    /// Check revocation for `cert` issued directly by a trust anchor.
    ///
    /// Parses the pre-loaded OCSP response and verifies it against the anchor's
    /// SPKI and subject DN.  The anchor fields (`subject` and
    /// `subject_public_key_info`) are used in place of the missing issuer
    /// `Certificate`; everything after that substitution is the same
    /// processing [`RevocationChecker::check_revocation`] performs, and is
    /// shared with it.
    ///
    /// # Limitations
    ///
    /// OCSP responder discovery via the Authority Information Access extension
    /// (RFC 6960 §3.1) is not implemented.  The response DER must be supplied
    /// at construction time and is always verified.  If the serial number is
    /// not found in the response, [`Error::OcspStatusUnknown`] is returned.
    fn check_revocation_against_anchor(
        &self,
        cert: &Certificate,
        anchor: &TrustAnchor,
    ) -> crate::Result<()> {
        self.check_against_issuer_identity(
            cert,
            &anchor.subject,
            anchor.subject_public_key_info.owned_to_ref(),
        )
    }
}

/// Parse an `OCSPResponse` DER blob and extract its inner `BasicOCSPResponse`.
///
/// Performs steps (1)–(5) of the OCSP processing pipeline (decode outer
/// `OCSPResponse`, require `Successful` status, extract `responseBytes`,
/// verify `responseType`, decode inner `BasicOCSPResponse`). Signature
/// verification is intentionally **not** performed here so the caller can
/// supply the appropriate issuer SPKI per call.
/// The embedded responder certificates, each with the DER it was decoded
/// from.
///
/// `BasicOCSPResponse`'s `certs` field holds the CA Designated Responder
/// certificate when the response is delegated, and that certificate's
/// signature has to be checked against the issuer's key. Verifying a
/// signature means having the bytes that were signed, and
/// `x509_ocsp::BasicOcspResponse` parses the field into
/// `Vec<Certificate>` and drops them — so the only way to recover them
/// used to be re-encoding the parse, which is correct only while
/// x509-cert's encoder is byte-faithful for every field. See
/// [`pkix_path::tbs_der_slice`] for why that is an assumption.
///
/// A responder certificate is exactly where the assumption would bite
/// first: it is issued by whatever a CA's OCSP infrastructure runs, and a
/// non-canonical encoding there would surface as a forged signature on a
/// certificate that is cryptographically sound.
///
/// # ASN.1
///
/// ```text
/// BasicOCSPResponse ::= SEQUENCE {
///    tbsResponseData      ResponseData,
///    signatureAlgorithm   AlgorithmIdentifier,
///    signature            BIT STRING,
///    certs            [0] EXPLICIT SEQUENCE OF Certificate OPTIONAL }
/// ```
///
/// So the certificates are the elements of a `SEQUENCE OF` inside an
/// explicit `[0]`, after three fields to skip. Each element's complete
/// TLV is that certificate's own encoding.
///
/// # Errors
///
/// Returns [`Error::OcspMalformed`] when the walk cannot read the
/// structure, or when what it finds disagrees with what `x509-ocsp`
/// parsed. The second case is the one that matters: this walk and
/// `x509-ocsp`'s decoder are two readings of the same bytes, and using
/// this one's output while trusting that one's identity checks would be
/// unsound if they could ever differ. They are required to agree
/// certificate for certificate, and construction fails if they do not.
fn embedded_responder_certs(
    basic_der: &[u8],
    parsed: Option<&[Certificate]>,
) -> crate::Result<Vec<CertificateWithDer<Vec<u8>>>> {
    use der::{Decode as _, Header, Reader as _, SliceReader, Tag};

    let malformed = || Error::OcspMalformed;
    let expected = parsed.unwrap_or(&[]);

    let mut reader = SliceReader::new(basic_der).map_err(|_| malformed())?;
    let outer = Header::decode(&mut reader).map_err(|_| malformed())?;
    if outer.tag() != Tag::Sequence {
        return Err(malformed());
    }
    // tbsResponseData, signatureAlgorithm, signature.
    for _ in 0..3 {
        reader.tlv_bytes().map_err(|_| malformed())?;
    }

    let mut found: Vec<CertificateWithDer<Vec<u8>>> = Vec::with_capacity(expected.len());
    if !reader.is_finished() {
        let wrapper = Header::decode(&mut reader).map_err(|_| malformed())?;
        if !matches!(
            wrapper.tag(),
            Tag::ContextSpecific {
                constructed: true,
                number
            } if number == der::TagNumber(0)
        ) {
            // Something other than `certs` in the optional slot. Nothing
            // to extract, and `x509-ocsp` must agree there is nothing.
            return if expected.is_empty() {
                Ok(found)
            } else {
                Err(malformed())
            };
        }
        let seq = Header::decode(&mut reader).map_err(|_| malformed())?;
        if seq.tag() != Tag::Sequence {
            return Err(malformed());
        }
        // The certificates occupy exactly the SEQUENCE OF's value.
        let end = (reader.position() + seq.length()).map_err(|_| malformed())?;
        while reader.position() < end {
            let der = reader.tlv_bytes().map_err(|_| malformed())?;
            found.push(CertificateWithDer::from_der(der.to_vec()).map_err(|_| malformed())?);
        }
    }

    // The agreement requirement. Both readings must have found the same
    // certificates in the same order; otherwise this walk could offer a
    // signer `x509-ocsp` never saw.
    if found.len() != expected.len()
        || found
            .iter()
            .zip(expected)
            .any(|(a, b)| a.certificate() != b)
    {
        return Err(malformed());
    }
    Ok(found)
}

fn parse_basic_response(
    response_der: &[u8],
) -> crate::Result<(BasicOcspResponse, Vec<CertificateWithDer<Vec<u8>>>)> {
    // (1) Parse the outer OCSPResponse.
    let resp = OcspResponse::from_der(response_der)
        .map_err(|e| Error::OcspParseError(crate::DerError::new(e)))?;

    // (2) Require responseStatus == successful; any other (TryLater,
    // InternalError, MalformedRequest, SigRequired, Unauthorized) → OcspMalformed.
    // These are server-side error codes, not a responder-reported "unknown" status.
    if resp.response_status != OcspResponseStatus::Successful {
        return Err(Error::OcspMalformed);
    }

    // (3) Extract responseBytes (must be present for a Successful response).
    let resp_bytes = resp.response_bytes.ok_or(Error::OcspMalformed)?;

    // (4) Verify responseType is id-pkix-ocsp-basic.
    if resp_bytes.response_type != OID_PKIX_OCSP_BASIC {
        return Err(Error::OcspMalformed);
    }

    // (5) Parse the BasicOCSPResponse.
    let basic_der = resp_bytes.response.as_bytes();
    let basic = BasicOcspResponse::from_der(basic_der)
        .map_err(|e| Error::OcspParseError(crate::DerError::new(e)))?;
    // Walked here, where the BasicOCSPResponse's own bytes are still in
    // hand; only the certificates are kept.
    let certs = embedded_responder_certs(basic_der, basic.certs.as_deref())?;
    Ok((basic, certs))
}

/// Stack-allocated hash output for `CertID` hash comparisons.
///
/// Holds the digest bytes for one of the four hash algorithms recognised in
/// `CertID` (RFC 6960 §4.1.1), without heap allocation.
enum HashOutput {
    Sha1([u8; 20]),
    Sha256([u8; 32]),
    Sha384([u8; 48]),
    Sha512([u8; 64]),
}

impl HashOutput {
    const fn as_slice(&self) -> &[u8] {
        match self {
            Self::Sha1(b) => b,
            Self::Sha256(b) => b,
            Self::Sha384(b) => b,
            Self::Sha512(b) => b,
        }
    }
}

/// Hash `data` using the algorithm identified by `oid`.
///
/// Supports SHA-1 (OID 1.3.14.3.2.26), SHA-256 (OID 2.16.840.1.101.3.4.2.1),
/// SHA-384 (OID 2.16.840.1.101.3.4.2.2), and SHA-512 (OID 2.16.840.1.101.3.4.2.3).
/// Returns [`Error::OcspMalformed`] for any other OID.
fn hash_certid_input(oid: &der::asn1::ObjectIdentifier, data: &[u8]) -> crate::Result<HashOutput> {
    // sha1 and sha2 both re-export `digest::Digest`; one import is sufficient.
    use sha1::Digest as _;
    match *oid {
        OID_SHA1 => Ok(HashOutput::Sha1(sha1::Sha1::digest(data).into())),
        OID_SHA256 => Ok(HashOutput::Sha256(sha2::Sha256::digest(data).into())),
        OID_SHA384 => Ok(HashOutput::Sha384(sha2::Sha384::digest(data).into())),
        OID_SHA512 => Ok(HashOutput::Sha512(sha2::Sha512::digest(data).into())),
        _ => Err(Error::OcspMalformed),
    }
}

/// Bool-returning core of `ResponderId` matching.
///
/// RFC 6960 §2.2 defines two `ResponderId` shapes:
/// - `byName`: the contained Name must equal `subject` (RFC 4518 comparison
///   via [`pkix_path::names_match`]).
/// - `byKey`: the contained `KeyHash` must equal SHA-1 of `spki_raw` (the
///   raw `subjectPublicKey` BIT STRING contents — no tag, length, or unused-
///   bits prefix).
///
/// Returns `true` iff the supplied identity matches the response's
/// `ResponderId`. [`resolve_signing_key_for_response`] is the only caller
/// and asks twice: once against the issuer, where no match means the
/// response is not direct and the delegate scan runs, and once per
/// candidate in `basic.certs`, where no match means skip that candidate.
/// A mismatch is never fatal here — exhausting the issuer and every
/// candidate is what produces [`Error::OcspResponderIdMismatch`].
fn responder_id_matches(
    id: &ResponderId,
    subject: &x509_cert::name::Name,
    spki_raw: &[u8],
) -> bool {
    match id {
        ResponderId::ByName(name) => names_match(name, subject),
        ResponderId::ByKey(key_hash) => {
            // SHA-1 is mandated by RFC 6960 §2.3 for byKey ResponderId
            // computation. This is a key-identifier lookup, not an
            // authentication primitive — pre-image resistance suffices,
            // collision resistance is not required.
            use sha1::Digest as _;
            let expected: [u8; 20] = sha1::Sha1::digest(spki_raw).into();
            key_hash.as_bytes() == expected.as_ref()
        }
    }
}

/// Check whether `cert` carries the `id-kp-OCSPSigning` Extended Key Usage
/// (RFC 6960 §4.2.2.2 — required on a "CA Designated Responder" certificate).
///
/// - `Ok(true)`: EKU extension present and contains `id-kp-OCSPSigning`.
/// - `Ok(false)`: EKU absent, or present but does not contain that OID.
/// - `Err(`[`Error::OcspResponderEkuMalformed`]`)`: EKU present but cannot
///   be DER-decoded. Fail-closed: a malformed EKU on a candidate responder
///   cert rejects the response rather than silently treating the cert as
///   if the OCSPSigning purpose were absent.
///
/// Mirrors the fail-closed pattern in `pkix-path` (`try_find_cert_ext` ->
/// `MalformedCertificate` on parse error). Re-implemented locally because
/// `try_find_cert_ext` is private to `pkix-path`; promoting it would widen
/// the trait surface for one use site.
fn cert_has_ocsp_signing_eku(cert: &Certificate) -> crate::Result<bool> {
    use x509_cert::ext::pkix::ExtendedKeyUsage;

    let extns = match cert.tbs_certificate().extensions().map(|v| v.as_slice()) {
        Some(e) => e,
        None => return Ok(false),
    };
    let extn = match extns.iter().find(|e| e.extn_id == OID_EXTENDED_KEY_USAGE) {
        Some(e) => e,
        None => return Ok(false),
    };
    let eku = ExtendedKeyUsage::from_der(extn.extn_value.as_bytes())
        .map_err(|_| Error::OcspResponderEkuMalformed)?;
    Ok(eku.0.contains(&OID_KP_OCSP_SIGNING))
}

/// Validate a delegated OCSP responder cert against its supposed issuer.
///
/// RFC 6960 §4.2.2.2 — for a "CA Designated Responder" cert to be trusted:
///
/// 1. It must be issued directly by the CA whose certs the responder
///    asserts status for (not by some unrelated CA with the OCSPSigning
///    EKU).
/// 2. It must carry `id-kp-OCSPSigning` in its `ExtendedKeyUsage`.
/// 3. Its validity period must include the time the response was
///    generated (the response's `producedAt`).
/// 4. The CA's signature on its TBS must verify against the issuer's SPKI.
///
/// Each requirement maps to a distinct error variant for diagnostic
/// clarity; failures short-circuit (no later check runs after an earlier
/// one fails).
///
/// **Note on `id-pkix-ocsp-nocheck`**: per RFC 6960 §4.2.2.2.1 a delegate
/// cert MAY carry the `id-pkix-ocsp-nocheck` extension to signal that
/// callers MUST NOT recursively check the delegate's own revocation
/// status. This crate is a single-shot offline checker — it never
/// recurses into the delegate's revocation regardless of the extension —
/// so we neither parse nor enforce that extension. Documentation only.
fn validate_delegate_responder_cert<V: SignatureVerifier>(
    element: &CertificateWithDer<Vec<u8>>,
    issuer_subject: &x509_cert::name::Name,
    issuer_spki: spki::SubjectPublicKeyInfoRef<'_>,
    verifier: &V,
    produced_at_unix: u64,
) -> crate::Result<()> {
    let delegate = element.certificate();
    // (a) Issued by the same CA that issued the cert under check.
    if !names_match(delegate.tbs_certificate().issuer(), issuer_subject) {
        return Err(Error::OcspResponderCertNotIssuedByCa);
    }

    // (b) Carries id-kp-OCSPSigning EKU.
    match cert_has_ocsp_signing_eku(delegate)? {
        true => {}
        false => return Err(Error::OcspResponderEkuMissing),
    }

    // (c) Validity window includes the response's producedAt time.
    //     Using producedAt (not now_unix) means we reject responses
    //     produced after the responder cert expired even if the rest of
    //     the response window is still fresh — the signing key was no
    //     longer authoritative when the response claims to have been
    //     generated.
    let nb = delegate
        .tbs_certificate()
        .validity()
        .not_before
        .to_unix_duration()
        .as_secs();
    let na = delegate
        .tbs_certificate()
        .validity()
        .not_after
        .to_unix_duration()
        .as_secs();
    if produced_at_unix < nb || produced_at_unix > na {
        return Err(Error::OcspResponderCertExpired);
    }

    // (d) Issuer's signature on the delegate cert verifies. This is a
    //     SEPARATE signature from the OCSP response signature — distinct
    //     error variant for diagnostics. The signed bytes are a subslice
    //     of the certificate's own encoding, taken out of the response by
    //     `embedded_responder_certs`, so nothing is rebuilt and nothing
    //     depends on an encoder reproducing what a CA's OCSP
    //     infrastructure emitted.
    verifier
        .verify_signature(
            delegate.signature_algorithm().owned_to_ref(),
            issuer_spki,
            element.tbs_der(),
            delegate.signature().raw_bytes(),
        )
        .map_err(|_| Error::OcspResponderCertSigInvalid)?;

    Ok(())
}

/// Resolve which key signs the OCSP response. Returns the SPKI to use for
/// the response signature check, plus a borrow lifetime tied to either
/// the issuer reference or the embedded responder cert (whichever path
/// applies).
///
/// RFC 6960 §4.2.2.2 — three signing-key cases:
/// 1. **Direct**: the response is signed by the CA itself. `ResponderId`
///    matches the issuer's name or SHA-1(SPKI). Use the issuer's SPKI.
/// 2. **CA Designated Responder (delegated)**: the response is signed by
///    a separate cert with the OCSPSigning EKU, embedded in the response's
///    `certs` field. Find the cert matching `ResponderId`, validate it as
///    a designated responder, and use its SPKI.
/// 3. **Trusted Responder** (out of scope for this crate): a responder
///    whose key the caller already trusts out-of-band. Not supported here;
///    a response whose `ResponderId` matches neither the issuer nor an
///    embedded designated-responder cert is rejected with
///    [`Error::OcspResponderIdMismatch`].
///
/// The returned reference borrows from one of `basic` or `issuer`,
/// constrained to the same lifetime via `'a`. The caller drops the SPKI
/// ref before any further mutation of either source.
fn resolve_signing_key_for_response<'a, V: SignatureVerifier>(
    basic: &'a BasicOcspResponse,
    certs: &'a [CertificateWithDer<Vec<u8>>],
    issuer_subject: &'a x509_cert::name::Name,
    issuer_spki: spki::SubjectPublicKeyInfoRef<'a>,
    issuer_spki_raw: &[u8],
    verifier: &V,
    produced_at_unix: u64,
) -> crate::Result<spki::SubjectPublicKeyInfoRef<'a>> {
    let rid = &basic.tbs_response_data.responder_id;

    // Direct path: ResponderId matches the issuer.
    if responder_id_matches(rid, issuer_subject, issuer_spki_raw) {
        return Ok(issuer_spki);
    }

    // Delegated path: scan the embedded certificates for one whose
    // identity matches ResponderId, then validate it as a CA Designated
    // Responder. These are `embedded_responder_certs`' output, which is
    // required to agree with `basic.certs` certificate for certificate,
    // and additionally carries each one's own DER.
    for element in certs {
        let delegate = element.certificate();
        let d_subject = delegate.tbs_certificate().subject();
        let d_spki_raw = delegate
            .tbs_certificate()
            .subject_public_key_info()
            .subject_public_key
            .raw_bytes();
        if !responder_id_matches(rid, d_subject, d_spki_raw) {
            continue;
        }

        // Found a candidate. Validate it strictly — any failure is a
        // distinct error variant; we do NOT fall through to "try the
        // next candidate" because RFC 6960 §4.2.2.2 only contemplates
        // one signing key per response, and silently skipping a
        // candidate after partial validation would obscure attacks.
        validate_delegate_responder_cert(
            element,
            issuer_subject,
            issuer_spki,
            verifier,
            produced_at_unix,
        )?;

        return Ok(delegate
            .tbs_certificate()
            .subject_public_key_info()
            .owned_to_ref());
    }

    // ResponderId matches neither the issuer nor any embedded cert.
    Err(Error::OcspResponderIdMismatch)
}

/// Extract the `producedAt` time from a [`BasicOcspResponse`] as a Unix
/// timestamp.
///
/// Read once per check and used twice: as the instant a delegated
/// responder certificate's validity period has to contain, and as the
/// value step (8) refuses when it is in the future. Declared here rather
/// than inline so those two cannot read it differently.
/// The three comparisons that decide whether an OCSP `SingleResponse` is
/// fresh enough to act on.
///
/// Extracted from `check_against_issuer_identity` so each comparison can
/// be tested directly. Both `check_revocation` and
/// `check_revocation_against_anchor` reach the OCSP freshness rules
/// through that one method, so this is the only place the rules live.
///
/// # The rules
///
/// - `now < producedAt` → [`Error::OcspMalformed`]. A legitimate
///   responder cannot claim to have produced a response after "now", so
///   a future-dated `producedAt` is a malformed or tampered response
///   rather than the responder saying "unknown".
/// - `now < thisUpdate` → [`Error::OcspExpired`]. The response is not
///   yet valid, from a stale clock or a pre-dated response. Reported as
///   expired rather than malformed because it is the same freshness
///   failure as a past-due `nextUpdate`, and a caller that handles one
///   wants to handle the other.
/// - `nextUpdate` absent → [`Error::OcspExpired`].
/// - `now > nextUpdate` → [`Error::OcspExpired`].
///
/// Both ends are inclusive: a response is usable *at* `thisUpdate` and
/// *at* `nextUpdate`. `tests/freshness_window_boundaries.rs` pins those
/// instants through a signed response; the unit tests below pin the same
/// comparisons plus the absent case.
///
/// # Why an absent `nextUpdate` is refused rather than accepted
///
/// RFC 6960 §4.2.2.1 makes `nextUpdate` optional, and its absence means
/// "newer revocation information is available all the time". Taking that
/// at face value would make such a response usable forever, which is the
/// fail-open direction: the window exists to bound how long a stale
/// response can suppress a revocation, and a response with no window
/// cannot bound anything.
///
/// It also matters for replay. Without a nonce — this checker is offline
/// and generates no requests, so there is never one — nothing binds a
/// response to a request, and [RFC 9654][rfc9654] §3.1 notes that an
/// on-path attacker can therefore replay an earlier response. The
/// response's own validity window is the only bound on how long that
/// works. A response with no `nextUpdate` has no bound at all, so
/// refusing it is what keeps a captured response from being replayable
/// indefinitely.
///
/// [rfc9654]: https://www.rfc-editor.org/rfc/rfc9654#section-3.1
fn check_response_freshness(
    now_unix: u64,
    produced_at: u64,
    this_update: u64,
    next_update: Option<u64>,
) -> crate::Result<()> {
    if now_unix < produced_at {
        return Err(Error::OcspMalformed);
    }
    if now_unix < this_update {
        return Err(Error::OcspExpired);
    }
    let next_update = next_update.ok_or(Error::OcspExpired)?;
    if now_unix > next_update {
        return Err(Error::OcspExpired);
    }
    Ok(())
}

fn produced_at_unix_secs(basic: &BasicOcspResponse) -> u64 {
    basic
        .tbs_response_data
        .produced_at
        .as_ref()
        .to_unix_duration()
        .as_secs()
}

// ---------------------------------------------------------------------------
// Unit tests for hash_certid_input
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// SHA-384 of b"test".
    ///
    /// Oracle: python3 -c "import hashlib, binascii; print(binascii.hexlify(hashlib.sha384(b'test').`digest()).decode()`)"
    /// → 768412320f7b0aa5812fce428dc4706b3cae50e02a64caa16a782249bfe8efc4b7ef1ccb126255d196047dfedf17a0a9
    #[test]
    fn hash_certid_sha384() {
        let expected: &[u8] = &[
            0x76, 0x84, 0x12, 0x32, 0x0f, 0x7b, 0x0a, 0xa5, 0x81, 0x2f, 0xce, 0x42, 0x8d, 0xc4,
            0x70, 0x6b, 0x3c, 0xae, 0x50, 0xe0, 0x2a, 0x64, 0xca, 0xa1, 0x6a, 0x78, 0x22, 0x49,
            0xbf, 0xe8, 0xef, 0xc4, 0xb7, 0xef, 0x1c, 0xcb, 0x12, 0x62, 0x55, 0xd1, 0x96, 0x04,
            0x7d, 0xfe, 0xdf, 0x17, 0xa0, 0xa9,
        ];
        let result = hash_certid_input(&OID_SHA384, b"test").expect("SHA-384 must succeed");
        assert_eq!(
            result.as_slice(),
            expected,
            "SHA-384(\"test\") must match Python oracle"
        );
    }

    /// SHA-512 of b"test".
    ///
    /// Oracle: python3 -c "import hashlib, binascii; print(binascii.hexlify(hashlib.sha512(b'test').`digest()).decode()`)"
    /// → ee26b0dd4af7e749aa1a8ee3c10ae9923f618980772e473f8819a5d4940e0db27ac185f8a0e1d5f84f88bc887fd67b143732c304cc5fa9ad8e6f57f50028a8ff
    #[test]
    fn hash_certid_sha512() {
        let expected: &[u8] = &[
            0xee, 0x26, 0xb0, 0xdd, 0x4a, 0xf7, 0xe7, 0x49, 0xaa, 0x1a, 0x8e, 0xe3, 0xc1, 0x0a,
            0xe9, 0x92, 0x3f, 0x61, 0x89, 0x80, 0x77, 0x2e, 0x47, 0x3f, 0x88, 0x19, 0xa5, 0xd4,
            0x94, 0x0e, 0x0d, 0xb2, 0x7a, 0xc1, 0x85, 0xf8, 0xa0, 0xe1, 0xd5, 0xf8, 0x4f, 0x88,
            0xbc, 0x88, 0x7f, 0xd6, 0x7b, 0x14, 0x37, 0x32, 0xc3, 0x04, 0xcc, 0x5f, 0xa9, 0xad,
            0x8e, 0x6f, 0x57, 0xf5, 0x00, 0x28, 0xa8, 0xff,
        ];
        let result = hash_certid_input(&OID_SHA512, b"test").expect("SHA-512 must succeed");
        assert_eq!(
            result.as_slice(),
            expected,
            "SHA-512(\"test\") must match Python oracle"
        );
    }

    /// Unknown OID must return `OcspMalformed`.
    #[test]
    fn hash_certid_unknown_oid_returns_malformed() {
        let unknown = der::asn1::ObjectIdentifier::new_unwrap("1.2.3.4.5");
        let result = hash_certid_input(&unknown, b"test");
        assert!(
            matches!(result, Err(Error::OcspMalformed)),
            "unknown hash OID must return OcspMalformed"
        );
    }

    // --- check_response_freshness ---------------------------------------
    //
    // These are the comparisons `tests/freshness_window_boundaries.rs`
    // pins through a signed response. They are repeated here because one
    // of them -- an absent `nextUpdate` -- cannot be reached that way:
    // it needs a response with no `nextUpdate` field, the fixture
    // generator rotates its CA key on every run, and `cryptography` 41
    // cannot pin an OCSP response's `producedAt`, so such a fixture
    // would be future-dated against the clock four test files share.
    //
    // Oracle: RFC 6960 §4.2.2.1 for the field's optionality, and
    // RFC 9654 §3.1 for why its absence is refused rather than taken to
    // mean "available all the time".

    /// A response inside its window, with room on both sides.
    #[test]
    fn freshness_accepts_a_response_inside_its_window() {
        assert!(check_response_freshness(500, 100, 100, Some(1000)).is_ok());
    }

    /// Both ends are inclusive. These are the two instants a mutation
    /// from `<` to `<=` (or `>` to `>=`) would move, and the reason the
    /// boundary suite exists.
    #[test]
    fn freshness_is_inclusive_at_both_ends() {
        assert!(
            check_response_freshness(100, 100, 100, Some(1000)).is_ok(),
            "usable at thisUpdate"
        );
        assert!(
            check_response_freshness(1000, 100, 100, Some(1000)).is_ok(),
            "usable at nextUpdate"
        );
    }

    /// One second outside either end is refused, and both report
    /// `OcspExpired` so a caller handling one handles the other.
    #[test]
    fn freshness_refuses_one_second_outside_either_end() {
        assert!(matches!(
            check_response_freshness(99, 50, 100, Some(1000)),
            Err(Error::OcspExpired)
        ));
        assert!(matches!(
            check_response_freshness(1001, 100, 100, Some(1000)),
            Err(Error::OcspExpired)
        ));
    }

    /// A future-dated `producedAt` is malformed rather than expired: a
    /// legitimate responder cannot have produced a response after now.
    /// Distinct from the `thisUpdate` case on purpose, and checked
    /// first, so a response that is both reports the structural fault.
    #[test]
    fn freshness_reports_a_future_produced_at_as_malformed() {
        assert!(matches!(
            check_response_freshness(100, 101, 100, Some(1000)),
            Err(Error::OcspMalformed)
        ));
        // producedAt in the future AND outside the window: malformed
        // wins, because the comparison runs first.
        assert!(matches!(
            check_response_freshness(100, 101, 200, Some(1000)),
            Err(Error::OcspMalformed)
        ));
    }

    /// THE CASE THIS EXTRACTION EXISTS FOR. An absent `nextUpdate` is
    /// refused, not treated as "valid indefinitely".
    ///
    /// RFC 6960 §4.2.2.1 makes the field optional and reads its absence
    /// as "newer revocation information is available all the time".
    /// Honouring that literally is the fail-open direction: the window
    /// is what bounds how long a stale response can suppress a
    /// revocation, and without a nonce to bind a response to a request
    /// it is also the only bound on how long a captured response can be
    /// replayed (RFC 9654 §3.1). A response with no `nextUpdate` bounds
    /// neither.
    ///
    /// If this branch regressed to `Ok(())`, a single captured
    /// nextUpdate-less response would be replayable forever and nothing
    /// else in the suite would fail.
    #[test]
    fn freshness_refuses_a_response_with_no_next_update() {
        assert!(
            matches!(
                check_response_freshness(500, 100, 100, None),
                Err(Error::OcspExpired)
            ),
            "an absent nextUpdate means no freshness guarantee, so the \
             response cannot be relied on"
        );
    }

    /// The absent case is refused however healthy the rest of the
    /// response looks — including at the exact instant of `thisUpdate`,
    /// where a reader might expect "as fresh as it gets" to win.
    #[test]
    fn freshness_refuses_an_absent_next_update_even_at_this_update() {
        assert!(matches!(
            check_response_freshness(100, 100, 100, None),
            Err(Error::OcspExpired)
        ));
    }

    /// Order of precedence between the two refusals: a future
    /// `producedAt` is reported as malformed even when `nextUpdate` is
    /// also absent. Pinned because reordering the checks would silently
    /// change which error a caller sees.
    #[test]
    fn freshness_prefers_malformed_over_expired() {
        assert!(matches!(
            check_response_freshness(100, 500, 100, None),
            Err(Error::OcspMalformed)
        ));
    }
}
