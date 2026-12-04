#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![warn(missing_docs, rust_2018_idioms)]
// Documentation links to `CrlChecker` and `OcspChecker`, which sit
// behind `crl` and `ocsp`. Without both features those items do not
// exist, so the links cannot resolve and `cargo doc` on a consumer's
// own feature selection reports an error.
//
// Allowing the lint only where it cannot tell a gated item from a
// mistake loses no signal: a mistyped link is broken with every feature
// enabled too, and the all-features doc build is what the quality gate
// runs under RUSTDOCFLAGS=-D warnings. Demoting the links to code spans
// instead would cost every docs.rs reader a working link, to spare a
// configuration nobody publishes documentation from.
#![cfg_attr(
    not(all(feature = "crl", feature = "ocsp")),
    allow(rustdoc::broken_intra_doc_links)
)]
//! Certificate revocation checking for `pkix-path` and `pkix-chain`.
//!
//! Provides the [`RevocationChecker`] trait and implementations:
//!
//! | Type | Feature | Description |
//! |---|---|---|
//! | [`NoRevocation`] | (always) | Zero-cost; always reports not-revoked |
//! | `CrlChecker` | `crl` | Offline CRL validation (you supply DER bytes) |
//! | `OcspChecker` | `ocsp` | Offline OCSP response validation |
//!
//! # `no_std` note
//!
//! The core trait, `NoRevocation` and `CrlChecker` are `no_std`: the `crl`
//! feature does not imply `std`. `OcspChecker` is `std`-only: the `ocsp`
//! feature enables `std` alongside the OCSP response types.
//!
//! Both `no_std` configurations -- default features, and `crl` -- are
//! built for `thumbv7em-none-eabi`, `riscv64gc-unknown-none-elf` and
//! `x86_64-unknown-none` by a quality gate, so this is a tested claim
//! rather than an untested one. `alloc` is required; a global allocator
//! is yours to provide.
//!
//! # Security: anchor-issued certificate revocation
//!
//! [`RevocationChecker::check_revocation_against_anchor`] has a default
//! implementation that returns `Ok(())` (i.e., skips the check). Implementors
//! that require **full-chain** revocation coverage — including the certificate
//! issued directly by a trust anchor — **MUST** override this method. Failing
//! to override it will silently leave the anchor-issued certificate unchecked
//! with no compile error or runtime warning. See that method's documentation
//! for details.
//!
//! # Limitations
//!
//! - **No network I/O.** `CrlChecker` and `OcspChecker` operate on
//!   caller-supplied DER bytes; this crate never opens a socket. Online
//!   fetching from `CRLDistributionPoints` / `AuthorityInfoAccess` URIs
//!   lives in the optional `pkix-revocation-http` adapter crate.
//! - **OCSP response only.** OCSP request construction (the DER bytes a
//!   client POSTs to a responder) lives in `pkix-revocation-http` so it can
//!   stay paired with the HTTP transport. The `OcspChecker` in this crate
//!   validates already-fetched responses.
//! - **No OCSP stapling helpers.** TLS-layer parsing of stapled responses
//!   (RFC 6066 §8, multi-stapling RFC 6961) is a transport-protocol
//!   concern handled by the TLS stack; once extracted, the response bytes
//!   feed `OcspChecker` like any other.
//! - **Algorithm coverage tracks `pkix-path`.** CRL and OCSP-response
//!   signature verification is delegated to a `SignatureVerifier`, so the
//!   algorithms available here are exactly the ones that verifier
//!   implements — for `pkix-path`'s bundled backends, whichever of its
//!   `rsa` / `p256` / `p384` / `p521` / `ed25519` features are on.

// `alloc` for the `Cow` that CRL distribution-point scope checking needs.
// Gated to no_std mode because under `std` the same types come from `std`,
// which re-exports them — the arrangement `pkix-path` uses, and the reason
// the `Cow` import in `crl` is cfg-gated rather than written as
// `alloc::borrow::Cow` unconditionally.
// Gated on `crl` as well as on the absence of `std`, because that is the
// one combination that needs it: the CRL distribution-point scope check
// uses `Cow` and `vec!`, and under `std` those come from `std` instead.
// Both halves of the gate are needed under `-D warnings` — an
// `extern crate alloc` nothing uses is an `unused_extern_crates` error, so
// a looser gate fails the bare `--no-default-features` build.
//
// No `#[macro_use]` either, unlike `pkix-path`: this crate imports `vec`
// by path in the one module that needs it, and an unused `#[macro_use]` is
// itself an error.
#[cfg(all(not(feature = "std"), feature = "crl"))]
extern crate alloc;

#[cfg(test)]
#[path = "../tests/support/raw_cert.rs"]
pub(crate) mod raw_cert;

use pkix_path::TrustAnchor;
use x509_cert::{ext::pkix::crl::CrlReason, serial_number::SerialNumber};

/// Which kind of revocation source a certificate advertised none of,
/// carried by [`Error::NoRevocationCoverage`].
///
/// A certificate may advertise one, both or neither. A checker consults
/// one kind, so "no coverage" is always about that kind rather than
/// about revocation in general -- a certificate with an OCSP responder
/// and no CRL distribution point has coverage, just not the sort a
/// CRL-only checker can use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum RevocationSourceKind {
    /// No `cRLDistributionPoints` extension, or none carrying an HTTP
    /// URI this fetcher could use.
    Crl,
    /// No `authorityInfoAccess` `id-ad-ocsp` accessMethod, or none
    /// carrying an HTTP URI this fetcher could use.
    Ocsp,
}

impl core::fmt::Display for RevocationSourceKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Crl => f.write_str("CRL distribution point"),
            Self::Ocsp => f.write_str("OCSP responder"),
        }
    }
}

/// Which lookup CRL signer discovery performed, carried by
/// [`Error::CrlSignerNotFound`].
///
/// RFC 5280 §5.2.1 makes a CRL's `authorityKeyIdentifier` a SHOULD, so
/// discovery has two routes and which one it took determines what a
/// failure means. The distinction is not cosmetic: the two failures have
/// different fixes, and an operator reading only "signer not found"
/// cannot tell which they need.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum SignerLookup {
    /// The CRL carried an `authorityKeyIdentifier` `keyIdentifier`, and
    /// no certificate in the bundle carried a matching
    /// `subjectKeyIdentifier`.
    ///
    /// Discovery does **not** fall back to a DN match in this case, and
    /// that is deliberate: a bundle holding the right DN with the wrong
    /// key would otherwise hijack discovery, which is precisely what an
    /// AKI exists to prevent.
    KeyIdentifier,
    /// The CRL carried no `authorityKeyIdentifier` `keyIdentifier`, so
    /// discovery compared subject DNs against the CRL's issuer, and none
    /// matched.
    IssuerName,
}

/// Opaque wrapper around an underlying ASN.1 / DER error.
///
/// Re-exported from [`pkix_path::DerError`] so callers can match
/// [`Error::CrlParseError`] / [`Error::OcspParseError`] against the
/// same diagnostic type used by `pkix-path::Error::Der`. The wrapped
/// `der::Error` is internal; only the [`Display`] message is in the
/// public API. This insulates callers from semver-breaking changes
/// in the `der` crate's error variants and makes the type
/// cache-friendly (Clone + PartialEq + Eq + serde-friendly).
///
/// [`Display`]: core::fmt::Display
pub use pkix_path::DerError;

#[cfg(feature = "serde")]
mod crl_reason_serde {
    //! Serde shims for `Option<CrlReason>`. `CrlReason` is `repr(u32)`
    //! upstream with stable RFC 5280 §5.3.1 numeric codes; we serialize
    //! via the discriminant value. Unknown codes round-trip as `None`
    //! so older consumers stay forward-compatible with new revocation
    //! reasons that upstream adds.
    use serde::{Deserialize as _, Deserializer, Serializer};
    use x509_cert::ext::pkix::crl::CrlReason;

    /// Convert a `CrlReason` to its RFC 5280 §5.3.1 numeric code.
    const fn to_code(r: CrlReason) -> u32 {
        match r {
            CrlReason::Unspecified => 0,
            CrlReason::KeyCompromise => 1,
            CrlReason::CaCompromise => 2,
            CrlReason::AffiliationChanged => 3,
            CrlReason::Superseded => 4,
            CrlReason::CessationOfOperation => 5,
            CrlReason::CertificateHold => 6,
            CrlReason::RemoveFromCRL => 8,
            CrlReason::PrivilegeWithdrawn => 9,
            CrlReason::AaCompromise => 10,
        }
    }

    /// Inverse of [`to_code`]; returns `None` for unrecognised values
    /// so future reason codes round-trip non-destructively.
    const fn from_code(c: u32) -> Option<CrlReason> {
        match c {
            0 => Some(CrlReason::Unspecified),
            1 => Some(CrlReason::KeyCompromise),
            2 => Some(CrlReason::CaCompromise),
            3 => Some(CrlReason::AffiliationChanged),
            4 => Some(CrlReason::Superseded),
            5 => Some(CrlReason::CessationOfOperation),
            6 => Some(CrlReason::CertificateHold),
            8 => Some(CrlReason::RemoveFromCRL),
            9 => Some(CrlReason::PrivilegeWithdrawn),
            10 => Some(CrlReason::AaCompromise),
            _ => None,
        }
    }

    pub fn serialize_opt<S: Serializer>(v: &Option<CrlReason>, s: S) -> Result<S::Ok, S::Error> {
        use serde::Serialize as _;
        v.map(to_code).serialize(s)
    }

    pub fn deserialize_opt<'de, D: Deserializer<'de>>(d: D) -> Result<Option<CrlReason>, D::Error> {
        let opt = Option::<u32>::deserialize(d)?;
        Ok(opt.and_then(from_code))
    }
}

/// Reason a revocation check produced no determination.
///
/// Carried by [`Error::OutOfScope`] to identify which scope-mismatch case the
/// checker hit. Distinct from `Crl*Error` (parse / signature / validity
/// failures): an `OutOfScope` outcome is structurally well-formed but the
/// revocation source's stated scope excludes the certificate being checked.
///
/// Hard-fail callers should treat any `OutOfScope` as a failure (no
/// revocation determination was made). Soft-fail callers can match on the
/// reason and decide which scopes to tolerate (for example, treating
/// `CrlOnlyAttributeCerts` as "expected and tolerable" while still hard-failing
/// on `CrlOnlyCaCerts` when checking a CA certificate).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum OutOfScopeReason {
    /// The CRL's `IssuingDistributionPoint` extension has
    /// `onlyContainsAttributeCerts = true`. Attribute-certificate revocation
    /// is out of scope for `pkix-revocation` (RFC 5755 attribute certificates
    /// are handled by `pkix-ac`); the certificate being checked is a public-key
    /// certificate, so the CRL cannot apply.
    CrlOnlyAttributeCerts,
    /// The CRL's `IssuingDistributionPoint` extension has
    /// `onlyContainsUserCerts = true` but the certificate being checked is a
    /// CA certificate (`BasicConstraints` `cA = TRUE`).
    CrlOnlyUserCerts,
    /// The CRL's `IssuingDistributionPoint` extension has
    /// `onlyContainsCACerts = true` but the certificate being checked is not a
    /// CA certificate.
    CrlOnlyCaCerts,
    /// The CRL's `IssuingDistributionPoint` `distributionPoint` field does
    /// not match (or is incompatible with) any of the certificate's
    /// `cRLDistributionPoints` extension entries (RFC 5280 §6.3.3(b)(1)).
    ///
    /// This case covers two sub-conditions, which are not distinguished in
    /// the public API to avoid leaking implementation detail:
    ///
    /// 1. The CRL's IDP names a specific distribution point but the
    ///    certificate carries no `cRLDistributionPoints` extension at all.
    /// 2. Both sides name distribution points but no entry in the
    ///    certificate's CDP resolves to a name that intersects the IDP's
    ///    distributionPoint name.
    ///
    /// Hard-fail callers should treat this exactly like the other
    /// `OutOfScope` reasons: the CRL is structurally well-formed but does
    /// not cover the certificate, and a separate CRL/OCSP source must be
    /// consulted.
    CrlIdpDistributionPointMismatch,
    /// None of the certificate's `cRLDistributionPoints` entries names this
    /// CRL's issuer (RFC 5280 §6.3.3(b)(1)): a DP with a `cRLIssuer` field
    /// requires the CRL to be issued by that `cRLIssuer` and to be indirect
    /// (`IssuingDistributionPoint.indirectCRL`); a DP without one requires
    /// the CRL to be issued by the certificate's issuer.
    CrlDistributionPointIssuerMismatch,
    /// The CRL's `IssuingDistributionPoint` has `onlySomeReasons` that does
    /// not include every revocation reason, and the certificate is not listed
    /// on it. Such a CRL can show that a certificate *is* revoked, but not
    /// that it is not revoked for the remaining reasons (RFC 5280
    /// §6.3.3(d)/(k)). Combining several reason-partitioned CRLs is not
    /// implemented; consult a CRL that covers all reasons, or OCSP.
    CrlOnlySomeReasons,
}

impl core::fmt::Display for OutOfScopeReason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::CrlOnlyAttributeCerts => f.write_str(
                "CRL onlyContainsAttributeCerts=TRUE; subject is a public-key certificate",
            ),
            Self::CrlOnlyUserCerts => {
                f.write_str("CRL onlyContainsUserCerts=TRUE; subject is a CA certificate")
            }
            Self::CrlOnlyCaCerts => {
                f.write_str("CRL onlyContainsCACerts=TRUE; subject is an end-entity certificate")
            }
            Self::CrlIdpDistributionPointMismatch => f.write_str(
                "CRL IssuingDistributionPoint distributionPoint does not match the certificate's CRLDistributionPoints",
            ),
            Self::CrlDistributionPointIssuerMismatch => f.write_str(
                "no CRLDistributionPoints entry of the certificate names this CRL's issuer",
            ),
            Self::CrlOnlySomeReasons => f.write_str(
                "CRL covers only some revocation reasons (onlySomeReasons) and does not list the certificate",
            ),
        }
    }
}

/// Errors returned by revocation checking.
///
/// # Variant naming convention
///
/// Most variants carry a `Crl*` or `Ocsp*` prefix indicating which revocation
/// source produced the failure. Four variants intentionally do not:
///
/// - [`Error::Revoked`] applies to both CRL and OCSP outcomes; no prefix is
///   correct. This is what [`RevocationChecker::check_revocation`] returns
///   generically when a serial is found in either kind of response.
/// - [`Error::MalformedCertificate`] fires on the *subject* certificate being
///   checked (e.g., a missing serial number), not on the CRL or OCSP response.
/// - [`Error::DeltaCrlBaseMismatch`] uses `DeltaCrl*` rather than `CrlDelta*`
///   because the failure is scoped to the delta-CRL workflow — the prefix
///   reads as the noun phrase "delta CRL" rather than as a sub-namespace of
///   `Crl*`.
/// - [`Error::OutOfScope`] applies whenever a revocation source's stated
///   scope excludes the certificate being checked. Today only CRL `IDP`
///   scope mismatches produce this; the variant is named generically so that
///   future OCSP / SCT / OCSP-stapling scope-mismatch cases can reuse it
///   without an additional rename.
///
/// Renames are a semver break; do not "normalize" these without coordinating
/// a major version.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum Error {
    /// The certificate has been revoked.
    Revoked {
        /// Serial number of the revoked certificate (for logging/diagnostics).
        ///
        /// # Wire format under `serde`
        ///
        /// The DER encoding of the `CertificateSerialNumber` `INTEGER`,
        /// carried as **base64** by a human-readable serializer (JSON,
        /// TOML) and as **raw bytes** by a binary one (bincode, CBOR).
        /// `pkix_path::serde_der` decides that, keyed on
        /// `Serializer::is_human_readable`, and accepts either form on
        /// the way back in.
        ///
        /// Stated because the format is a contract the moment anyone
        /// persists an `Error` — an audit log, a cache file, an IPC
        /// message — and it was previously discoverable only by reading
        /// another crate's module. Two consequences worth knowing:
        /// the same value is bytes in one encoding and a string in
        /// another, so a consumer reading both must handle both; and
        /// because it is the DER `INTEGER`, a positive serial whose high
        /// bit is set carries a leading `0x00`, which is the encoding and
        /// not a stray byte.
        ///
        /// This couples the format to `pkix-path`'s choice, which is
        /// deliberate: the alternative is a second encoding of the same
        /// field maintained here, and two encodings of one serial number
        /// is how a cache written by one version is misread by another.
        #[cfg_attr(feature = "serde", serde(with = "pkix_path::serde_der"))]
        serial: SerialNumber,
        /// RFC 5280 §5.3.1 reason code from the CRL/OCSP entry, if present.
        /// `None` means no reason code was provided.
        #[cfg_attr(
            feature = "serde",
            serde(
                serialize_with = "crl_reason_serde::serialize_opt",
                deserialize_with = "crl_reason_serde::deserialize_opt"
            )
        )]
        reason_code: Option<CrlReason>,
    },

    /// The CRL validity window check failed.
    ///
    /// This covers two cases:
    /// - `now < thisUpdate`: the CRL is not yet valid (clock skew or future-dated CRL)
    /// - `now > nextUpdate`: the CRL has expired
    /// - `nextUpdate` absent: treated as expired (no expiry information means stale)
    CrlExpired,

    /// The CRL issuer name does not match the certificate's issuer.
    ///
    /// The CRL's `issuer` field must match the certificate's `issuer` field for the
    /// CRL to apply to that certificate. A mismatch indicates the wrong CRL was provided.
    CrlIssuerMismatch,

    /// The CRL signature did not verify against the issuer's SPKI.
    CrlSignatureInvalid,

    /// DER decoding of a CRL failed.
    CrlParseError(DerError),

    /// An OCSP response signature did not verify against the responder's key.
    OcspSignatureInvalid,

    /// The OCSP `ResponderId` does not match the expected issuer identity.
    ///
    /// Returned when the `byName` DN or `byKey` SHA-1 hash in the OCSP response
    /// does not match the issuer (or trust anchor) used for this check.
    ///
    /// - `byName`: the name in the `ResponderId` does not match the issuer's
    ///   subject DN (RFC 4518 comparison).
    /// - `byKey`: the hash in the `ResponderId` does not match SHA-1 of the
    ///   issuer's `subjectPublicKey` bit string (raw bytes, with tag, length,
    ///   and unused-bits prefix stripped — not SHA-1 of the full SPKI DER).
    ///
    /// This is a distinct failure from [`Error::OcspSignatureInvalid`]: the
    /// response may be cryptographically valid, but it was produced by a
    /// different responder than expected.
    OcspResponderIdMismatch,

    /// The OCSP response's `CertID` issuer hashes do not match the expected issuer.
    ///
    /// The `issuerNameHash` or `issuerKeyHash` field in a `SingleResponse`
    /// identifies which issuer the status assertion covers. A mismatch means
    /// the response was produced for a certificate from a *different* CA
    /// (or was tampered with) — it is not a responder-reported "unknown"
    /// status. Callers MUST NOT treat this error as "try another responder".
    OcspCertIdMismatch,

    /// The `issuer` argument passed to [`RevocationChecker::check_revocation`] is
    /// not the issuer of `cert`.
    ///
    /// This is a caller-contract violation: the subject DN of `issuer` does not
    /// match the issuer DN of `cert`. The OCSP response was not consulted.
    OcspIssuerCertMismatch,

    /// The OCSP responder returned an `unknown` status (hard-fail mode).
    OcspStatusUnknown,

    /// The OCSP response's validity window is in the past (stale) or absent.
    ///
    /// Returned in two cases:
    /// - `now > nextUpdate`: the `SingleResponse` has expired
    /// - `nextUpdate` absent: no freshness guarantee is available; treated as stale
    OcspExpired,

    /// DER decoding of an OCSP response failed.
    OcspParseError(DerError),

    /// The OCSP response is structurally invalid per RFC 6960 but DER-decodable.
    ///
    /// Currently returned in two cases:
    /// - `responseBytes` is absent in a `Successful` response (RFC 6960 §4.2.1)
    /// - `responseType` is not `id-pkix-ocsp-basic` (unrecognized response format)
    OcspMalformed,

    /// A delegated OCSP responder cert in the response's `certs` field
    /// lacks the `id-kp-OCSPSigning` Extended Key Usage (RFC 6960
    /// §4.2.2.2). Without this EKU the cert cannot legitimately sign OCSP
    /// responses, so the response is rejected.
    OcspResponderEkuMissing,

    /// A delegated OCSP responder cert's `ExtendedKeyUsage` extension is
    /// present but cannot be DER-decoded.
    ///
    /// Fail-closed: a malformed EKU on a candidate responder cert rejects
    /// the response rather than silently treating the cert as if it lacked
    /// the OCSPSigning purpose.
    OcspResponderEkuMalformed,

    /// A delegated OCSP responder cert was found whose ResponderId
    /// matches, but it was issued by a different CA than the certificate
    /// being checked.
    ///
    /// RFC 6960 §4.2.2.2 requires a "CA Designated Responder" cert to be
    /// issued directly by the CA whose certificates the responder asserts
    /// status for. A responder cert with the OCSPSigning EKU obtained
    /// from another CA could otherwise be used to forge revocation
    /// status claims on certs from a different CA.
    OcspResponderCertNotIssuedByCa,

    /// A delegated OCSP responder cert's validity period does not include
    /// the response's `producedAt` timestamp. The signing key was not
    /// authoritative when the response was generated.
    OcspResponderCertExpired,

    /// The CA-supplied signature on a delegated OCSP responder cert
    /// failed to verify against the issuer's SPKI.
    ///
    /// Distinct from [`Error::OcspSignatureInvalid`] (which is the
    /// response's own signature failing): this is the issuer-of-cert's
    /// signature on the responder cert's TBS, validated to confirm the
    /// responder cert was actually issued by the expected CA.
    OcspResponderCertSigInvalid,

    /// The CRL declares itself an indirect CRL (RFC 5280 §5.2.6:
    /// `IssuingDistributionPoint.indirectCRL = TRUE`) but the checker
    /// was constructed without a `cRLIssuer` certificate.
    ///
    /// Use [`crate::CrlChecker::new_with_crl_issuer`] (or its delta
    /// sibling) and supply the cert that actually signed the CRL.
    IndirectCrlIssuerMissing,

    /// The CRL does NOT declare itself an indirect CRL but the checker
    /// was constructed with a `cRLIssuer` certificate.
    ///
    /// This rejects the inverse of [`Error::IndirectCrlIssuerMissing`]:
    /// a caller asserting a separate CRL signer for what is actually a
    /// direct CRL signed by the cert's own issuer. Direct CRLs should
    /// be loaded via [`crate::CrlChecker::new`] / `with_delta`.
    IndirectCrlIssuerUnexpected,

    /// The CRL issuer certificate does not have the `cRLSign` bit set in
    /// its `KeyUsage` extension (RFC 5280 §6.3.3(f)).
    ///
    /// Returned when the certificate used to verify a CRL's signature has
    /// a `KeyUsage` extension present but the `cRLSign` bit (bit 6) is not
    /// asserted. An *absent* `KeyUsage` extension raises
    /// [`CrlSignerKeyUsageMissing`][Self::CrlSignerKeyUsageMissing]
    /// instead, which RFC 10007 introduced and which is a separate
    /// variant because the remediation differs: set the bit, versus add
    /// the extension.
    ///
    /// **Disambiguation:** [`pkix_path::Error::CrlSignMissing`] (same
    /// variant name, different crate) fires during *path validation* when
    /// an intermediate CA cert in the chain lacks `cRLSign` and the caller
    /// opted into [`pkix_path::ValidationPolicy::require_crl_sign_on_cas`].
    /// This variant fires during *CRL verification* when the CRL signer
    /// cert itself lacks `cRLSign`.
    ///
    /// [`pkix_path::Error::CrlSignMissing`]: https://docs.rs/pkix-path/latest/pkix_path/enum.Error.html#variant.CrlSignMissing
    CrlSignMissing,

    /// The CRL issuer certificate is an X.509 v3 certificate carrying no
    /// `KeyUsage` extension at all (RFC 5280 §6.3.3(f) as amended by
    /// [RFC 10007][rfc10007] §4).
    ///
    /// RFC 5280 §4.2.1.3 has always required a CRL issuer's certificate
    /// to assert `cRLSign`, but §6.3.3 step (f) only said to check the
    /// bit "if a key usage extension is present" — so a CRL issuer with
    /// no `KeyUsage` at all passed a conforming implementation of the
    /// original algorithm. RFC 10007 closes that: step (f) now reads
    /// "if the version of the CRL issuer's certificate is version 3
    /// (v3), then verify that the key usage extension is present and
    /// verify that the cRLSign bit is set."
    ///
    /// **v1 and v2 certificates are exempt**, and the exemption is in
    /// the document rather than a concession here: those versions have
    /// no extensions field, so there is nowhere for `KeyUsage` to live.
    /// A v1 or v2 CRL issuer therefore does not raise this error.
    ///
    /// # When you will see this on a CRL that used to verify
    ///
    /// RFC 10007 §5 anticipates it: a CA that issued CRL-signer
    /// certificates without `KeyUsage`, contrary to §4.2.1.3, will have
    /// its CRLs rejected by an implementation that applies the amended
    /// algorithm. The RFC's answer is that CAs should fix the profile
    /// ("It is RECOMMENDED that CAs include the keyUsage extension in
    /// certificates to be used for CRL verification"), and its fallback
    /// is a naming change rather than a relaxation of the check.
    ///
    /// A caller who must accept such a CRL anyway can supply no issuer
    /// certificate — [`CrlChecker::new`][crate::CrlChecker::new] runs no
    /// step (f) at all — and perform its own §6.3.3(f) determination
    /// using [`crl_signer`][crate::CrlChecker::crl_signer].
    ///
    /// [rfc10007]: https://www.rfc-editor.org/rfc/rfc10007#section-4
    CrlSignerKeyUsageMissing,

    /// The CRL carries no `cRLNumber` extension (RFC 5280 §5.2.3).
    ///
    /// > CRL issuers conforming to this profile MUST include this
    /// > extension in all CRLs and MUST mark this extension as
    /// > non-critical.
    ///
    /// Enforced because the number decides which CRL supersedes which,
    /// rather than being decorative. §5.2.3's own first paragraph says what it is for:
    /// the extension "allows users to easily determine when a particular
    /// CRL supersedes another CRL" and the numbers "support the
    /// identification of complementary complete CRLs and delta CRLs". A
    /// CRL that cannot be ordered against the issuer's other CRLs cannot
    /// be shown to be the current one, and the delta-CRL machinery in
    /// this crate compares numbers to decide whether a pairing is
    /// coherent — see [`DeltaCrlBaseMismatch`][Self::DeltaCrlBaseMismatch]
    /// and [`CrlNumberMismatch`][Self::CrlNumberMismatch].
    ///
    /// The precedent in this crate is `nextUpdate`: §5.1.2.5 leaves it
    /// optional in the ASN.1 and this checker treats its absence as
    /// [`CrlExpired`][Self::CrlExpired], because an indefinitely valid
    /// CRL would let a stale list suppress a revocation. Same shape, same
    /// answer.
    CrlNumberMissing,

    /// The CRL's `cRLNumber` extension is marked critical (RFC 5280
    /// §5.2.3, which requires it non-critical).
    ///
    /// Distinct from [`CrlNumberMissing`][Self::CrlNumberMissing] because
    /// the remediation differs: one CA has to add an extension, the other
    /// has to clear a bit.
    ///
    /// Note that this is *not* the §5.2 unknown-critical-extension rule —
    /// that one fires via
    /// [`CrlUnsupportedCriticalExtension`][Self::CrlUnsupportedCriticalExtension]
    /// and does not apply here, because `cRLNumber` is an extension this
    /// crate does process. §5.2.3's requirement is separate and is about
    /// the issuer's encoding rather than the verifier's capability.
    CrlNumberCritical,

    /// The certificate's serial number appears more than once in the
    /// CRL's `revokedCertificates` list.
    ///
    /// RFC 5280 §5.1.2.6 does not forbid a duplicate entry, so this is
    /// not a profile check. It is refused because the duplicate creates
    /// an ambiguity this code would otherwise resolve by position: entry
    /// lookup returns the **first** match, so a serial listed once with
    /// `removeFromCRL` and once with `keyCompromise` yields whichever the
    /// CA happened to encode first. Two CRLs with the same entries in a
    /// different order would give different answers about the same
    /// certificate.
    ///
    /// Scoped to the certificate being checked. A duplicate of some other
    /// serial changes nothing about this certificate's status, and
    /// refusing the whole CRL for it would be a CA/Browser Forum profile
    /// rule rather than an RFC 5280 one — see
    /// `pkix-lint/divergences.md`.
    CrlDuplicateSerial,

    /// Path-level CRL signer discovery (RFC 5280 §6.3.3(f)) could not
    /// locate a certificate in the caller-supplied bundle that signed
    /// the CRL.
    ///
    /// Returned by [`CrlChecker::new_with_signer_discovery`] when neither
    /// the CRL's `AuthorityKeyIdentifier` matches any bundle cert's
    /// `SubjectKeyIdentifier`, nor any bundle cert's subject DN matches
    /// the CRL's issuer DN. The caller must either supply a more
    /// complete bundle or use a different constructor.
    ///
    /// `looked_up_by` says which of the two lookups was attempted,
    /// because the remedy differs. A CRL that names a key identifier and
    /// finds none means the bundle lacks the certificate holding *that
    /// key* -- very likely a key rollover where the bundle still has the
    /// old certificate. A CRL that names no key identifier and finds no
    /// DN match means the bundle has no certificate from that CA at all.
    /// Without this a caller diagnosing "why did my bundle not work" had
    /// to re-parse the CRL and rebuild the search to find out which.
    ///
    /// [`CrlChecker::new_with_signer_discovery`]: crate::CrlChecker::new_with_signer_discovery
    CrlSignerNotFound {
        /// Which lookup discovery performed before giving up.
        looked_up_by: SignerLookup,
    },

    /// Path-level CRL signer discovery found a candidate cert in the
    /// bundle, but the candidate does not chain back to a self-signed
    /// (anchor-like) cert in the same bundle.
    ///
    /// Returned by [`CrlChecker::new_with_signer_discovery`]. This is
    /// the structural half of RFC 5280 §6.3.3(f)'s "chain back to a
    /// trust anchor" gate; it ensures the bundle is not missing the
    /// signer's CA path. Full RFC 5280 §6.1 signature/policy validation
    /// of the signer's chain is the responsibility of higher-layer
    /// composers such as `pkix-chain` and is intentionally not
    /// performed here.
    ///
    /// # Why this one carries no payload
    ///
    /// Unlike [`CrlSignerNotFound`](Self::CrlSignerNotFound), which says
    /// which lookup was attempted, this variant does not name the
    /// candidate it rejected or say how the walk failed — whether the
    /// signer's issuer is missing from the bundle, whether the walk hit
    /// a cycle, or whether it ran out of steps without reaching a
    /// self-signed terminator.
    ///
    /// Those three are genuinely different diagnoses and a payload
    /// naming them would be useful. It is not here because
    /// `reaches_self_signed` returns `bool`: giving it a richer return
    /// is the actual work, and doing half of it — a payload that only
    /// ever says "the walk failed" — would be surface without
    /// information. Carrying the candidate's DN would mean a `Name` in
    /// an error that must stay `Clone + PartialEq + Eq` and serde-able,
    /// so it would travel as DER bytes, which is a shape worth choosing
    /// deliberately rather than by default.
    ///
    /// [`CrlChecker::new_with_signer_discovery`]: crate::CrlChecker::new_with_signer_discovery
    CrlSignerNotTrusted,

    /// The certificate advertises no revocation source of the kind this
    /// checker consults, and the caller required one.
    ///
    /// Only produced when a caller has opted in: the default is to
    /// return `Ok(())`, because a certificate carrying no
    /// `cRLDistributionPoints` is not advertising CRL-based revocation
    /// and a CRL-only checker has nothing to say about it. That is what
    /// every widely deployed verifier does — CRLite, OCSP stapling and
    /// the browser revocation stacks all soft-fail on missing coverage —
    /// and changing the default would reject a large fraction of the
    /// public web.
    ///
    /// # Why the variant exists at all
    ///
    /// Because `Ok(())` cannot distinguish "checked, not revoked" from
    /// "could not check", and a caller who needs hard-fail revocation
    /// had no way to tell them apart. That is a real gap for a closed
    /// PKI — an enterprise or government hierarchy where every
    /// certificate is required to carry a distribution point, and one
    /// that does not is a misissuance rather than a certificate opting
    /// out.
    ///
    /// `HttpCrlFetcher::require_coverage` and
    /// `HttpOcspFetcher::require_coverage` turn it on, per fetcher, so a
    /// caller can be strict about CRLs and lenient about OCSP or the
    /// reverse. The variant names which kind was missing for that
    /// reason.
    NoRevocationCoverage {
        /// Which revocation source the certificate advertised none of.
        kind: RevocationSourceKind,
    },

    /// The base/delta CRL pair cannot be used together.
    ///
    /// Returned in any of these cases:
    /// - The supplied "base" CRL is itself a delta CRL (has a `deltaCRLIndicator`
    ///   extension) — RFC 5280 §5.2.4 requires a full CRL as the base.
    /// - The supplied "delta" CRL has no `deltaCRLIndicator` extension and is
    ///   therefore not a delta CRL at all.
    /// - The base and delta CRL have different issuers.
    /// - At check time: the delta's `IssuingDistributionPoint` is not
    ///   identical to the base CRL's (or only one of them has one), i.e. the
    ///   two CRLs have different scopes (RFC 5280 §6.3.3(c)(2)/(3)). This also
    ///   covers an indirect base CRL paired with a delta that is not declared
    ///   indirect.
    ///
    /// Note: when the delta's `BaseCRLNumber` exceeds the base CRL's `CRLNumber`
    /// (a staleness mismatch), [`Error::CrlNumberMismatch`] is returned instead.
    DeltaCrlBaseMismatch,

    /// The CRL's CRL number is lower than expected (base CRL must have a number
    /// ≥ the delta's `BaseCRLNumber`).
    CrlNumberMismatch,

    /// The CRL supplied as the complete CRL is a delta CRL (it carries a
    /// `deltaCRLIndicator` extension).
    ///
    /// A delta CRL lists only the changes since its base CRL, so on its own it
    /// can never establish "not revoked" (RFC 5280 §5.2.4 / §6.3.3). Supply it
    /// together with its base via [`CrlChecker::with_delta`].
    ///
    /// [`CrlChecker::with_delta`]: crate::CrlChecker::with_delta
    DeltaCrlAsComplete,

    /// The CRL (base or delta) carries a critical CRL extension (RFC 5280
    /// §5.2) or a critical CRL entry extension (§5.3) that this crate does
    /// not recognize, so the CRL MUST NOT be used to determine the status of
    /// any certificate.
    ///
    /// Recognized CRL extensions: authorityKeyIdentifier, issuerAltName,
    /// cRLNumber, deltaCRLIndicator, issuingDistributionPoint, freshestCRL,
    /// authorityInfoAccess. Recognized entry extensions: reasonCode,
    /// holdInstructionCode, invalidityDate, certificateIssuer.
    CrlUnsupportedCriticalExtension,

    /// A subject certificate's `BasicConstraints` extension is present but
    /// could not be DER-decoded.
    ///
    /// Returned when the IDP scope check (`onlyContainsCACerts` /
    /// `onlyContainsUserCerts`) cannot determine whether a CRL applies to
    /// `cert` because `cert`'s own `BasicConstraints` is malformed.
    /// This is a fail-closed alternative to silently treating the cert as
    /// not-a-CA (which would let CA-scoped CRLs be skipped for an actual CA).
    MalformedCertificate,

    /// The revocation source's stated scope excludes the certificate being
    /// checked, so the checker made **no determination** about its revocation
    /// status.
    ///
    /// This is distinct from "verified not-revoked" (the historic ambiguous
    /// `Ok(())` return that this variant replaces). Hard-fail callers should
    /// treat any `OutOfScope` as a failure; soft-fail callers can match on
    /// the [`OutOfScopeReason`] and decide which scopes to tolerate.
    ///
    /// Currently produced by [`CrlChecker`] for the
    /// `IssuingDistributionPoint` scope-flag mismatches in RFC 5280 §5.2.5
    /// (`onlyContainsAttributeCerts`, `onlyContainsUserCerts`, and
    /// `onlyContainsCACerts`), for distribution-point mismatches
    /// (RFC 5280 §6.3.3(b)), and for reason-partitioned CRLs
    /// (`onlySomeReasons`) that do not list the certificate. [`OcspChecker`] does **not** produce this
    /// variant: it returns [`Error::OcspStatusUnknown`] when no matching
    /// `SingleResponse` is found, which is its analogue of "not covered" and
    /// already fail-closed.
    ///
    /// [`CrlChecker`]: crate::CrlChecker
    /// [`OcspChecker`]: crate::OcspChecker
    OutOfScope(OutOfScopeReason),

    /// The checker does not implement
    /// [`RevocationChecker::check_revocation_against_anchor`], so the
    /// revocation status of the certificate issued directly by the trust
    /// anchor is unknown.
    ///
    /// This is what the default implementation of that method returns. It
    /// used to return `Ok(())` — "not revoked" — which meant a checker
    /// written with only `check_revocation` silently passed the
    /// certificate closest to the root, with no error, no log and no
    /// metric. Failing is the honest answer: the checker was not asked a
    /// question it could answer, so it must not claim the certificate is
    /// good.
    ///
    /// A checker that genuinely cannot speak for anchor-issued
    /// certificates should return this deliberately. A checker for which
    /// skipping is correct — [`NoRevocation`] is the example — should
    /// override the method and return `Ok(())` explicitly, so the choice
    /// is visible in its source rather than inherited.
    AnchorCheckUnsupported,

    /// All known sources for revocation data failed to produce a usable
    /// response.
    ///
    /// Returned by network-fetching adapters (`pkix-revocation-http`'s
    /// `HttpCrlFetcher` / `HttpOcspFetcher`, future LDAP / out-of-band
    /// adapters) when every URL extracted from the certificate failed
    /// either at the transport layer (network, TLS, HTTP error) or at
    /// the response layer (DER parse, signature, validity). The variant
    /// is intentionally generic so that revocation sources beyond HTTP
    /// can reuse it.
    ///
    /// Distinct from:
    /// - [`Error::Revoked`] — source reached and reports revoked
    /// - [`Error::OcspStatusUnknown`] — responder reached, reports unknown
    /// - [`Error::OutOfScope`] — structurally-valid response that does
    ///   not cover the certificate
    ///
    /// Hard-fail callers MUST reject the chain on this variant.
    /// Soft-fail callers MAY treat it permissively.
    ///
    /// `description` is a human-readable summary suitable for logs; it
    /// includes per-URL transport / status hints from the adapter. The
    /// shape is deliberately a `String` rather than structured data so
    /// the variant remains `Clone + PartialEq + Eq` (matching the rest
    /// of `Error`) without leaking adapter-specific types into the
    /// trait surface. Adapters surface structured failure information
    /// through their own APIs.
    ///
    /// The variant is feature-gated behind `std` because `String` is
    /// not available in the bare `no_std` build path. Network-fetching
    /// adapters all require `std` anyway, so no-std consumers never
    /// need to construct or match this variant.
    #[cfg(feature = "std")]
    #[cfg_attr(docsrs, doc(cfg(feature = "std")))]
    RevocationFetchFailed {
        /// Human-readable summary of the failures, one URL per line.
        description: String,
    },
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Revoked {
                serial,
                reason_code,
            } => match reason_code {
                Some(code) => write!(
                    f,
                    "certificate {serial} is revoked (reason {})",
                    crl_reason_name(*code)
                ),
                None => write!(f, "certificate {serial} is revoked"),
            },
            Self::CrlExpired => f.write_str("CRL validity window check failed"),
            Self::CrlIssuerMismatch => f.write_str("CRL issuer does not match certificate issuer"),
            Self::CrlSignatureInvalid => f.write_str("CRL signature is invalid"),
            Self::CrlParseError(e) => write!(f, "CRL parse error: {e}"),
            Self::OcspSignatureInvalid => f.write_str("OCSP response signature is invalid"),
            Self::OcspResponderIdMismatch => {
                f.write_str("OCSP ResponderId does not match the expected issuer identity")
            }
            Self::OcspCertIdMismatch => {
                f.write_str("OCSP CertID issuer hashes do not match the expected issuer")
            }
            Self::OcspIssuerCertMismatch => f.write_str(
                "issuer certificate subject DN does not match the certificate's issuer DN",
            ),
            Self::OcspStatusUnknown => f.write_str("OCSP responder returned unknown status"),
            Self::OcspExpired => f.write_str("OCSP response is stale or has no nextUpdate"),
            Self::OcspParseError(e) => write!(f, "OCSP response parse error: {e}"),
            Self::OcspMalformed => {
                f.write_str("OCSP response is structurally invalid (malformed per RFC 6960)")
            }
            Self::OcspResponderEkuMissing => f.write_str(
                "delegated OCSP responder cert lacks id-kp-OCSPSigning Extended Key Usage",
            ),
            Self::OcspResponderEkuMalformed => {
                f.write_str("delegated OCSP responder cert ExtendedKeyUsage extension is malformed")
            }
            Self::OcspResponderCertNotIssuedByCa => {
                f.write_str("delegated OCSP responder cert was not issued by the certificate's CA")
            }
            Self::OcspResponderCertExpired => f.write_str(
                "delegated OCSP responder cert validity does not include the response's producedAt",
            ),
            Self::OcspResponderCertSigInvalid => {
                f.write_str("CA signature on delegated OCSP responder cert is invalid")
            }
            Self::IndirectCrlIssuerMissing => f.write_str(
                "CRL declares indirectCRL=TRUE but no cRLIssuer certificate was provided",
            ),
            Self::IndirectCrlIssuerUnexpected => {
                f.write_str("cRLIssuer certificate was provided but the CRL is not indirect")
            }
            Self::CrlSignMissing => {
                f.write_str("CRL issuer KeyUsage does not include cRLSign (RFC 5280 §6.3.3(f))")
            }
            Self::CrlNumberMissing => f.write_str(
                "CRL carries no cRLNumber extension (RFC 5280 §5.2.3 requires one in \
                 all CRLs)",
            ),
            Self::CrlNumberCritical => f.write_str(
                "CRL cRLNumber extension is marked critical (RFC 5280 §5.2.3 requires \
                 it non-critical)",
            ),
            Self::CrlDuplicateSerial => f.write_str(
                "the certificate's serial number appears more than once in the CRL, so \
                 its status depends on entry order",
            ),
            Self::CrlSignerKeyUsageMissing => f.write_str(
                "CRL issuer is a v3 certificate with no KeyUsage extension \
                 (RFC 5280 §6.3.3(f) as amended by RFC 10007 §4)",
            ),
            Self::CrlSignerNotFound { looked_up_by } => write!(
                f,
                "CRL signer discovery found no candidate in the supplied bundle: {}",
                match looked_up_by {
                    SignerLookup::KeyIdentifier =>
                        "the CRL names a key identifier and no bundle certificate carries it",
                    SignerLookup::IssuerName =>
                        "the CRL names no key identifier and no bundle certificate's subject matches its issuer",
                }
            ),
            Self::CrlSignerNotTrusted => f.write_str(
                "discovered CRL signer does not chain back to a self-signed anchor in the supplied bundle",
            ),
            Self::NoRevocationCoverage { kind } => write!(
                f,
                "the certificate advertises no {kind} and coverage was required"
            ),
            Self::DeltaCrlBaseMismatch => f.write_str(
                "delta CRL cannot be combined with the base CRL (BaseCRLNumber, issuer or scope mismatch)",
            ),
            Self::CrlNumberMismatch => f.write_str("CRL number is lower than expected"),
            Self::DeltaCrlAsComplete => {
                f.write_str("a delta CRL was supplied where a complete CRL is required")
            }
            Self::CrlUnsupportedCriticalExtension => {
                f.write_str("CRL carries an unrecognized critical CRL or CRL entry extension")
            }
            Self::MalformedCertificate => f.write_str(
                "certificate BasicConstraints extension is present but cannot be decoded",
            ),
            Self::AnchorCheckUnsupported => f.write_str(
                "revocation checker does not implement the anchor-issued certificate check, \
                 so that certificate's revocation status is unknown",
            ),
            Self::OutOfScope(reason) => {
                write!(f, "revocation source out of scope: {reason}")
            }
            #[cfg(feature = "std")]
            Self::RevocationFetchFailed { description } => {
                write!(f, "revocation data fetch failed: {description}")
            }
        }
    }
}

/// Map a `CrlReason` variant to its RFC 5280 §5.3.1 camelCase name.
const fn crl_reason_name(r: CrlReason) -> &'static str {
    match r {
        CrlReason::Unspecified => "unspecified",
        CrlReason::KeyCompromise => "keyCompromise",
        CrlReason::CaCompromise => "cACompromise",
        CrlReason::AffiliationChanged => "affiliationChanged",
        CrlReason::Superseded => "superseded",
        CrlReason::CessationOfOperation => "cessationOfOperation",
        CrlReason::CertificateHold => "certificateHold",
        CrlReason::RemoveFromCRL => "removeFromCRL",
        CrlReason::PrivilegeWithdrawn => "privilegeWithdrawn",
        CrlReason::AaCompromise => "aACompromise",
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::CrlParseError(e) | Self::OcspParseError(e) => Some(e),
            _ => None,
        }
    }
}

/// Result alias for this crate.
pub type Result<T> = core::result::Result<T, Error>;

/// Pluggable revocation checking.
///
/// Called once per certificate in the chain, in leaf-to-issuer order,
/// after path signature validation has succeeded.
///
/// Implement this trait to plug CRL, OCSP, or a custom revocation mechanism
/// into `pkix_chain::verify_chain`. Use [`NoRevocation`] for offline or
/// embedded environments.
/// # Implementing this trait
///
/// Implementors MUST provide [`RevocationChecker::check_revocation`].
///
/// Implementors that want **full-chain** revocation coverage — i.e., revocation
/// checking for every certificate including the one issued directly by a trust
/// anchor — MUST also override
/// [`RevocationChecker::check_revocation_against_anchor`]. The default
/// implementation skips the check silently; forgetting to override it will
/// leave the anchor-issued certificate unchecked with no compile error or
/// runtime warning.
pub trait RevocationChecker {
    /// Check whether `cert` has been revoked.
    ///
    /// - `cert`   — the certificate being checked
    /// - `issuer` — the certificate that issued `cert` (signature-validated)
    ///
    /// # Return value
    ///
    /// `Ok(())` means **verified not-revoked**: the revocation source covers
    /// this certificate and the serial number was not found in the revoked
    /// list. This is an unambiguous "not revoked" determination.
    ///
    /// "Not covered" — i.e., the revocation source's scope excludes the
    /// certificate so no determination was made — surfaces as
    /// <code>Err([Error::OutOfScope]([OutOfScopeReason]))</code> for CRL
    /// scope-flag mismatches and as
    /// <code>Err([Error::OcspStatusUnknown])</code> for OCSP responses with no
    /// matching `SingleResponse`. Hard-fail callers should treat both as
    /// failures; soft-fail callers can match on the specific variant /
    /// reason and decide which non-determinations to tolerate.
    ///
    /// # Errors
    ///
    /// - [`Error::Revoked`] — the certificate's serial number appears in the
    ///   CRL's or OCSP response's revoked list.
    /// - [`Error::CrlExpired`] — the CRL has passed its `nextUpdate` timestamp.
    /// - [`Error::OcspMalformed`] — the OCSP response is structurally invalid or
    ///   its validity window check failed.
    /// - [`Error::OcspStatusUnknown`] — no matching `SingleResponse` covered
    ///   the certificate (OCSP-side "not covered").
    /// - [`Error::OutOfScope`] — a CRL `IssuingDistributionPoint` scope flag
    ///   excludes the certificate being checked (CRL-side "not covered").
    /// - Other [`Error`] variants for parse failures, signature verification
    ///   failures, or structural constraint violations.
    fn check_revocation(&self, cert: &Certificate, issuer: &Certificate) -> crate::Result<()>;

    /// Check whether `cert` (issued directly by a trust anchor) has been revoked.
    ///
    /// Called by `verify_chain` for the last certificate in the chain — the one
    /// whose issuer is a [`TrustAnchor`] rather than another certificate in the
    /// chain. For example, in the chain `[leaf, intermediate_CA]` this method is
    /// called with `cert = intermediate_CA` and `anchor` set to the matched anchor.
    ///
    /// **The default implementation fails**, returning
    /// [`Error::AnchorCheckUnsupported`]. Override it to check revocation
    /// for certificates issued directly by a trust anchor — typically by
    /// verifying the CA's CRL or OCSP response against the anchor's public
    /// key — or, if skipping is genuinely what you want, override it to
    /// return `Ok(())` so that choice is visible in your own source.
    ///
    /// `CrlChecker`, `OcspChecker` and the fetchers in
    /// `pkix-revocation-http` all check properly. [`NoRevocation`]
    /// overrides it to return `Ok(())`, because skipping every check is
    /// its entire purpose.
    ///
    /// # Security
    ///
    /// The default used to return `Ok(())`, and that was the defect. `Ok`
    /// from a revocation checker means "not revoked", so an implementor
    /// who wrote only [`check_revocation`](Self::check_revocation)
    /// silently passed the certificate closest to the root — no error, no
    /// log, no metric, and nothing in the type system to notice. The
    /// documentation warned about it at length, which is not a substitute
    /// for the behaviour being safe.
    ///
    /// Failing closed inverts that. A checker that was never asked a
    /// question it could answer does not get to answer it favourably: the
    /// status is unknown, so the caller is told so and decides. The
    /// environments the old default existed for — embedded, offline,
    /// short-lived certificates with no anchor-level revocation data — are
    /// served by overriding with `Ok(())`, which costs four lines and
    /// records the decision where a reader will find it.
    ///
    /// # Errors
    ///
    /// The default always returns [`Error::AnchorCheckUnsupported`]; override this method
    /// to enable error-returning revocation checks.
    fn check_revocation_against_anchor(
        &self,
        _cert: &Certificate,
        _anchor: &TrustAnchor,
    ) -> crate::Result<()> {
        Err(Error::AnchorCheckUnsupported)
    }
}

/// A no-op revocation checker that always reports certificates as not revoked.
///
/// Use this when:
/// - Running in embedded / offline environments with no revocation infrastructure
/// - Revocation is enforced at a higher layer
/// - In tests and development environments
///
/// # Security note
///
/// `NoRevocation` does **not** consult CRLs or OCSP. A revoked certificate
/// will pass validation. Only use this when your threat model permits
/// unenforced revocation (e.g., closed networks, short-lived certificates,
/// hardware attestation where issuance itself is the control).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct NoRevocation;

impl RevocationChecker for NoRevocation {
    #[inline]
    fn check_revocation(&self, _cert: &Certificate, _issuer: &Certificate) -> crate::Result<()> {
        Ok(())
    }

    /// Overridden to say so explicitly.
    ///
    /// The trait's default fails closed with
    /// [`Error::AnchorCheckUnsupported`], which is right for a checker
    /// that forgot the method and wrong for this one: skipping every
    /// check is the entire meaning of `NoRevocation`. Inheriting the
    /// default would turn "check nothing" into "fail on the
    /// anchor-issued certificate".
    #[inline]
    fn check_revocation_against_anchor(
        &self,
        _cert: &Certificate,
        _anchor: &TrustAnchor,
    ) -> crate::Result<()> {
        Ok(())
    }
}

#[cfg(feature = "crl")]
mod crl;
#[cfg(feature = "crl")]
mod signer_discovery;
#[cfg(feature = "crl")]
#[cfg_attr(docsrs, doc(cfg(feature = "crl")))]
pub use crl::{CrlChecker, check_revocation_with_crls, crl_applies_to};
#[cfg(feature = "crl")]
#[cfg_attr(docsrs, doc(cfg(feature = "crl")))]
pub use signer_discovery::discover_crl_signer;

#[cfg(feature = "ocsp")]
mod ocsp;
#[cfg(feature = "ocsp")]
#[cfg_attr(docsrs, doc(cfg(feature = "ocsp")))]
pub use ocsp::OcspChecker;

// --- Upstream types this crate's public API names ---------------------------
//
// Re-exported so a caller never declares `x509-cert` or `der` themselves, and
// so an upstream major bump is "update the pkix crates" rather than lockstep
// coordination across every direct dependency. These are re-exported rather
// than wrapped because a caller reads their fields: there is nothing to wrap
// them in that is not a reimplementation of x509-cert. Contrast `DerError`,
// which a caller only reads a message from and which is therefore opaque.
// AGENTS.md non-negotiable #9 has the rule.
pub use der::Decode;
pub use der::asn1::ObjectIdentifier;
pub use x509_cert::Certificate;

// ---------------------------------------------------------------------------
// Send + Sync compile-time assertions (AGENTS.md non-negotiable #6, PKIX-2l0v.2)
// ---------------------------------------------------------------------------

const _: fn() = || {
    fn _assert_send_sync<T: Send + Sync>() {}
    _assert_send_sync::<Error>();
};

/// Error rendering: every variant says something, and no two say the same
/// thing.
///
/// `std`, not bare `test`: `to_string` needs `alloc`, which this crate pulls
/// in only for some feature combinations.
///
/// # Why this is worth its length
///
/// These messages are what an operator reading a log line has. A `Display`
/// impl that writes nothing renders an error that says a revocation check
/// failed and not why -- and nothing else in the suite looks at the text,
/// so both impls here could have been `Ok(())`, and `crl_reason_name` could
/// have returned one string for every reason.
///
/// Distinctness carries as much weight as non-emptiness. Thirty-one arms
/// written by hand is thirty-one chances to paste the neighbouring message,
/// and a duplicate renders two different failures identically while every
/// non-emptiness check passes.
#[cfg(all(test, feature = "std"))]
mod display_tests {
    use super::{Error, OutOfScopeReason, crl_reason_name};
    use x509_cert::ext::pkix::crl::CrlReason;
    use x509_cert::serial_number::SerialNumber;

    fn der_error() -> crate::DerError {
        crate::DerError::new(der::Error::from(der::ErrorKind::Failed))
    }

    fn serial() -> SerialNumber {
        SerialNumber::new(&[0x07]).expect("a one-byte serial is in range")
    }

    /// Asserts each rendering is non-empty and unlike every other.
    fn each_renders_distinctly<T: core::fmt::Display + core::fmt::Debug>(values: &[T]) {
        let mut seen: Vec<(String, String)> = Vec::new();
        for value in values {
            let text = value.to_string();
            assert!(!text.is_empty(), "{value:?} renders as nothing");
            if let Some((other, _)) = seen.iter().find(|(_, t)| t == &text) {
                panic!("{value:?} renders exactly like {other}: {text:?}");
            }
            seen.push((format!("{value:?}"), text));
        }
    }

    #[test]
    fn every_out_of_scope_reason_renders_distinctly() {
        each_renders_distinctly(&[
            OutOfScopeReason::CrlOnlyAttributeCerts,
            OutOfScopeReason::CrlOnlyUserCerts,
            OutOfScopeReason::CrlOnlyCaCerts,
            OutOfScopeReason::CrlIdpDistributionPointMismatch,
            OutOfScopeReason::CrlDistributionPointIssuerMismatch,
            OutOfScopeReason::CrlOnlySomeReasons,
        ]);
    }

    #[test]
    fn every_error_variant_renders_distinctly() {
        each_renders_distinctly(&[
            Error::Revoked {
                serial: serial(),
                reason_code: None,
            },
            Error::Revoked {
                serial: serial(),
                reason_code: Some(CrlReason::KeyCompromise),
            },
            Error::CrlExpired,
            Error::CrlIssuerMismatch,
            Error::CrlSignatureInvalid,
            Error::CrlParseError(der_error()),
            Error::OcspSignatureInvalid,
            Error::OcspResponderIdMismatch,
            Error::OcspCertIdMismatch,
            Error::OcspIssuerCertMismatch,
            Error::OcspStatusUnknown,
            Error::OcspExpired,
            Error::OcspParseError(der_error()),
            Error::OcspMalformed,
            Error::OcspResponderEkuMissing,
            Error::OcspResponderEkuMalformed,
            Error::OcspResponderCertNotIssuedByCa,
            Error::OcspResponderCertExpired,
            Error::OcspResponderCertSigInvalid,
            Error::IndirectCrlIssuerMissing,
            Error::IndirectCrlIssuerUnexpected,
            Error::CrlSignMissing,
            Error::CrlSignerKeyUsageMissing,
            Error::CrlNumberMissing,
            Error::CrlNumberCritical,
            Error::CrlDuplicateSerial,
            Error::CrlSignerNotFound {
                looked_up_by: crate::SignerLookup::KeyIdentifier,
            },
            Error::CrlSignerNotFound {
                looked_up_by: crate::SignerLookup::IssuerName,
            },
            Error::CrlSignerNotTrusted,
            Error::DeltaCrlBaseMismatch,
            Error::CrlNumberMismatch,
            Error::DeltaCrlAsComplete,
            Error::CrlUnsupportedCriticalExtension,
            Error::MalformedCertificate,
            Error::OutOfScope(OutOfScopeReason::CrlOnlySomeReasons),
            Error::AnchorCheckUnsupported,
            Error::RevocationFetchFailed {
                description: "http://ocsp.example: connection refused".to_owned(),
            },
        ]);
    }

    /// `CrlParseError` and `OcspParseError` render the same inner text, so
    /// the one thing that keeps them apart is the prefix each arm writes.
    #[test]
    fn the_two_parse_errors_are_told_apart_by_their_prefix() {
        let crl = Error::CrlParseError(der_error()).to_string();
        let ocsp = Error::OcspParseError(der_error()).to_string();
        assert_ne!(
            crl, ocsp,
            "a reader must be able to tell which parser failed"
        );
        assert!(crl.starts_with("CRL"), "got {crl:?}");
        assert!(ocsp.starts_with("OCSP"), "got {ocsp:?}");
    }

    /// Every RFC 5280 §5.3.1 reason has its own camelCase name.
    ///
    /// The names are written out here rather than compared to the function's
    /// own output, so the table is an independent oracle: this is the
    /// spelling that reaches a log line, and `cACompromise` and
    /// `aACompromise` are the RFC's own capitalisation rather than a typo.
    #[test]
    fn every_crl_reason_has_its_rfc_name() {
        const NAMES: [(CrlReason, &str); 10] = [
            (CrlReason::Unspecified, "unspecified"),
            (CrlReason::KeyCompromise, "keyCompromise"),
            (CrlReason::CaCompromise, "cACompromise"),
            (CrlReason::AffiliationChanged, "affiliationChanged"),
            (CrlReason::Superseded, "superseded"),
            (CrlReason::CessationOfOperation, "cessationOfOperation"),
            (CrlReason::CertificateHold, "certificateHold"),
            (CrlReason::RemoveFromCRL, "removeFromCRL"),
            (CrlReason::PrivilegeWithdrawn, "privilegeWithdrawn"),
            (CrlReason::AaCompromise, "aACompromise"),
        ];
        for (reason, name) in NAMES {
            assert_eq!(crl_reason_name(reason), name, "for {reason:?}");
        }
    }

    /// A parse error exposes the DER error underneath it.
    ///
    /// `Display` interpolates the inner error, so a reader of the message
    /// loses nothing when `source` returns `None` -- but a caller walking
    /// the chain to find the `der::Error` does, and that is the only
    /// structured handle on what the parser objected to.
    #[test]
    fn the_parse_errors_expose_their_der_error_as_a_source() {
        use core::error::Error as _;

        for e in [
            Error::CrlParseError(der_error()),
            Error::OcspParseError(der_error()),
        ] {
            assert!(
                e.source().is_some(),
                "{e:?} must expose the DER error underneath it"
            );
        }
        assert!(
            Error::CrlExpired.source().is_none(),
            "a variant with nothing underneath it has no source"
        );
    }
}
