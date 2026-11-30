//! RFC 5280 conformance lints.
//!
//! This module ships [`Lint`] implementations that enforce structural and
//! semantic rules from [RFC 5280][rfc5280]. Each lint is keyed by an OSCAL
//! Control-id-shaped identifier (`rfc5280-<section>`) and cites the
//! relevant section in its rustdoc.
//!
//! The lints here are intentionally lean and parameterless except where
//! the underlying RFC explicitly admits an operator-tunable threshold;
//! see [`Rfc5280MaxSerialLengthLint`] for the first such case.
//!
//! [rfc5280]: https://www.rfc-editor.org/rfc/rfc5280
//!
//! # A malformed extension is one lint's finding, not every reader's
//!
//! A lint whose rule is about an extension's *contents* has to decode
//! the extension first, and the decode can fail. Exactly one lint
//! reports that: [`Rfc5280ExtensionSyntaxLint`], whose rule is RFC 5280
//! §4.2's requirement that an `extnValue` be the DER encoding of the
//! type its `extnID` names. Every other lint in this crate, and in
//! `pkix-lint-cabf`, returns [`LintResult::NotApplicable`] — a lint
//! about contents has nothing to say about contents it cannot read.
//!
//! It went the other way first, with each reading lint reporting its own
//! `Error`, and the argument for that was real: a consumer who registers
//! one lint and nothing else still hears about a malformed extension,
//! where `NotApplicable` would let it pass silently. The measurement
//! under PKIX-64rb decided against it. One malformed `subjectAltName`
//! drew a finding from each of the six lints that read it, and the
//! counts stopped meaning what the ids said — of the 567 findings
//! `rfc5280.cert.san.dnsname_syntax` recorded over x509-limbo's 39,975
//! certificates, 506 were "could not evaluate" rather than "bad
//! dNSName", nearly all of them the BetterTLS name-constraints suite
//! planting `GeneralName` context tags 13 and 15 on purpose.
//!
//! The silent-miss worry is answered better by the lint that now fires:
//! its id means "this extension is malformed", so one finding says one
//! thing. What a consumer gives up is hearing it without registering
//! that lint, so **a profile that bundles any content lint must bundle
//! `rfc5280.cert.extensions.syntax` too**. The three profiles in this
//! workspace that bundle content lints all do:
//! `pkix_profiles::BasicTlsProfile`, `pkix_profiles::BasicSmimeProfile`
//! and `pkix_profiles_cabf::WebPkiProfile`.
//!
//! What it bought, measured over the same 39,975 certificates after the
//! change:
//!
//! | | before | after |
//! |---|---:|---:|
//! | `rfc5280.cert.san.dnsname_syntax` | 567 | 49 |
//! | `cabf.br.tls.san.required` | 1,493 | 975 |
//! | `rfc5280.cert.extensions.syntax` | — | 519 |
//! | all lints, every certificate | 6,407 | 5,887 |
//!
//! 1,039 findings about 519 certificates became 519 findings about 519
//! certificates, and `rfc5280.cert.san.dnsname_syntax` now reports 49
//! malformed `dNSName`s and nothing else. The 519 are 518 certificates
//! whose `subjectAltName` does not decode and one whose
//! `authorityInfoAccess` does not; across the other fifteen extensions
//! in the table, every certificate in the corpus decodes, so the wider
//! coverage cost no false positives.
//!
//! # Provenance
//!
//! Added in PKIX-9vnx.6.4 as the demonstration vehicle for the
//! [`Lint::parameters`] / [`Lint::set_parameter`] OSCAL Parameter
//! mechanism. CABF-shaped lints now live in the `pkix-lint-cabf`
//! crate ([`cabf_tls_br`][cabf_tls_br]); project policy (see workspace
//! `AGENTS.md` and the PKIX-amgn / PKIX-9vnx alignment epics) is that
//! RFC-conformance lints stay in `pkix-lint` while CA/B Forum policy
//! lints live in `pkix-lint-cabf`.
//!
//! [cabf_tls_br]: https://docs.rs/pkix-lint-cabf/latest/pkix_lint_cabf/cabf_tls_br/

use std::borrow::Cow;

use der::{asn1::ObjectIdentifier, Decode as _};
use x509_cert::Certificate;

use crate::{
    cert::{asserts_ca, find_extension, is_self_issued, is_unsigned_certificate},
    truncate_for_detail, Lint, LintParameter, LintResult, ParameterError, Scope, Severity,
    SubjectKind,
};

// ---------------------------------------------------------------------------
// OID constants (RFC 5280 §4.2.1 — standard certificate extensions)
// ---------------------------------------------------------------------------

/// `BasicConstraints` extension OID — RFC 5280 §4.2.1.9.
const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");

/// `ExtendedKeyUsage` extension OID — RFC 5280 §4.2.1.12.
const OID_EXTENDED_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");

/// `SubjectAltName` extension OID — RFC 5280 §4.2.1.6.
const OID_SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");

/// id-kp-serverAuth — RFC 5280 §4.2.1.12 (TLS WWW server authentication).
const ID_KP_SERVER_AUTH: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");

/// `AuthorityKeyIdentifier` extension OID — RFC 5280 §4.2.1.1.
const OID_AUTHORITY_KEY_IDENTIFIER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.35");

/// `SubjectKeyIdentifier` extension OID — RFC 5280 §4.2.1.2.
const OID_SUBJECT_KEY_IDENTIFIER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");

/// `KeyUsage` extension OID — RFC 5280 §4.2.1.3.
const OID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");

/// `NameConstraints` extension OID — RFC 5280 §4.2.1.10.
const OID_NAME_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.30");

/// `AuthorityInfoAccess` extension OID — RFC 5280 §4.2.2.1.
const OID_AUTHORITY_INFO_ACCESS: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.1");

// The remaining RFC 5280 §4.2.1 / §4.2.2 certificate extensions. No lint
// here reads their contents; `Rfc5280ExtensionSyntaxLint` checks that
// they decode, which is a rule about every extension RFC 5280 defines
// and not only the ones this crate happens to have a content lint for.

/// `CertificatePolicies` extension OID — RFC 5280 §4.2.1.4.
const OID_CERTIFICATE_POLICIES: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.32");

/// `PolicyMappings` extension OID — RFC 5280 §4.2.1.5.
const OID_POLICY_MAPPINGS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.33");

/// `IssuerAltName` extension OID — RFC 5280 §4.2.1.7.
const OID_ISSUER_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.18");

/// `SubjectDirectoryAttributes` extension OID — RFC 5280 §4.2.1.8.
const OID_SUBJECT_DIRECTORY_ATTRIBUTES: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.9");

/// `PolicyConstraints` extension OID — RFC 5280 §4.2.1.11.
const OID_POLICY_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.36");

/// `CRLDistributionPoints` extension OID — RFC 5280 §4.2.1.13.
const OID_CRL_DISTRIBUTION_POINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.31");

/// `InhibitAnyPolicy` extension OID — RFC 5280 §4.2.1.14.
const OID_INHIBIT_ANY_POLICY: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.54");

/// `FreshestCRL` extension OID — RFC 5280 §4.2.1.15.
const OID_FRESHEST_CRL: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.46");

/// `SubjectInfoAccess` extension OID — RFC 5280 §4.2.2.2.
const OID_SUBJECT_INFO_ACCESS: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.11");

// ---------------------------------------------------------------------------
// rfc5280.cert.serial_number.max_octets
// ---------------------------------------------------------------------------

/// RFC 5280 §4.1.2.2: serialNumber must not exceed 20 octets.
///
/// > Conforming CAs MUST NOT use serialNumber values longer than 20
/// > octets.  Conforming CAs MUST NOT use the value zero for the
/// > serialNumber field.
///
/// This lint enforces the upper-bound clause. The 20-octet cap is the
/// default; operators may tighten it (e.g., to model a more restrictive
/// in-house issuance policy) or set it to 21 to switch to the
/// unsigned-value reading documented below. The accepted range is
/// `1..=21` — anything outside is rejected by both
/// [`Self::with_max_octets`] (panics) and [`Lint::set_parameter`]
/// (returns [`ParameterError::InvalidValue`]). PKIX-7f92.5 closed the
/// path that previously accepted nonsense values (max-octets=64,
/// max-octets=usize::MAX) and silently weakened the RFC baseline;
/// operators who genuinely want a wider cap should wire their own
/// `Lint` impl rather than relaxing this lint's contract.
///
/// # Encoded-content interpretation
///
/// "20 octets" in RFC 5280 §4.1.2.2 is ambiguous between two readings:
///
/// 1. **Encoded INTEGER content** (length of the DER INTEGER value
///    octets, including any leading `0x00` sign-padding byte required
///    by DER for positive values whose high bit is set).
/// 2. **Unsigned-value length** (length of the unsigned integer
///    representation after stripping the sign-padding byte).
///
/// These differ by 1 octet when the unsigned high bit is set: a
/// 20-byte unsigned value of the form `0x80..` encodes to a 21-byte
/// INTEGER content (`0x00 0x80 ..`). Both readings are defensible, and
/// x509-cert itself acknowledges the ambiguity — its `SerialNumber`
/// type rejects 21-byte values on construction (encoder side, the
/// unsigned-value reading) but accepts up to 21 bytes on decode
/// (permissive of the encoded-content reading).
///
/// **This lint uses the encoded-content reading**, matching the
/// dominant community interpretation (zlint, pkilint) and the literal
/// text of the RFC ("serialNumber values" naturally referring to the
/// encoded field value). Under this reading, a CA that issues a
/// 20-byte unsigned high-bit-set serial — encoded as 21 octets — is
/// flagged non-conforming. Operators wanting the unsigned-value
/// reading can override `max-octets` to 21.
///
/// The mechanism is direct: `x509_cert::SerialNumber::as_bytes()` is
/// backed by `der::asn1::Int::as_bytes()`, which returns the decoded
/// INTEGER content bytes unchanged (it strips leading `0xFF` sign
/// extension for negative values but does NOT strip leading `0x00`
/// sign padding for positive values). The lint compares this length
/// to `max_octets` directly. The DER round-trip test below empirically
/// confirms this behavior on a hand-crafted 21-byte-content serial.
///
/// # OSCAL parameters
///
/// | id            | label                                            | default |
/// |---------------|--------------------------------------------------|--------:|
/// | `max-octets`  | Maximum allowed serial number length in octets   | `20`    |
///
/// # Provenance
///
/// First parametric Lint added under PKIX-9vnx.6.4. Doubles as the
/// pkix-lint built-in fixture that tests OSCAL parameter overrides.
/// Encoded-content interpretation locked in under PKIX-7f92.2 with a
/// negative-path test that exercises a 21-byte-content serial.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rfc5280MaxSerialLengthLint {
    max_octets: usize,
    parameters: Vec<LintParameter>,
}

impl Default for Rfc5280MaxSerialLengthLint {
    fn default() -> Self {
        // RFC 5280 §4.1.2.2 baseline cap.
        Self::with_max_octets(20)
    }
}

/// Valid range for `max-octets`: `1..=21`. The lower bound (1) is
/// mandated by RFC 5280 §4.1.2.2 (positive non-zero serials); a
/// 0-cap rejects every cert. The upper bound (21) accommodates both
/// readings of "20 octets" the RFC tolerates (see the
/// `Encoded-content interpretation` section of the lint rustdoc):
/// 20 for the encoded-content reading (the lint's default), 21 for
/// the unsigned-value reading that an operator may prefer.
///
/// Values outside this range are rejected by both constructor paths
/// to prevent silent misconfiguration (PKIX-7f92.5, PKIX-7f92.39).
/// Operators wanting a substantially wider or narrower cap (an
/// in-house policy that diverges from RFC 5280) should wire their
/// own [`Lint`] impl rather than relaxing this lint's contract.
const MAX_OCTETS_RANGE: std::ops::RangeInclusive<usize> = 1..=21;

/// Shared validator for the `max-octets` parameter. Returns a typed
/// error reason string suitable for either the
/// [`ParameterError::InvalidValue`] reason field or a `panic!` message.
fn validate_max_octets(value: usize) -> Result<(), String> {
    if MAX_OCTETS_RANGE.contains(&value) {
        Ok(())
    } else {
        Err(format!(
            "max-octets must be in the range {}..={} (got {value}); \
             RFC 5280 §4.1.2.2 mandates serials of 1..=20 octets (encoded-content reading) \
             or 1..=21 octets (unsigned-value reading). Wire a custom Lint impl for wider/narrower bounds.",
            MAX_OCTETS_RANGE.start(),
            MAX_OCTETS_RANGE.end(),
        ))
    }
}

impl Rfc5280MaxSerialLengthLint {
    /// Construct the lint with an explicit `max_octets` cap.
    ///
    /// Equivalent to calling [`Default::default`] followed by
    /// [`Lint::set_parameter`] with id `"max-octets"`; provided as a typed
    /// constructor for callers configuring the lint at compile time.
    ///
    /// # Panics
    ///
    /// Panics if `max_octets` is outside the valid range `1..=21`
    /// (see `MAX_OCTETS_RANGE` for the rationale on each bound).
    /// PKIX-7f92.5 / PKIX-7f92.39 closed the two-paths-different-
    /// validation gap by routing both this constructor and
    /// [`Lint::set_parameter`] through the same range check. The panic
    /// here matches [`crate::LintRunner::new`]'s panic-on-duplicate-id
    /// precedent: an out-of-range constant at compile time is a
    /// programmer bug, not a runtime input.
    ///
    /// Operators who genuinely need a wider or narrower bound should
    /// wire their own [`Lint`] impl rather than weakening this lint's
    /// RFC-baseline contract.
    #[must_use]
    pub fn with_max_octets(max_octets: usize) -> Self {
        if let Err(reason) = validate_max_octets(max_octets) {
            panic!("Rfc5280MaxSerialLengthLint::with_max_octets: {reason}");
        }
        let parameters = vec![LintParameter {
            id: Cow::Borrowed("max-octets"),
            label: Cow::Borrowed("Maximum allowed serial number length in octets"),
            default_value: Cow::Borrowed("20"),
        }];
        Self {
            max_octets,
            parameters,
        }
    }

    /// Current `max_octets` cap. Useful for round-trip OSCAL emit tests.
    #[must_use]
    pub fn max_octets(&self) -> usize {
        self.max_octets
    }
}

impl Lint for Rfc5280MaxSerialLengthLint {
    fn id(&self) -> &'static str {
        "rfc5280.cert.serial_number.max_octets"
    }

    fn citation(&self) -> &'static str {
        "RFC 5280 §4.1.2.2"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Any
    }

    fn title(&self) -> &str {
        "Certificate serialNumber must not exceed 20 octets"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc5280-4.1.2.2")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.2")
    }

    fn parameters(&self) -> &[LintParameter] {
        &self.parameters
    }

    fn set_parameter(&mut self, id: &str, value: &str) -> Result<(), ParameterError> {
        match id {
            "max-octets" => {
                let parsed: usize = value.parse().map_err(|_| ParameterError::InvalidValue {
                    id: id.to_owned(),
                    reason: format!("expected non-negative integer, got '{value}'"),
                })?;
                validate_max_octets(parsed).map_err(|reason| ParameterError::InvalidValue {
                    id: id.to_owned(),
                    reason,
                })?;
                self.max_octets = parsed;
                Ok(())
            }
            other => Err(ParameterError::UnknownParameter(other.to_owned())),
        }
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        // `SerialNumber::as_bytes` is backed by `der::asn1::Int::as_bytes`,
        // which returns the decoded INTEGER content bytes — including any
        // leading `0x00` sign-padding byte present in the wire encoding
        // (positive values whose high bit is set). The lint uses the
        // encoded-content reading of RFC 5280 §4.1.2.2 "20 octets"; see the
        // `Encoded-content interpretation` section on this struct's
        // rustdoc, and the DER round-trip negative-path test below.
        let len = cert.tbs_certificate().serial_number().as_bytes().len();
        let cap = self.max_octets;
        if len > cap {
            // Dynamic detail (Cow::Owned): include the actual length so
            // the audit trail attributes the failure to a specific value.
            LintResult::error(format!(
                "certificate serialNumber is {len} octets, exceeds cap of {cap} octets"
            ))
        } else {
            LintResult::Pass
        }
    }
}

// ---------------------------------------------------------------------------
// rfc5280.cert.bc.leaf_not_ca
// ---------------------------------------------------------------------------

/// RFC 5280 §4.2.1.9: end-entity certificates MUST NOT assert `cA=TRUE`.
///
/// > The cA boolean indicates whether the certified public key may be used
/// > to verify certificate signatures.  If the cA boolean is not asserted,
/// > then the keyCertSign bit in the key usage extension MUST NOT be
/// > asserted.  If the basic constraints extension is not present in a
/// > version 3 certificate, or the extension is present but the cA boolean
/// > is not asserted, then the certified public key MUST NOT be used to
/// > verify certificate signatures.
///
/// The complement of `pkix_lint_cabf::cabf_tls_br::BcCaFlagLint`, which
/// requires `cA=TRUE` on intermediate CAs. This lint requires `cA=FALSE`
/// (or `BasicConstraints` absent, which has the same meaning per the spec)
/// on end-entity (`SubjectKind::Leaf`) certificates.
///
/// # Behavior
///
/// - `BasicConstraints` extension absent → `Pass` (defaults to cA=FALSE).
/// - `BasicConstraints` present with cA=FALSE → `Pass`.
/// - `BasicConstraints` present with cA=TRUE → `Error`.
/// - `BasicConstraints` extension value is not decodable →
///   `NotApplicable`. The lint cannot confirm cA=FALSE, and
///   `rfc5280.cert.extensions.syntax` reports the decode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc5280BasicConstraintsCaLeafLint;

impl Lint for Rfc5280BasicConstraintsCaLeafLint {
    fn id(&self) -> &'static str {
        "rfc5280.cert.bc.leaf_not_ca"
    }

    fn citation(&self) -> &'static str {
        "RFC 5280 §4.2.1.9"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Leaf
    }

    fn title(&self) -> &str {
        "End-entity certificate must not assert BasicConstraints.cA=TRUE"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc5280-4.2.1.9")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        // No extensions at all is fine: BasicConstraints is implicitly absent
        // and defaults to cA=FALSE per the spec.
        let Some(extensions) = cert.tbs_certificate().extensions() else {
            return LintResult::Pass;
        };

        // BasicConstraints absent is the same as cA=FALSE.
        let Some(bc_ext) = extensions
            .iter()
            .find(|e| e.extn_id == OID_BASIC_CONSTRAINTS)
        else {
            return LintResult::Pass;
        };

        match x509_cert::ext::pkix::BasicConstraints::from_der(bc_ext.extn_value.as_bytes()) {
            Ok(bc) => {
                if bc.ca {
                    LintResult::error(
                        "end-entity certificate asserts BasicConstraints.cA=TRUE; \
                         only CA certificates may assert cA",
                    )
                } else {
                    LintResult::Pass
                }
            }
            // The decode itself is `rfc5280.cert.extensions.syntax`'s to
            // report (PKIX-64rb): a lint about an extension's contents has
            // nothing to say about contents it cannot read.
            Err(_) => LintResult::NotApplicable,
        }
    }
}

// ---------------------------------------------------------------------------
// rfc5280.cert.eku.server_auth
// ---------------------------------------------------------------------------

/// RFC 5280 §4.2.1.12: TLS server end-entity certificates MUST assert
/// `id-kp-serverAuth` in `ExtendedKeyUsage`.
///
/// > KeyPurposeId ::= OBJECT IDENTIFIER
/// >
/// > -- TLS WWW server authentication
/// > -- Key usage bits that may be consistent: digitalSignature,
/// > -- keyEncipherment or keyAgreement
/// > id-kp-serverAuth             OBJECT IDENTIFIER ::= { id-kp 1 }
///
/// # RFC 5280 does not require this, and the id says otherwise
///
/// This lint was written as "the RFC-conformance variant of the CA/B
/// Forum [`cabf.br.tls.eku.server_auth`][cabf-eku] lint — identical
/// logic, RFC 5280 citation". There is no RFC 5280 rule for it to be
/// the variant of.
///
/// §4.2.1.12 **defines** `id-kp-serverAuth` and says what an
/// application does with an `extendedKeyUsage` that is present. Every
/// requirement in the section is of that kind: "if the extension is
/// present, then the certificate MUST only be used for one of the
/// purposes indicated", "MUST be processed independently", "SHOULD NOT
/// mark this extension as critical if anyExtendedKeyUsage is present".
/// None of them requires a certificate to carry a particular purpose,
/// and `id-kp-serverAuth` appears nowhere in RFC 5280 outside two ASN.1
/// module definitions. The section even says the extension "MAY, at the
/// option of the certificate issuer, be either critical or
/// non-critical" — it is optional throughout.
///
/// The requirement that a TLS server certificate assert
/// `id-kp-serverAuth` comes from CA/B Forum BR §7.1.2.7.10, which is
/// where [`cabf.br.tls.eku.server_auth`][cabf-eku] cites it. That lint
/// is the one with a document behind it.
///
/// So this lint enforces a real rule under a citation that does not
/// support it, and `PKIX-s519` holds what to do about the id. It is
/// left in place rather than silently deleted because
/// `BasicTlsProfile` registers it and operators may have it in a
/// deviation file; what is corrected here is the claim.
///
/// The lint is leaf-only because EKU on intermediates is constrained by
/// the chain-walking name-space (RFC 5280 §4.2.1.12 second paragraph)
/// and is checked at path-validation time, not as a leaf shape
/// requirement.
///
/// [cabf-eku]: https://docs.rs/pkix-lint-cabf/latest/pkix_lint_cabf/cabf_tls_br/struct.EkuServerAuthLint.html
///
/// # Use-case applicability — operator contract
///
/// This lint is **use-case specific** to TLS server certificates.
/// Registering it against arbitrary leaves produces false-positive
/// `Error` findings on S/MIME, code-signing, OCSP-responder, or any
/// other non-TLS-server end-entity certificate.
///
/// **Operators MUST register this lint only through a use-case-specific
/// [`LintProfile`][crate::LintProfile] that bundles it with other
/// TLS-server lints (SAN dNSName, etc.).**
/// `pkix_profiles::BasicTlsProfile` is the canonical bundler. There is no
/// "generic rfc5280-conformance" bundle that mixes this lint with
/// `Rfc8551EkuEmailProtectionLint` or `Rfc8398SmimeSanLint`: those four
/// lints assert mutually-exclusive shape requirements (no leaf cert
/// satisfies all four simultaneously) and must be selected by use case.
///
/// The lint trait deliberately does not encode use case in its type
/// signature; use-case selection is the `LintProfile` bundle's
/// responsibility. See [`crate::Lint`] trait rustdoc for the contract.
///
/// # Behavior
///
/// - `ExtendedKeyUsage` extension absent → `Error`.
/// - `ExtendedKeyUsage` present and contains `id-kp-serverAuth` → `Pass`.
/// - `ExtendedKeyUsage` present but does not contain `id-kp-serverAuth` →
///   `Error`.
/// - `ExtendedKeyUsage` extension value is not decodable →
///   `NotApplicable`; `rfc5280.cert.extensions.syntax` reports the decode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc5280EkuServerAuthLint;

impl Lint for Rfc5280EkuServerAuthLint {
    fn id(&self) -> &'static str {
        "rfc5280.cert.eku.server_auth"
    }

    fn citation(&self) -> &'static str {
        "RFC 5280 §4.2.1.12"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Leaf
    }

    fn title(&self) -> &str {
        "TLS server certificate must include id-kp-serverAuth EKU"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc5280-4.2.1.12")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        let Some(extensions) = cert.tbs_certificate().extensions() else {
            return LintResult::error(
                "leaf certificate has no extensions; ExtendedKeyUsage absent",
            );
        };

        let Some(eku_ext) = extensions
            .iter()
            .find(|e| e.extn_id == OID_EXTENDED_KEY_USAGE)
        else {
            return LintResult::error("ExtendedKeyUsage extension absent from leaf certificate");
        };

        match x509_cert::ext::pkix::ExtendedKeyUsage::from_der(eku_ext.extn_value.as_bytes()) {
            Ok(eku) => {
                if eku.0.contains(&ID_KP_SERVER_AUTH) {
                    LintResult::Pass
                } else {
                    LintResult::error(
                        "ExtendedKeyUsage does not include id-kp-serverAuth (1.3.6.1.5.5.7.3.1)",
                    )
                }
            }
            // `rfc5280.cert.extensions.syntax` reports the decode
            // (PKIX-64rb).
            Err(_) => LintResult::NotApplicable,
        }
    }
}

// ---------------------------------------------------------------------------
// rfc5280.cert.san.required_when_subject_empty
// ---------------------------------------------------------------------------

/// RFC 5280 §4.2.1.6: certificates with an empty subject MUST include a
/// critical `subjectAltName` extension.
///
/// > If the subject field contains an empty sequence, then the issuing CA
/// > MUST include a subjectAltName extension that is marked as critical.
///
/// The lint enforces both clauses on certificates whose Subject is the
/// zero-length `RDNSequence`:
///
/// 1. `subjectAltName` MUST be present.
/// 2. The `subjectAltName` extension MUST be marked `critical`.
///
/// Certificates with a non-empty Subject are out of scope (`Pass`) — the
/// criticality of SAN on those is governed by separate rules (RFC 5280
/// §4.2.1.6 says SAN SHOULD be marked non-critical when the Subject is
/// also present; that SHOULD-clause is not covered here).
///
/// # Behavior
///
/// - Subject non-empty → `Pass` (this lint does not apply).
/// - Subject empty, `SubjectAltName` extension absent → `Error`.
/// - Subject empty, `SubjectAltName` present but not critical → `Error`.
/// - Subject empty, `SubjectAltName` present and critical → `Pass`.
///
/// # Provenance
///
/// Filed under PKIX-9vnx.9.2.1.1 as one of the three RFC-conformance
/// lints deferred from the initial PKIX-9vnx.9.2.1 batch. No
/// empty-Subject certificate exists in the workspace fixture corpus and
/// none is needed: the lint verifies no signature, so the tests splice
/// an empty `RDNSequence` and the SAN shape they want into a decoded
/// fixture and re-encode it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc5280SanRequiredWhenSubjectEmptyLint;

impl Lint for Rfc5280SanRequiredWhenSubjectEmptyLint {
    fn id(&self) -> &'static str {
        "rfc5280.cert.san.required_when_subject_empty"
    }

    fn citation(&self) -> &'static str {
        "RFC 5280 §4.2.1.6"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Any
    }

    fn title(&self) -> &str {
        "Empty-subject certificate must include a critical subjectAltName"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc5280-4.2.1.6")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        // The lint is conditional on an empty Subject. Non-empty Subjects
        // are out of scope here — they Pass even if SAN is absent.
        if !cert.tbs_certificate().subject().is_empty() {
            return LintResult::Pass;
        }

        let Some(extensions) = cert.tbs_certificate().extensions() else {
            return LintResult::error(
                "empty-subject certificate has no extensions; \
                 RFC 5280 §4.2.1.6 requires a critical subjectAltName",
            );
        };

        let Some(san_ext) = extensions
            .iter()
            .find(|e| e.extn_id == OID_SUBJECT_ALT_NAME)
        else {
            return LintResult::error(
                "empty-subject certificate omits subjectAltName; \
                 RFC 5280 §4.2.1.6 requires it to be present and critical",
            );
        };

        if !san_ext.critical {
            return LintResult::error(
                "empty-subject certificate carries subjectAltName but it is not marked critical; \
                 RFC 5280 §4.2.1.6 requires the extension to be critical when the Subject is empty",
            );
        }

        LintResult::Pass
    }
}

// ---------------------------------------------------------------------------
// rfc5280.cert.signature.algorithm_match
// ---------------------------------------------------------------------------

/// RFC 5280 §4.1.1.2: outer `signatureAlgorithm` MUST equal inner
/// `tbsCertificate.signature`.
///
/// > This field MUST contain the same algorithm identifier as the
/// > signature field in the sequence tbsCertificate (Section 4.1.2.3).
/// > The contents of the optional parameters field will vary according to
/// > the algorithm identified.  This field is used as a redundant
/// > consistency check.
///
/// The two `AlgorithmIdentifier` values are compared structurally: the
/// algorithm OID and the optional parameters field must both match. The
/// comparison uses x509-cert's `AlgorithmIdentifier` `PartialEq` impl,
/// which compares both the OID and the encoded parameters value.
///
/// # Note on NULL vs absent parameters
///
/// RFC 4055 §2.1 mandates a NULL parameters value for RSA-PKCS1 signature
/// algorithms; some real-world certificates omit the parameters entirely.
/// This lint reports such intra-certificate inconsistency: if the outer
/// `signatureAlgorithm` has `parameters: NULL` and the inner
/// `tbsCertificate.signature` has `parameters: absent` (or vice versa),
/// the lint fires `Error`. That is the correct reading of §4.1.1.2's
/// "MUST contain the same algorithm identifier" wording — the redundancy
/// check exists precisely to catch encoder bugs that produce non-matching
/// outer/inner identifiers.
///
/// # Behavior
///
/// - Outer and inner `AlgorithmIdentifier` byte-equal → `Pass`.
/// - Otherwise → `Error` with both OIDs in the detail string.
///
/// # x509-cert representation
///
/// `x509_cert::AlgorithmIdentifier` is `AlgorithmIdentifier<Any>` where
/// `Any` owns a `(Tag, BytesOwned)` pair. The derived `PartialEq`
/// compares the OID and the `Option<Any>` field pairwise: `Some(Null)`
/// and `None` differ at the `Option` discriminant; `Some(Null)` and
/// `Some(other)` differ in the inner `Any`'s tag/value bytes. Decoding
/// preserves the `Option` distinction — the field's `DecodeValue` impl
/// reads the OPTIONAL directly without normalizing absent to `Some(Null)`.
/// The negative-path tests below lock this behavior in.
///
/// # Provenance
///
/// Filed under PKIX-9vnx.9.2.1.1 as one of three deferred lints from the
/// PKIX-9vnx.9.2.1 batch. Negative-path tests added under PKIX-7f92.3
/// construct mismatched-AlgorithmIdentifier certs in-memory and via DER
/// round-trip; both lock the lint's `Error` behavior on the three
/// distinguishable mismatch cases (OID mismatch, parameters absent vs
/// NULL, parameters NULL vs absent).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc5280SignatureAlgorithmMatchLint;

impl Lint for Rfc5280SignatureAlgorithmMatchLint {
    fn id(&self) -> &'static str {
        "rfc5280.cert.signature.algorithm_match"
    }

    fn citation(&self) -> &'static str {
        "RFC 5280 §4.1.1.2"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Any
    }

    fn title(&self) -> &str {
        "Outer signatureAlgorithm must equal tbsCertificate.signature"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc5280-4.1.1.2")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc5280#section-4.1.1.2")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        let outer = cert.signature_algorithm();
        let inner = cert.tbs_certificate().signature();
        if outer == inner {
            LintResult::Pass
        } else {
            LintResult::error(format!(
                "outer signatureAlgorithm ({}) does not match \
                 tbsCertificate.signature ({}); \
                 RFC 5280 §4.1.1.2 requires both to be identical",
                outer.oid, inner.oid
            ))
        }
    }
}

// ---------------------------------------------------------------------------
// Shared helpers for the §4.2.1 / §4.2.2 extension lints
//
// The spec-neutral certificate predicates these lints also need
// (`find_extension`, `is_self_issued`, `asserts_ca`) live in
// [`crate::cert`], because `pkix-lint-cabf`'s lints need the same three
// and a second copy of `is_self_issued` in particular would be free to
// drift from this one.
// ---------------------------------------------------------------------------

/// Check a DNS name against the "preferred name syntax" of RFC 1034
/// §3.5 as modified by RFC 1123 §2.1, which RFC 5280 §4.2.1.6 requires
/// of a `dNSName`:
///
/// > The name MUST be in the "preferred name syntax", as specified by
/// > Section 3.5 of \[RFC1034\] and as modified by Section 2.1 of
/// > \[RFC1123\].
///
/// Returns the reason for the first violation found, or `Ok(())`.
///
/// The syntax, after RFC 1123 §2.1 drops RFC 1034's requirement that a
/// label begin with a letter: a name is a non-empty sequence of
/// period-separated labels; each label is 1 to 63 octets of ASCII
/// letters, digits and hyphens; no label begins or ends with a hyphen;
/// and the whole name is at most 253 octets. RFC 5280 §4.2.1.6 adds one
/// explicit prohibition of its own, that `" "` must not be used, which
/// the empty-label rule would otherwise miss because a space is not a
/// period.
///
/// # The wildcard deviation
///
/// With `allow_wildcard`, a first label of exactly `*` is accepted. The
/// preferred name syntax does not permit `*`, and RFC 5280 does not
/// bless wildcard certificates anywhere; RFC 6125 §6.4.3 and the CA/B
/// Forum Baseline Requirements do, and the public web PKI issues them
/// in volume. A lint that read §4.2.1.6 literally here would report an
/// `Error` on a large fraction of every real corpus, which is not a
/// finding — it is noise that trains an operator to ignore the lint.
///
/// The deviation is deliberately narrow: `*` is accepted only as the
/// entire first label of a name that has further labels under it.
/// `*.example.com` passes; `*foo.example.com`, `foo.*.example.com`,
/// `www.*` and a bare `*` do not. Partial-label and non-leading
/// wildcards are forbidden by RFC 6125 §6.4.3 as well, and a bare `*`
/// is a wildcard with nothing beneath it:
///
/// > The client SHOULD NOT attempt to match a presented identifier in
/// > which the wildcard character comprises a label other than the
/// > left-most label.
///
/// so accepting it would have the lint bless a name that matches
/// everything.
///
/// `allow_wildcard` is `false` for a `nameConstraints` base, where no
/// spec permits a wildcard and the corresponding `GeneralSubtree`
/// already means "this name and everything under it".
fn check_preferred_name_syntax(name: &str, allow_wildcard: bool) -> Result<(), String> {
    if name.is_empty() {
        return Err("the name is the empty string".to_owned());
    }
    if name == " " {
        return Err(
            "the name is a single space, which RFC 5280 §4.2.1.6 rules out by name".to_owned(),
        );
    }
    if name.len() > 253 {
        return Err(format!(
            "the name is {} octets long; a domain name is at most 253",
            name.len()
        ));
    }

    // A wildcard needs a name under it, so `*` alone is not one.
    let label_count = name.split('.').count();
    for (i, label) in name.split('.').enumerate() {
        let position = i + 1;
        if allow_wildcard && i == 0 && label == "*" && label_count > 1 {
            continue;
        }
        if label.is_empty() {
            return Err(format!(
                "label {position} is empty; the preferred name syntax has no \
                 empty labels, so a leading period, a trailing period and a \
                 doubled period are all ruled out"
            ));
        }
        if label.len() > 63 {
            return Err(format!(
                "label {position} is {} octets long; a label is at most 63",
                label.len()
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!(
                "label {position} (\"{}\") begins or ends with a hyphen",
                truncate_for_detail(label)
            ));
        }
        if let Some(bad) = label
            .chars()
            .find(|c| !c.is_ascii_alphanumeric() && *c != '-')
        {
            return Err(format!(
                "label {position} (\"{}\") contains {bad:?}; the preferred \
                 name syntax allows only ASCII letters, digits and hyphens",
                truncate_for_detail(label)
            ));
        }
    }

    Ok(())
}

/// Decode the `nameConstraints` extension of `cert`, if it has one that
/// decodes.
///
/// `None` covers both no extension and an extension whose value is not
/// a decodable `NameConstraints`. The two are different defects, and
/// neither is a defect the callers here are about: both mean there are
/// no constraints to inspect, and the undecodable one belongs to
/// [`Rfc5280ExtensionSyntaxLint`] (PKIX-64rb).
fn decode_name_constraints(cert: &Certificate) -> Option<x509_cert::ext::pkix::NameConstraints> {
    let ext = find_extension(cert, OID_NAME_CONSTRAINTS)?;
    x509_cert::ext::pkix::NameConstraints::from_der(ext.extn_value.as_bytes()).ok()
}

// ---------------------------------------------------------------------------
// rfc5280.cert.aki.required
// ---------------------------------------------------------------------------

/// RFC 5280 §4.2.1.1: every certificate a conforming CA issues carries
/// an `authorityKeyIdentifier` with a `keyIdentifier`, unless it is
/// self-issued.
///
/// > The keyIdentifier field of the authorityKeyIdentifier extension
/// > MUST be included in all certificates generated by conforming CAs
/// > to facilitate certification path construction.  There is one
/// > exception; where a CA distributes its public key in the form of a
/// > "self-signed" certificate, the authority key identifier MAY be
/// > omitted.
///
/// The rule is about the `keyIdentifier` *field*, not about the
/// extension, so an `authorityKeyIdentifier` carrying only
/// `authorityCertIssuer` and `authorityCertSerialNumber` fails this
/// lint as surely as an absent extension does.
///
/// # Behavior
///
/// - Issuer and subject are the same name → `NotApplicable`. This is
///   the RFC's own exception, applied on the weaker self-*issued* test
///   rather than self-*signed*: see [`is_self_issued`] for why a
///   certificate-scope lint cannot check the signature, and why
///   erring toward `NotApplicable` is the right direction for a lint
///   whose finding would otherwise be unfalsifiable.
/// - The certificate is unsigned in the [RFC 9925][rfc9925] §3.1 sense
///   → `NotApplicable`. §3.3 amends RFC 5280 §4.2.1.1 itself: "This
///   document updates \[RFC5280\] to also permit omitting the authority
///   key identifier in unsigned certificates." This is a second
///   exception and not a reading of the first — RFC 9925 §3.2 says an
///   unsigned certificate "is not considered self-signed or
///   self-issued", and its short placeholder-issuer form is not even
///   structurally self-issued, so without §3.3 this lint would report a
///   certificate for omitting an extension the document defining it
///   says to omit. See [`is_unsigned_certificate`].
/// - `authorityKeyIdentifier` absent → `Error`.
/// - Present, decodable, `keyIdentifier` absent → `Error`.
/// - Present, not decodable → `NotApplicable`;
///   `rfc5280.cert.extensions.syntax` reports the decode.
/// - Present with a `keyIdentifier` → `Pass`.
///
/// # What this lint does not check
///
/// Whether the `keyIdentifier` *matches* anything. RFC 5280 §4.2.1.2
/// requires it to equal the issuer's `subjectKeyIdentifier`, which
/// needs the issuer's certificate and so is out of reach at
/// [`Scope::Certificate`]. The one case a single certificate settles is
/// a self-issued CA, where the issuer is the certificate itself; CA/B
/// Forum BR §7.1.2.1.3 states that case as its own requirement and
/// `pkix_lint_cabf::cabf_tls_br::AkiRootProfileLint` checks it.
///
/// [rfc9925]: https://www.rfc-editor.org/rfc/rfc9925#section-3.3
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc5280AkiRequiredLint;

impl Lint for Rfc5280AkiRequiredLint {
    fn id(&self) -> &'static str {
        "rfc5280.cert.aki.required"
    }

    fn citation(&self) -> &'static str {
        "RFC 5280 §4.2.1.1"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Any
    }

    fn title(&self) -> &str {
        "Certificates that are not self-issued must carry an authorityKeyIdentifier keyIdentifier"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc5280-4.2.1.1")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.1")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        // RFC 5280 §4.2.1.1's own exception, and RFC 9925 §3.3's
        // amendment to it. The second is not a reading of the first: an
        // unsigned certificate is explicitly "not considered
        // self-signed or self-issued" (RFC 9925 §3.2), so without the
        // amendment the placeholder-issuer form would be reported for
        // omitting an extension the RFC that defines it says to omit.
        if is_self_issued(cert) || is_unsigned_certificate(cert) {
            return LintResult::NotApplicable;
        }

        let Some(ext) = find_extension(cert, OID_AUTHORITY_KEY_IDENTIFIER) else {
            return LintResult::error(
                "certificate has no authorityKeyIdentifier extension; RFC 5280 \
                 §4.2.1.1 requires the keyIdentifier field in every certificate \
                 a conforming CA issues, and this certificate is neither \
                 self-issued nor unsigned",
            );
        };

        match x509_cert::ext::pkix::AuthorityKeyIdentifier::from_der(ext.extn_value.as_bytes()) {
            Ok(aki) => {
                if aki.key_identifier.is_some() {
                    LintResult::Pass
                } else {
                    LintResult::error(
                        "authorityKeyIdentifier is present but carries no \
                         keyIdentifier field; RFC 5280 §4.2.1.1 requires that \
                         field specifically, not merely the extension",
                    )
                }
            }
            // `rfc5280.cert.extensions.syntax` reports the decode
            // (PKIX-64rb).
            Err(_) => LintResult::NotApplicable,
        }
    }
}

// ---------------------------------------------------------------------------
// rfc5280.cert.ski.required
// ---------------------------------------------------------------------------

/// RFC 5280 §4.2.1.2: every CA certificate carries a
/// `subjectKeyIdentifier`.
///
/// > To facilitate certification path construction, this extension MUST
/// > appear in all conforming CA certificates, that is, all certificates
/// > including the basic constraints extension (Section 4.2.1.9) where
/// > the value of cA is TRUE.
///
/// The RFC states the applicability test in the same sentence as the
/// requirement, and this lint uses exactly that test — `cA=TRUE` in a
/// present `basicConstraints` — rather than the chain position the
/// runner passes. A certificate asserting `cA=TRUE` owes a
/// `subjectKeyIdentifier` whether or not anybody is currently treating
/// it as a CA, and a certificate that does not assert it owes nothing
/// here even if it arrived in an intermediate's slot.
///
/// # Behavior
///
/// - `basicConstraints` absent, or present with `cA=FALSE`, or present
///   and malformed → `NotApplicable`.
/// - `cA=TRUE` and `subjectKeyIdentifier` absent → `Error`.
/// - `cA=TRUE` and `subjectKeyIdentifier` present → `Pass`.
///
/// The extension's *value* is not decoded. The requirement is that the
/// extension appear; a `subjectKeyIdentifier` whose value is not a
/// decodable `KeyIdentifier` is a different defect, and reporting it
/// under this id would make "SKI required" mean two things.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc5280SkiRequiredLint;

impl Lint for Rfc5280SkiRequiredLint {
    fn id(&self) -> &'static str {
        "rfc5280.cert.ski.required"
    }

    fn citation(&self) -> &'static str {
        "RFC 5280 §4.2.1.2"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::IntermediateCa
    }

    fn title(&self) -> &str {
        "CA certificates must carry a subjectKeyIdentifier"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc5280-4.2.1.2")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.2")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        if !asserts_ca(cert) {
            return LintResult::NotApplicable;
        }
        if find_extension(cert, OID_SUBJECT_KEY_IDENTIFIER).is_some() {
            LintResult::Pass
        } else {
            LintResult::error(
                "certificate asserts BasicConstraints.cA=TRUE but has no \
                 subjectKeyIdentifier extension; RFC 5280 §4.2.1.2 requires it \
                 in all conforming CA certificates",
            )
        }
    }
}

// ---------------------------------------------------------------------------
// rfc5280.cert.nc.ca_only
// ---------------------------------------------------------------------------

/// RFC 5280 §4.2.1.10: `nameConstraints` belongs only in a CA
/// certificate.
///
/// > The name constraints extension, which MUST be used only in a CA
/// > certificate, indicates a name space within which all subject names
/// > in subsequent certificates in a certification path MUST be located.
///
/// The criticality of the extension makes no difference: the rule is
/// about where the extension may appear, not about how it is flagged.
/// A relying party that honours a non-critical `nameConstraints` on an
/// end-entity certificate would be constraining a name space with no
/// subsequent certificates in it; one that ignores it is carrying a
/// field the issuer had no business writing. Both are the issuer's
/// defect, and both are reported.
///
/// # Behavior
///
/// - `nameConstraints` absent → `Pass`.
/// - `nameConstraints` present on a `SubjectKind::Leaf` → `Error`.
///
/// This lint is leaf-only, so the runner never asks it about a CA.
/// Its sibling `rfc5280.cert.nc.non_empty` checks the extension's shape
/// wherever it appears.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc5280NameConstraintsCaOnlyLint;

impl Lint for Rfc5280NameConstraintsCaOnlyLint {
    fn id(&self) -> &'static str {
        "rfc5280.cert.nc.ca_only"
    }

    fn citation(&self) -> &'static str {
        "RFC 5280 §4.2.1.10"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Leaf
    }

    fn title(&self) -> &str {
        "nameConstraints must not appear in an end-entity certificate"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc5280-4.2.1.10")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        match find_extension(cert, OID_NAME_CONSTRAINTS) {
            None => LintResult::Pass,
            Some(ext) => LintResult::error(format!(
                "end-entity certificate carries a {}nameConstraints extension; \
                 RFC 5280 §4.2.1.10 permits it only in a CA certificate",
                if ext.critical { "critical " } else { "" }
            )),
        }
    }
}

// ---------------------------------------------------------------------------
// rfc5280.cert.nc.non_empty
// ---------------------------------------------------------------------------

/// RFC 5280 §4.2.1.10: a `nameConstraints` extension must constrain
/// something.
///
/// > Conforming CAs MUST NOT issue certificates where name constraints
/// > is an empty sequence.  That is, either the permittedSubtrees field
/// > or the excludedSubtrees MUST be present.
///
/// The ASN.1 says it a second way: `GeneralSubtrees ::= SEQUENCE SIZE
/// (1..MAX) OF GeneralSubtree`, so a subtree list that is present but
/// holds nothing violates its own size constraint. Both spellings of
/// "constrains nothing" are reported — a `NameConstraints` with neither
/// field, and one whose present fields are all empty — because a
/// relying party cannot tell them apart in effect, and an issuer that
/// emitted either believed it was imposing a constraint it did not
/// impose.
///
/// # Behavior
///
/// - `nameConstraints` absent, or present and not decodable →
///   `NotApplicable`; `rfc5280.cert.extensions.syntax` reports the
///   decode.
/// - Both `permittedSubtrees` and `excludedSubtrees` absent → `Error`.
/// - Every present subtree list empty → `Error`.
/// - At least one present subtree list non-empty → `Pass`.
///
/// # Why the decoder does not catch the empty list for us
///
/// `x509_cert` represents `GeneralSubtrees` as `Vec<GeneralSubtree>`,
/// and a DER `SEQUENCE OF` with zero elements decodes into an empty
/// `Vec` without complaint — the `SIZE (1..MAX)` constraint is not
/// expressed in the Rust type. That is why this lint checks emptiness
/// explicitly rather than treating a decode failure as the whole test.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc5280NameConstraintsNonEmptyLint;

impl Lint for Rfc5280NameConstraintsNonEmptyLint {
    fn id(&self) -> &'static str {
        "rfc5280.cert.nc.non_empty"
    }

    fn citation(&self) -> &'static str {
        "RFC 5280 §4.2.1.10"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Any
    }

    fn title(&self) -> &str {
        "nameConstraints must carry at least one non-empty subtree list"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc5280-4.2.1.10")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        let Some(nc) = decode_name_constraints(cert) else {
            return LintResult::NotApplicable;
        };

        let permitted = nc.permitted_subtrees.as_deref().unwrap_or(&[]);
        let excluded = nc.excluded_subtrees.as_deref().unwrap_or(&[]);
        if !permitted.is_empty() || !excluded.is_empty() {
            return LintResult::Pass;
        }

        let detail = match (
            nc.permitted_subtrees.is_some(),
            nc.excluded_subtrees.is_some(),
        ) {
            (false, false) => {
                "nameConstraints is an empty SEQUENCE: neither permittedSubtrees \
                 nor excludedSubtrees is present, so the extension constrains \
                 nothing"
            }
            (true, false) => {
                "nameConstraints carries an empty permittedSubtrees and no \
                 excludedSubtrees; GeneralSubtrees is SEQUENCE SIZE (1..MAX), \
                 so the extension constrains nothing"
            }
            (false, true) => {
                "nameConstraints carries an empty excludedSubtrees and no \
                 permittedSubtrees; GeneralSubtrees is SEQUENCE SIZE (1..MAX), \
                 so the extension constrains nothing"
            }
            (true, true) => {
                "nameConstraints carries both permittedSubtrees and \
                 excludedSubtrees and both are empty SEQUENCEs; GeneralSubtrees \
                 is SEQUENCE SIZE (1..MAX), so the extension constrains nothing"
            }
        };
        LintResult::error(detail)
    }
}

// ---------------------------------------------------------------------------
// rfc5280.cert.nc.rfc822_host_or_domain
// ---------------------------------------------------------------------------

/// RFC 5280 §4.2.1.10, **as amended by [RFC 9549][rfc9549] §2.2**: an
/// `rfc822Name` name-constraint base names a host or a domain, not a
/// single mailbox.
///
/// RFC 5280 originally allowed three shapes. RFC 9549 §2.2 removed the
/// first, replacing the paragraph outright:
///
/// > _OLD:_ A name constraint for Internet mail addresses MAY specify a
/// > particular mailbox, all addresses at a particular host, or all
/// > mailboxes in a domain. To indicate a particular mailbox, the
/// > constraint is the complete mail address. For example,
/// > "root@example.com" indicates the root mailbox on the host
/// > "example.com". […]
/// >
/// > _NEW:_ A name constraint for Internet mail addresses MAY specify all
/// > addresses at a particular host or all mailboxes in a domain. […]
///
/// And says why: "This capability was not used, and removing it allows
/// name constraints to apply to email addresses in rfc822Name and
/// SmtpUTF8Mailbox \[RFC8398\] within otherName." A constraint naming one
/// mailbox cannot be applied to a `SmtpUTF8Mailbox`, whose local-part is
/// by definition non-ASCII and so can never equal an `IA5String`
/// local-part; keeping the form would have left the two name forms
/// constrained differently, which RFC 9549 §2.5 forbids.
///
/// So the two surviving shapes are a bare host (`example.com`, every
/// mailbox at that host) and a leading-period domain (`.example.com`,
/// every mailbox at any host beneath it). An `@` anywhere in the base
/// means the first, removed shape.
///
/// # `pkix-path` still enforces such a constraint, deliberately
///
/// This lint tells a CA not to issue one. It is not a statement that a
/// relying party may ignore one, and `pkix-path` does not:
/// [`matches_rfc822_name`][mrn] honours a mailbox-form base, now with the
/// correct case rules.
///
/// The asymmetry is the safe direction and is chosen rather than
/// inherited. RFC 9549 removes the *ability to include* the form — a rule
/// addressed to issuers — and says nothing about what a verifier does
/// with a certificate that already carries one. Declining to honour one
/// would stop an `excludedSubtrees` entry from excluding anything, which
/// is fail-open on exactly the constraint a CA wrote down to forbid a
/// mailbox. Honouring it can only ever refuse more, never less. Recorded
/// in `pkix-lint/divergences.md`.
///
/// [mrn]: https://docs.rs/pkix-path/latest/pkix_path/
///
/// # Behavior
///
/// - No `nameConstraints` extension → `NotApplicable`.
/// - Extension present and not decodable → `NotApplicable`;
///   `rfc5280.cert.extensions.syntax` reports the decode.
/// - No `rfc822Name` base in either subtree list → `Pass`.
/// - Every `rfc822Name` base is a host or a leading-period domain →
///   `Pass`.
/// - An `rfc822Name` base contains `@` → `Error`, naming the base and the
///   subtree list it came from.
///
/// [rfc9549]: https://www.rfc-editor.org/rfc/rfc9549#section-2.2
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc5280NameConstraintsRfc822FormLint;

impl Lint for Rfc5280NameConstraintsRfc822FormLint {
    fn id(&self) -> &'static str {
        "rfc5280.cert.nc.rfc822_host_or_domain"
    }

    fn citation(&self) -> &'static str {
        "RFC 5280 §4.2.1.10 (as amended by RFC 9549 §2.2)"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Any
    }

    fn title(&self) -> &str {
        "rfc822Name name-constraint bases must name a host or a domain, not a mailbox"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc5280-4.2.1.10")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc9549#section-2.2")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        let Some(nc) = decode_name_constraints(cert) else {
            return LintResult::NotApplicable;
        };

        for (field, subtrees) in [
            ("permittedSubtrees", nc.permitted_subtrees.as_deref()),
            ("excludedSubtrees", nc.excluded_subtrees.as_deref()),
        ] {
            for subtree in subtrees.unwrap_or(&[]) {
                let x509_cert::ext::pkix::name::GeneralName::Rfc822Name(addr) = &subtree.base
                else {
                    continue;
                };
                if addr.as_str().contains('@') {
                    return LintResult::error(format!(
                        "nameConstraints {field} contains the rfc822Name base \
                         \"{}\", which names a single mailbox. RFC 9549 §2.2 \
                         removed that constraint form; a base names a host \
                         (\"example.com\") or a domain (\".example.com\")",
                        truncate_for_detail(addr.as_str())
                    ));
                }
            }
        }

        LintResult::Pass
    }
}

// ---------------------------------------------------------------------------
// rfc5280.cert.nc.dnsname_syntax
// ---------------------------------------------------------------------------

/// RFC 5280 §4.2.1.10: a `dNSName` name-constraint base is a domain
/// name, in the preferred name syntax — a leading period is not one.
///
/// The constraint's base is a `GeneralName`, so §4.2.1.6's rule for the
/// `dNSName` form governs its content:
///
/// > When the subjectAltName extension contains a domain name system
/// > label, the domain name MUST be stored in the dNSName (an
/// > IA5String).  The name MUST be in the "preferred name syntax", as
/// > specified by Section 3.5 of \[RFC1034\] and as modified by Section
/// > 2.1 of \[RFC1123\].
///
/// # Why a leading period is the interesting case
///
/// §4.2.1.10 grants a leading period to exactly one name form, and it
/// is not this one:
///
/// > For URIs, the constraint applies to the host part of the name.
/// > [...] Examples would be "host.example.com" and ".example.com".
/// > When the constraint begins with a period, it MAY be expanded with
/// > one or more labels.
///
/// For `dNSName` the section instead describes the subtree relation
/// without any leading-period spelling, because a `GeneralSubtree`
/// already means "this name and everything under it": the constraint
/// `example.com` covers `host.example.com`. `.example.com` is therefore
/// not a stricter constraint, it is a syntactically invalid name that
/// happens to be widely tolerated — OpenSSL accepts it, so issuers
/// emit it, so other implementations accept it. A verifier that tries
/// to honour it has to guess whether the period means "subdomains
/// only"; one that applies the subtree rule literally gets a constraint
/// that matches nothing, because no domain label is empty.
///
/// # Behavior
///
/// - `nameConstraints` absent, or present and not decodable →
///   `NotApplicable`; `rfc5280.cert.extensions.syntax` reports the
///   decode.
/// - Every `dNSName` base in `permittedSubtrees` and `excludedSubtrees`
///   in the preferred name syntax → `Pass`.
/// - Any `dNSName` base not in it → `Error` naming the base and the
///   reason.
///
/// Non-`dNSName` bases are not examined: `iPAddress`, `directoryName`,
/// `rfc822Name` and the rest each have their own content rules, and a
/// lint named for `dNSName` syntax should not quietly also be the
/// `rfc822Name` lint.
///
/// A wildcard is not accepted here, unlike in
/// [`Rfc5280SanDnsNameSyntaxLint`]: no specification permits one in a
/// name-constraint base, and a `GeneralSubtree` already covers
/// everything below its base, so `*.example.com` is an invalid name
/// rather than a broader constraint.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc5280NameConstraintsDnsNameSyntaxLint;

impl Lint for Rfc5280NameConstraintsDnsNameSyntaxLint {
    fn id(&self) -> &'static str {
        "rfc5280.cert.nc.dnsname_syntax"
    }

    fn citation(&self) -> &'static str {
        "RFC 5280 §4.2.1.10"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Any
    }

    fn title(&self) -> &str {
        "dNSName name-constraint bases must be in the preferred name syntax"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc5280-4.2.1.10")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.10")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        let Some(nc) = decode_name_constraints(cert) else {
            return LintResult::NotApplicable;
        };

        for (field, subtrees) in [
            ("permittedSubtrees", nc.permitted_subtrees.as_deref()),
            ("excludedSubtrees", nc.excluded_subtrees.as_deref()),
        ] {
            for subtree in subtrees.unwrap_or(&[]) {
                let x509_cert::ext::pkix::name::GeneralName::DnsName(dns) = &subtree.base else {
                    continue;
                };
                if let Err(reason) = check_preferred_name_syntax(dns.as_str(), false) {
                    return LintResult::error(format!(
                        "nameConstraints {field} contains the dNSName base \
                         \"{}\", which is not in the preferred name syntax \
                         RFC 5280 §4.2.1.6 requires: {reason}",
                        truncate_for_detail(dns.as_str())
                    ));
                }
            }
        }

        LintResult::Pass
    }
}

// ---------------------------------------------------------------------------
// rfc5280.cert.san.dnsname_syntax
// ---------------------------------------------------------------------------

/// RFC 5280 §4.2.1.6: a `dNSName` in `subjectAltName` is a domain name
/// in the preferred name syntax.
///
/// > When the subjectAltName extension contains a domain name system
/// > label, the domain name MUST be stored in the dNSName (an
/// > IA5String).  The name MUST be in the "preferred name syntax", as
/// > specified by Section 3.5 of \[RFC1034\] and as modified by Section
/// > 2.1 of \[RFC1123\].  [...] In addition, while the string " " is a
/// > legal domain name, subjectAltName extensions with a dNSName of " "
/// > MUST NOT be used.
///
/// The commonest real violation is an underscore: `foo_bar.example.com`
/// is a name many internal DNS servers will happily resolve and no
/// conforming CA may put in a `dNSName`, because `_` is not one of the
/// letters, digits and hyphens the preferred name syntax allows.
///
/// # Behavior
///
/// - `subjectAltName` absent, or present and not decodable →
///   `NotApplicable`; `rfc5280.cert.extensions.syntax` reports the
///   decode.
/// - Every `dNSName` entry in the preferred name syntax, allowing a
///   leading `*` label → `Pass`.
/// - Any other `dNSName` entry → `Error` naming the entry and the
///   reason.
///
/// # The wildcard deviation
///
/// A first label of exactly `*`, in a name that has further labels
/// under it, passes. The preferred name syntax does not permit `*` and
/// RFC 5280 blesses wildcard certificates nowhere; RFC 6125 §6.4.3 and
/// the CA/B Forum Baseline Requirements do, and the public web PKI
/// issues them in volume, so a lint reading §4.2.1.6 literally here
/// would report an `Error` on a large fraction of every real corpus.
/// That is not a finding, it is noise that teaches an operator to
/// ignore the lint.
///
/// The exception is drawn narrowly: `*.example.com` passes, while
/// `*foo.example.com`, `foo.*.example.com`, `www.*` and a bare `*` do
/// not. RFC 6125 §6.4.3 forbids partial-label and non-leading wildcards
/// too, and a bare `*` is a wildcard with nothing beneath it.
///
/// Non-`dNSName` entries are not examined.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc5280SanDnsNameSyntaxLint;

impl Lint for Rfc5280SanDnsNameSyntaxLint {
    fn id(&self) -> &'static str {
        "rfc5280.cert.san.dnsname_syntax"
    }

    fn citation(&self) -> &'static str {
        "RFC 5280 §4.2.1.6"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Any
    }

    fn title(&self) -> &str {
        "dNSName SAN entries must be in the preferred name syntax"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc5280-4.2.1.6")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        let Some(ext) = find_extension(cert, OID_SUBJECT_ALT_NAME) else {
            return LintResult::NotApplicable;
        };

        // `rfc5280.cert.extensions.syntax` reports the decode (PKIX-64rb).
        let Ok(san) = x509_cert::ext::pkix::SubjectAltName::from_der(ext.extn_value.as_bytes())
        else {
            return LintResult::NotApplicable;
        };

        for entry in &san.0 {
            let x509_cert::ext::pkix::name::GeneralName::DnsName(dns) = entry else {
                continue;
            };
            if let Err(reason) = check_preferred_name_syntax(dns.as_str(), true) {
                return LintResult::error(format!(
                    "subjectAltName contains the dNSName \"{}\", which is not \
                     in the preferred name syntax RFC 5280 §4.2.1.6 requires: \
                     {reason}",
                    truncate_for_detail(dns.as_str())
                ));
            }
        }

        LintResult::Pass
    }
}

// ---------------------------------------------------------------------------
// rfc5280.cert.ku.keycertsign_ca_only
// ---------------------------------------------------------------------------

/// RFC 5280 §4.2.1.9: a certificate that does not assert `cA` must not
/// assert `keyCertSign`.
///
/// > The cA boolean indicates whether the certified public key may be
/// > used to verify certificate signatures.  If the cA boolean is not
/// > asserted, then the keyCertSign bit in the key usage extension MUST
/// > NOT be asserted.
///
/// # Why this is not `applies_to() == Leaf`
///
/// The RFC phrases the rule over `cA`, not over chain position, and the
/// two come apart in exactly the cases worth catching. A certificate
/// handed to a verifier in an intermediate's slot while asserting
/// `cA=FALSE` and `keyCertSign` is a more alarming object than a leaf
/// doing the same thing, and a lint keyed on position would stay silent
/// about it. So this lint applies everywhere and derives its own
/// applicability from the certificate.
///
/// The complement is [`Rfc5280BasicConstraintsCaLeafLint`], which asks
/// the position question — may *this* certificate assert `cA` at all —
/// and so is correctly leaf-only. Together they cover the two ways
/// `basicConstraints` and `keyUsage` can disagree about whether
/// something is a CA.
///
/// # Behavior
///
/// - `keyUsage` absent → `NotApplicable`. Section 4.2.1.9's rule is
///   conditional on a `keyCertSign` bit existing to be asserted.
/// - `keyUsage` present and not decodable → `NotApplicable`;
///   `rfc5280.cert.extensions.syntax` reports the decode.
/// - `keyCertSign` not asserted → `Pass`, whatever `basicConstraints`
///   says. A CA that does not claim to sign certificates with this key
///   is unusual, not non-conforming.
/// - `keyCertSign` asserted and `cA=TRUE` → `Pass`.
/// - `keyCertSign` asserted and `basicConstraints` absent, `cA=FALSE`,
///   or malformed → `Error`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc5280KeyCertSignCaOnlyLint;

impl Lint for Rfc5280KeyCertSignCaOnlyLint {
    fn id(&self) -> &'static str {
        "rfc5280.cert.ku.keycertsign_ca_only"
    }

    fn citation(&self) -> &'static str {
        "RFC 5280 §4.2.1.9"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Any
    }

    fn title(&self) -> &str {
        "keyCertSign must not be asserted unless BasicConstraints.cA is TRUE"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc5280-4.2.1.9")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        let Some(ext) = find_extension(cert, OID_KEY_USAGE) else {
            return LintResult::NotApplicable;
        };

        // `rfc5280.cert.extensions.syntax` reports the decode (PKIX-64rb).
        let Ok(key_usage) = x509_cert::ext::pkix::KeyUsage::from_der(ext.extn_value.as_bytes())
        else {
            return LintResult::NotApplicable;
        };

        if !key_usage.key_cert_sign() {
            return LintResult::Pass;
        }
        if asserts_ca(cert) {
            return LintResult::Pass;
        }

        let because = if find_extension(cert, OID_BASIC_CONSTRAINTS).is_some() {
            "basicConstraints does not assert cA=TRUE"
        } else {
            "there is no basicConstraints extension, which RFC 5280 §4.2.1.9 \
             gives the same meaning as cA=FALSE"
        };
        LintResult::error(format!(
            "keyUsage asserts keyCertSign but {because}; RFC 5280 §4.2.1.9 \
             forbids keyCertSign unless the cA boolean is asserted"
        ))
    }
}

// ---------------------------------------------------------------------------
// rfc5280.cert.aia.non_empty
// ---------------------------------------------------------------------------

/// RFC 5280 §4.2.2.1: an `authorityInfoAccess` extension holds at least
/// one `AccessDescription`.
///
/// Named `non_empty` rather than `syntax`, which is what it was called
/// for the few hours between PKIX-9kag and PKIX-64rb. Its rule was
/// then "the extension decodes, and is not empty"; the first half moved
/// to [`Rfc5280ExtensionSyntaxLint`], which owns every extension decode
/// in this crate, and an id reading `aia.syntax` would now claim a rule
/// the lint no longer has. What is left is the `SIZE (1..MAX)`
/// constraint the decoder does not enforce, exactly as for
/// [`Rfc5280NameConstraintsNonEmptyLint`].
///
/// > AuthorityInfoAccessSyntax  ::=
/// >         SEQUENCE SIZE (1..MAX) OF AccessDescription
/// >
/// > AccessDescription  ::=  SEQUENCE {
/// >         accessMethod          OBJECT IDENTIFIER,
/// >         accessLocation        GeneralName  }
///
/// # Behavior
///
/// - `authorityInfoAccess` absent → `NotApplicable`. The extension is
///   optional; §4.2.2.1 constrains its contents, not its presence.
/// - Present and not decodable → `NotApplicable`;
///   `rfc5280.cert.extensions.syntax` reports the decode. What is left
///   to this lint is the half the decoder does not enforce.
/// - Present and decodable but empty → `Error`, per the `SIZE (1..MAX)`
///   constraint, which `x509_cert`'s `Vec<AccessDescription>`
///   representation does not enforce.
/// - One or more `AccessDescription`s → `Pass`.
///
/// # What a malformed AIA costs
///
/// Nothing, during RFC 5280 §6.1 path validation, which never reads the
/// extension — which is why this is a lint and not a verifier change.
/// It costs something to everything built on top: a client fetching the
/// issuer certificate for path building, or an OCSP responder URL for
/// revocation, reads this extension and finds garbage where the issuer
/// promised an address. The failure then surfaces as a fetch that never
/// happens rather than as a certificate that was rejected, which is the
/// harder kind to diagnose.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc5280AiaNonEmptyLint;

impl Lint for Rfc5280AiaNonEmptyLint {
    fn id(&self) -> &'static str {
        "rfc5280.cert.aia.non_empty"
    }

    fn citation(&self) -> &'static str {
        "RFC 5280 §4.2.2.1"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Any
    }

    fn title(&self) -> &str {
        "authorityInfoAccess must hold at least one AccessDescription"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc5280-4.2.2.1")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc5280#section-4.2.2.1")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        let Some(ext) = find_extension(cert, OID_AUTHORITY_INFO_ACCESS) else {
            return LintResult::NotApplicable;
        };

        match x509_cert::ext::pkix::AuthorityInfoAccessSyntax::from_der(ext.extn_value.as_bytes()) {
            Ok(aia) => {
                if aia.0.is_empty() {
                    LintResult::error(
                        "authorityInfoAccess is an empty SEQUENCE; RFC 5280 \
                         §4.2.2.1 declares AuthorityInfoAccessSyntax as \
                         SEQUENCE SIZE (1..MAX) OF AccessDescription",
                    )
                } else {
                    LintResult::Pass
                }
            }
            // `rfc5280.cert.extensions.syntax` reports the decode
            // (PKIX-64rb). What is left to this lint is the half the
            // decoder does not enforce: `SIZE (1..MAX)`.
            Err(_) => LintResult::NotApplicable,
        }
    }
}

// ---------------------------------------------------------------------------
// rfc5280.cert.extensions.criticality
// ---------------------------------------------------------------------------

/// One extension whose criticality RFC 5280 mandates, and which way.
///
/// Only the **MUST** rules are in here. §4.2 also carries SHOULD-strength
/// preferences — `keyUsage` and `policyMappings` SHOULD be critical,
/// `issuerAltName` and `cRLDistributionPoints` SHOULD be non-critical,
/// `subjectAltName` SHOULD be non-critical when the subject DN is
/// non-empty, `extendedKeyUsage` SHOULD NOT be critical when it asserts
/// `anyExtendedKeyUsage` — and those are deliberately absent. See the
/// lint's rustdoc and `pkix-lint/divergences.md`.
#[derive(Clone, Copy, Debug)]
struct CriticalityRule {
    oid: ObjectIdentifier,
    /// RFC 5280 section stating the rule, for the finding's detail.
    section: &'static str,
    /// What the section requires: `true` for critical.
    must_be_critical: bool,
    /// Human-readable extension name, since the finding names an
    /// extension rather than an OID.
    name: &'static str,
    /// When set, the rule applies only to a certificate asserting
    /// `cA=TRUE`. §4.2.1.9 is the only such rule: `basicConstraints` must
    /// be critical "in all CA certificates", and says nothing about an
    /// end-entity certificate that carries one.
    ca_only: bool,
}

/// Every criticality MUST that RFC 5280 §4.2 states for a certificate
/// extension.
///
/// Ten rules. Ordered by section so a reader can check the table against
/// the document in one pass, which is the only way a table like this
/// stays honest.
const CRITICALITY_RULES: &[CriticalityRule] = &[
    CriticalityRule {
        oid: OID_AUTHORITY_KEY_IDENTIFIER,
        section: "4.2.1.1",
        must_be_critical: false,
        name: "authorityKeyIdentifier",
        ca_only: false,
    },
    CriticalityRule {
        oid: OID_SUBJECT_KEY_IDENTIFIER,
        section: "4.2.1.2",
        must_be_critical: false,
        name: "subjectKeyIdentifier",
        ca_only: false,
    },
    CriticalityRule {
        oid: OID_SUBJECT_DIRECTORY_ATTRIBUTES,
        section: "4.2.1.8",
        must_be_critical: false,
        name: "subjectDirectoryAttributes",
        ca_only: false,
    },
    // "Conforming CAs MUST include this extension in all CA certificates
    // ... and MUST mark the extension as critical in such certificates."
    // The qualifier is load-bearing: an end-entity certificate carrying
    // basicConstraints is addressed nowhere in §4.2.1.9's criticality
    // sentence, so a non-critical one on a leaf is not a violation of it.
    CriticalityRule {
        oid: OID_BASIC_CONSTRAINTS,
        section: "4.2.1.9",
        must_be_critical: true,
        name: "basicConstraints",
        ca_only: true,
    },
    CriticalityRule {
        oid: OID_NAME_CONSTRAINTS,
        section: "4.2.1.10",
        must_be_critical: true,
        name: "nameConstraints",
        ca_only: false,
    },
    CriticalityRule {
        oid: OID_POLICY_CONSTRAINTS,
        section: "4.2.1.11",
        must_be_critical: true,
        name: "policyConstraints",
        ca_only: false,
    },
    CriticalityRule {
        oid: OID_INHIBIT_ANY_POLICY,
        section: "4.2.1.14",
        must_be_critical: true,
        name: "inhibitAnyPolicy",
        ca_only: false,
    },
    CriticalityRule {
        oid: OID_FRESHEST_CRL,
        section: "4.2.1.15",
        must_be_critical: false,
        name: "freshestCRL",
        ca_only: false,
    },
    CriticalityRule {
        oid: OID_AUTHORITY_INFO_ACCESS,
        section: "4.2.2.1",
        must_be_critical: false,
        name: "authorityInfoAccess",
        ca_only: false,
    },
    CriticalityRule {
        oid: OID_SUBJECT_INFO_ACCESS,
        section: "4.2.2.2",
        must_be_critical: false,
        name: "subjectInfoAccess",
        ca_only: false,
    },
];

/// RFC 5280 §4.2: every extension whose criticality the profile mandates
/// is marked the way it mandates.
///
/// Ten extensions carry a criticality **MUST** in §4.2. Four must be
/// critical — `basicConstraints` (in a CA certificate),
/// `nameConstraints`, `policyConstraints`, `inhibitAnyPolicy` — and six
/// must not be: `authorityKeyIdentifier`, `subjectKeyIdentifier`,
/// `subjectDirectoryAttributes`, `freshestCRL`, `authorityInfoAccess`,
/// `subjectInfoAccess`.
///
/// # One lint for the class, not ten lints for ten extensions
///
/// Same shape and same reason as
/// [`rfc5280.cert.extensions.syntax`][Rfc5280ExtensionSyntaxLint], which
/// owns the decode of seventeen extensions. Criticality is one question
/// asked of a table, the answer is the same kind of finding whichever row
/// produced it, and an operator reading a deviation file would rather see
/// one id than ten. `PKIX-0qb8` was filed naming `policyConstraints`
/// alone; doing that one would have left the same hole next door nine
/// times over.
///
/// # SHOULD-strength preferences are deliberately not here
///
/// §4.2 also expresses criticality as a preference in six places, and
/// this lint is silent on all of them:
///
/// | extension | §4.2 says | why not linted |
/// |---|---|---|
/// | `keyUsage` | SHOULD be critical (§4.2.1.3) | advisory |
/// | `policyMappings` | SHOULD be critical (§4.2.1.5) | advisory |
/// | `issuerAltName` | SHOULD be non-critical (§4.2.1.7) | advisory |
/// | `cRLDistributionPoints` | SHOULD be non-critical (§4.2.1.13) | advisory |
/// | `subjectAltName` | SHOULD be non-critical **when the subject DN is non-empty** (§4.2.1.6) | conditional on another field |
/// | `extendedKeyUsage` | SHOULD NOT be critical **when `anyExtendedKeyUsage` is asserted** (§4.2.1.12) | conditional on the extension's own contents |
///
/// Mixing them in would make a finding's weight ambiguous: this lint's
/// [`Severity::Error`] would then cover both a MUST and a preference. The
/// precedent for splitting on strength rather than on subject is
/// `rfc9525.cert.san.identifier_required` (`Error`, a MUST) beside
/// `rfc9525.cert.san.dns_id_baseline` (`Warn`, a SHOULD). A
/// `Severity::Warn` sibling for the six is a reasonable thing to add and
/// has not been added; `pkix-lint/divergences.md` records that.
///
/// # Not the same rule as "can this extension be processed"
///
/// RFC 5280 §4.2 separately requires a relying party to reject a
/// certificate carrying a *critical* extension it cannot process, and
/// that is `pkix-path`'s business rather than a lint's — an unrecognised
/// critical extension changes what §6.1 computes. This lint reports the
/// issuer's encoding of extensions that are recognised, which is the
/// other half of §4.2 and is nobody else's job here.
///
/// # Behavior
///
/// - No extensions → `Pass`.
/// - Every extension matching a rule is marked as the rule requires →
///   `Pass`.
/// - An extension is marked against its rule → `Error`, naming the
///   extension, the direction and the section.
/// - A `basicConstraints` that is not critical on a certificate not
///   asserting `cA=TRUE` → `Pass`; §4.2.1.9's sentence is about CA
///   certificates.
/// - Extensions this table does not cover → `Pass`; criticality is
///   unconstrained or a preference, not a MUST.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc5280ExtensionCriticalityLint;

impl Lint for Rfc5280ExtensionCriticalityLint {
    fn id(&self) -> &'static str {
        "rfc5280.cert.extensions.criticality"
    }

    fn citation(&self) -> &'static str {
        "RFC 5280 §4.2"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Any
    }

    fn title(&self) -> &str {
        "extensions whose criticality RFC 5280 mandates must be marked accordingly"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc5280-4.2")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc5280#section-4.2")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        let Some(extensions) = cert.tbs_certificate().extensions() else {
            return LintResult::Pass;
        };

        // Read once rather than per rule: only §4.2.1.9 consults it, but
        // `asserts_ca` decodes basicConstraints and there is no reason to
        // do that inside the loop.
        let is_ca = asserts_ca(cert);

        for ext in extensions {
            let Some(rule) = CRITICALITY_RULES.iter().find(|r| r.oid == ext.extn_id) else {
                continue;
            };
            if rule.ca_only && !is_ca {
                continue;
            }
            if ext.critical == rule.must_be_critical {
                continue;
            }
            let required = if rule.must_be_critical {
                "critical"
            } else {
                "non-critical"
            };
            let found = if ext.critical {
                "critical"
            } else {
                "non-critical"
            };
            let ca_note = if rule.ca_only {
                " in a CA certificate"
            } else {
                ""
            };
            return LintResult::error(format!(
                "the {} extension is marked {found}; RFC 5280 §{} requires it \
                 {required}{ca_note}",
                rule.name, rule.section
            ));
        }

        LintResult::Pass
    }
}

// ---------------------------------------------------------------------------
// rfc5280.cert.extensions.syntax
// ---------------------------------------------------------------------------

/// RFC 5280 §4.2: an extension's `extnValue` must be the DER encoding of
/// the type its `extnID` names.
///
/// > Each extension includes an OID and an ASN.1 structure.  When an
/// > extension appears in a certificate, the OID appears as the field
/// > extnID and the corresponding ASN.1 encoded structure is the value
/// > of the octet string extnValue.
///
/// The `Extension` SEQUENCE itself always parses — `extnValue` is an
/// OCTET STRING, so any byte sequence fits — which is why this needs a
/// lint at all. The contents only get checked when something tries to
/// decode them as the type `extnID` promised, and a certificate can
/// carry an `extnID` of `2.5.29.17` over nine bytes of ASCII and reach
/// a verifier intact.
///
/// # This lint owns the decode, and the other lints do not
///
/// Every lint whose rule is about an extension's *contents* has to
/// decode the extension first. The decode can fail, and the question of
/// what to report then is one question for the whole crate rather than
/// a choice per lint. This lint is that answer: a failed decode is this
/// lint's `Error`, and every other lint returns
/// [`LintResult::NotApplicable`] — it has nothing to say about contents
/// it cannot read.
///
/// The convention it replaced had each reading lint report its own
/// `Error`. That is defensible — a consumer registering one lint and
/// nothing else still hears about a malformed extension — and it was
/// measurably the wrong trade. One malformed `subjectAltName` drew a
/// finding from each of the six lints that read it, and the counts
/// stopped meaning what the ids said: of the 567 findings
/// `rfc5280.cert.san.dnsname_syntax` recorded over x509-limbo's 39,975
/// certificates, 506 were "could not evaluate" rather than "bad
/// dNSName", nearly all of them the BetterTLS name-constraints suite
/// planting `GeneralName` context tags 13 and 15 on purpose.
///
/// The silent-miss worry the old convention answered is answered better
/// here: the lint that fires is the one whose id means "this extension
/// is malformed", so a consumer reads one finding and knows what it
/// says. What they lose is the ability to hear it without registering
/// this lint, which is why every profile in this workspace that bundles
/// a content lint should bundle this one too.
///
/// # Which extensions
///
/// The seventeen RFC 5280 defines for a certificate: §4.2.1.1 through
/// §4.2.1.15 and §4.2.2.1 through §4.2.2.2. The list is the
/// specification's, not this workspace's lint set — a lint whose
/// coverage depended on which *other* lints a consumer registered would
/// be a poor thing to publish.
///
/// Extensions outside that set are not examined, including the private
/// and vendor extensions real certificates are full of. This lint
/// cannot know their ASN.1, and an unrecognised `extnID` is not a
/// defect: §4.2 provides for exactly that, requiring only that a
/// certificate-using system reject a critical extension it does not
/// recognise, which is a path-validation rule and
/// `pkix_path`'s to enforce.
///
/// Two certificate extensions this crate's dependency can decode are
/// deliberately left out. `privateKeyUsagePeriod` (2.5.29.16) was
/// RFC 3280 §4.2.1.4 and RFC 5280 dropped it, so it is not in the
/// profile this lint is named for. The Signed Certificate Timestamp
/// List is RFC 6962, not RFC 5280.
///
/// # Behavior
///
/// - The certificate carries none of the seventeen → `NotApplicable`.
/// - Every one it carries decodes → `Pass`.
/// - Otherwise → `Error`, naming every extension that failed and the
///   decoder's reason for each, so one finding covers a certificate
///   with several malformed extensions.
///
/// # Provenance
///
/// PKIX-64rb, which existed to decide the convention this lint
/// implements. The measurement that decided it is in the module
/// documentation above.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc5280ExtensionSyntaxLint;

/// Decode `bytes` as `T` and discard the value, keeping only whether it
/// decoded.
///
/// Instantiated once per entry of [`CERTIFICATE_EXTENSION_DECODERS`] and
/// stored there as a function pointer, which is what lets one table hold
/// seventeen unrelated ASN.1 types. [`der::DecodeOwned`] rather than
/// [`der::Decode`] because the table's entries are
/// `fn(&[u8]) -> ...` for any input lifetime; the `Error = der::Error`
/// bound is what makes the seventeen error types one type the table can
/// return.
fn decodes_as<T>(bytes: &[u8]) -> Result<(), der::Error>
where
    T: der::DecodeOwned + for<'a> der::Decode<'a, Error = der::Error>,
{
    T::from_der(bytes).map(|_| ())
}

/// One entry of [`CERTIFICATE_EXTENSION_DECODERS`]: an extension OID, the
/// RFC 5280 section that defines it, and a decoder for the type that
/// section names.
///
/// Private, deliberately. Nothing outside this crate needs the table,
/// and the shape is a poor thing to commit to: a bare `fn` pointer and
/// a section number as a string. Adding a field, carrying the
/// extension's name, or returning the decoded value instead of
/// discarding it would each be a breaking change to a public type that
/// no caller ever wanted.
#[derive(Clone, Copy, Debug)]
struct CertificateExtensionDecoder {
    /// The extension's `extnID`.
    oid: ObjectIdentifier,
    /// The RFC 5280 section that defines it, as a bare number such as
    /// `"4.2.1.6"`. [`Rfc5280ExtensionSyntaxLint`] quotes it in the
    /// finding, so an operator reading one has the citation without
    /// looking anything up.
    section: &'static str,
    /// Decode `extnValue` as the type [`Self::oid`] names, keeping only
    /// whether it decoded.
    decode: fn(&[u8]) -> Result<(), der::Error>,
}

/// The extensions RFC 5280 defines for a certificate, each with the
/// section that defines it and a decoder for the type its OID names.
///
/// Order follows the RFC. Private for the reasons on
/// [`CertificateExtensionDecoder`]; the tests that walk it live in this
/// crate.
static CERTIFICATE_EXTENSION_DECODERS: &[CertificateExtensionDecoder] = {
    use x509_cert::ext::pkix;
    &[
        CertificateExtensionDecoder {
            oid: OID_AUTHORITY_KEY_IDENTIFIER,
            section: "4.2.1.1",
            decode: decodes_as::<pkix::AuthorityKeyIdentifier>,
        },
        CertificateExtensionDecoder {
            oid: OID_SUBJECT_KEY_IDENTIFIER,
            section: "4.2.1.2",
            decode: decodes_as::<pkix::SubjectKeyIdentifier>,
        },
        CertificateExtensionDecoder {
            oid: OID_KEY_USAGE,
            section: "4.2.1.3",
            decode: decodes_as::<pkix::KeyUsage>,
        },
        CertificateExtensionDecoder {
            oid: OID_CERTIFICATE_POLICIES,
            section: "4.2.1.4",
            decode: decodes_as::<pkix::CertificatePolicies>,
        },
        CertificateExtensionDecoder {
            oid: OID_POLICY_MAPPINGS,
            section: "4.2.1.5",
            decode: decodes_as::<pkix::PolicyMappings>,
        },
        CertificateExtensionDecoder {
            oid: OID_SUBJECT_ALT_NAME,
            section: "4.2.1.6",
            decode: decodes_as::<pkix::SubjectAltName>,
        },
        CertificateExtensionDecoder {
            oid: OID_ISSUER_ALT_NAME,
            section: "4.2.1.7",
            decode: decodes_as::<pkix::IssuerAltName>,
        },
        CertificateExtensionDecoder {
            oid: OID_SUBJECT_DIRECTORY_ATTRIBUTES,
            section: "4.2.1.8",
            decode: decodes_as::<pkix::SubjectDirectoryAttributes>,
        },
        CertificateExtensionDecoder {
            oid: OID_BASIC_CONSTRAINTS,
            section: "4.2.1.9",
            decode: decodes_as::<pkix::BasicConstraints>,
        },
        CertificateExtensionDecoder {
            oid: OID_NAME_CONSTRAINTS,
            section: "4.2.1.10",
            decode: decodes_as::<pkix::NameConstraints>,
        },
        CertificateExtensionDecoder {
            oid: OID_POLICY_CONSTRAINTS,
            section: "4.2.1.11",
            decode: decodes_as::<pkix::PolicyConstraints>,
        },
        CertificateExtensionDecoder {
            oid: OID_EXTENDED_KEY_USAGE,
            section: "4.2.1.12",
            decode: decodes_as::<pkix::ExtendedKeyUsage>,
        },
        CertificateExtensionDecoder {
            oid: OID_CRL_DISTRIBUTION_POINTS,
            section: "4.2.1.13",
            decode: decodes_as::<pkix::CrlDistributionPoints>,
        },
        CertificateExtensionDecoder {
            oid: OID_INHIBIT_ANY_POLICY,
            section: "4.2.1.14",
            decode: decodes_as::<pkix::InhibitAnyPolicy>,
        },
        CertificateExtensionDecoder {
            oid: OID_FRESHEST_CRL,
            section: "4.2.1.15",
            decode: decodes_as::<pkix::FreshestCrl>,
        },
        CertificateExtensionDecoder {
            oid: OID_AUTHORITY_INFO_ACCESS,
            section: "4.2.2.1",
            decode: decodes_as::<pkix::AuthorityInfoAccessSyntax>,
        },
        CertificateExtensionDecoder {
            oid: OID_SUBJECT_INFO_ACCESS,
            section: "4.2.2.2",
            decode: decodes_as::<pkix::SubjectInfoAccessSyntax>,
        },
        // Not an RFC 5280 section: RFC 9608 §2 brought noRevAvail into
        // the profile for public key certificates, so the section number
        // names that document. Its syntax is NULL, which `der::asn1::Null`
        // decodes; `rfc5280.cert.no_rev_avail.encoding` separately holds
        // the value to the exact '0500'H the section writes out.
        CertificateExtensionDecoder {
            oid: OID_NO_REV_AVAIL,
            section: "RFC 9608 §2",
            decode: decodes_as::<der::asn1::Null>,
        },
    ]
};

impl Lint for Rfc5280ExtensionSyntaxLint {
    fn id(&self) -> &'static str {
        "rfc5280.cert.extensions.syntax"
    }

    fn citation(&self) -> &'static str {
        "RFC 5280 §4.2"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Any
    }

    fn title(&self) -> &str {
        "Each standard extension's extnValue must decode as the type its extnID names"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc5280-4.2")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc5280#section-4.2")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        let Some(extensions) = cert.tbs_certificate().extensions() else {
            return LintResult::NotApplicable;
        };

        let mut examined = 0usize;
        let mut faults: Vec<String> = Vec::new();
        for ext in extensions {
            let Some(entry) = CERTIFICATE_EXTENSION_DECODERS
                .iter()
                .find(|e| e.oid == ext.extn_id)
            else {
                continue;
            };
            examined += 1;
            if let Err(e) = (entry.decode)(ext.extn_value.as_bytes()) {
                let reason = e.to_string();
                faults.push(format!(
                    "{} (RFC 5280 §{}): {}",
                    ext.extn_id,
                    entry.section,
                    truncate_for_detail(&reason)
                ));
            }
        }

        if examined == 0 {
            return LintResult::NotApplicable;
        }
        if faults.is_empty() {
            return LintResult::Pass;
        }
        LintResult::error(format!(
            "extnValue does not decode as the type extnID names, for {}: {}",
            if faults.len() == 1 {
                "1 extension".to_owned()
            } else {
                format!("{} extensions", faults.len())
            },
            faults.join("; ")
        ))
    }
}

// ---------------------------------------------------------------------------
// rfc5280.cert.extensions.criticality_preference
// ---------------------------------------------------------------------------

/// `anyExtendedKeyUsage` — `{ id-ce-extKeyUsage 0 }`, RFC 5280 §4.2.1.12.
const OID_ANY_EXTENDED_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37.0");

/// One of RFC 5280 §4.2's criticality *preferences* — a SHOULD rather
/// than a MUST.
///
/// Separate from [`CriticalityRule`] because the conditions differ. The
/// MUST table needs one flag (`ca_only`, for §4.2.1.9); two of the six
/// SHOULDs are conditional on something else entirely — the subject DN
/// for §4.2.1.6 and the extension's own contents for §4.2.1.12 — so the
/// condition is a function rather than a flag.
struct CriticalityPreference {
    oid: ObjectIdentifier,
    /// RFC 5280 section stating the preference, for the finding's detail.
    section: &'static str,
    /// What the section prefers: `true` for critical.
    prefer_critical: bool,
    /// Human-readable extension name; the finding names an extension
    /// rather than an OID.
    name: &'static str,
    /// When the preference applies at all. `None` means unconditionally.
    ///
    /// Takes the whole certificate and the extension, because §4.2.1.6's
    /// condition is on another field and §4.2.1.12's is on this
    /// extension's contents.
    applies: Option<fn(&Certificate, &x509_cert::ext::Extension) -> bool>,
    /// The clause the section attaches to the preference, for the
    /// finding's detail. Empty when `applies` is `None`.
    condition: &'static str,
}

/// RFC 5280 §4.2.1.6: the preference applies only when the subject
/// distinguished name is non-empty.
///
/// "When including the subjectAltName extension in a certificate that
/// has a non-empty subject distinguished name, conforming CAs SHOULD
/// mark the subjectAltName extension as non-critical."
///
/// With an *empty* subject the same section states the opposite, as a
/// MUST — "If the subject field contains an empty sequence, then the
/// issuing CA MUST include a subjectAltName extension that is marked as
/// critical."
///
/// That half is **not** in either criticality table. It belongs to
/// [`rfc5280.cert.san.required_when_subject_empty`][san-lint], which
/// owns §4.2.1.6's empty-subject rule whole — the extension must be
/// present *and* critical, and splitting one sentence's two clauses
/// across two lints would make a caller fix half a rule. So a
/// certificate with an empty subject and a non-critical `subjectAltName`
/// is one Error from that lint, and nothing from either criticality
/// lint.
///
/// [san-lint]: Rfc5280SanRequiredWhenSubjectEmptyLint
fn san_preference_applies(cert: &Certificate, _ext: &x509_cert::ext::Extension) -> bool {
    !cert.tbs_certificate().subject().is_empty()
}

/// RFC 5280 §4.2.1.12: the preference applies only when
/// `anyExtendedKeyUsage` is among the asserted key purposes.
///
/// "Conforming CAs SHOULD NOT mark this extension as critical if the
/// anyExtendedKeyUsage KeyPurposeId is present."
///
/// An `extendedKeyUsage` that does not decode returns `false`, so the
/// preference does not apply and nothing is reported here;
/// `rfc5280.cert.extensions.syntax` owns the decode (PKIX-64rb). That is
/// the fail-quiet direction, and it is the right one for a SHOULD: the
/// condition cannot be established, so the preference cannot be shown to
/// bind. Compare `rfc5280.cert.no_rev_avail.exclusive`, which reports an
/// undecodable extension because *its* section makes the consequence
/// invalidity.
fn eku_preference_applies(_cert: &Certificate, ext: &x509_cert::ext::Extension) -> bool {
    x509_cert::ext::pkix::ExtendedKeyUsage::from_der(ext.extn_value.as_bytes())
        .is_ok_and(|eku| eku.0.contains(&OID_ANY_EXTENDED_KEY_USAGE))
}

/// Every criticality SHOULD that RFC 5280 §4.2 states for a certificate
/// extension.
///
/// Six preferences. Ordered by section so a reader can check the table
/// against the document in one pass, which is the only way a table like
/// this stays honest. Each `section` is where the quoted sentence lives.
const CRITICALITY_PREFERENCES: &[CriticalityPreference] = &[
    // "When present, conforming CAs SHOULD mark this extension as
    // critical."
    CriticalityPreference {
        oid: OID_KEY_USAGE,
        section: "4.2.1.3",
        prefer_critical: true,
        name: "keyUsage",
        applies: None,
        condition: "",
    },
    // "Conforming CAs SHOULD mark this extension as critical." Stated
    // without a condition, unlike the other five.
    CriticalityPreference {
        oid: OID_POLICY_MAPPINGS,
        section: "4.2.1.5",
        prefer_critical: true,
        name: "policyMappings",
        applies: None,
        condition: "",
    },
    // "When including the subjectAltName extension in a certificate that
    // has a non-empty subject distinguished name, conforming CAs SHOULD
    // mark the subjectAltName extension as non-critical."
    CriticalityPreference {
        oid: OID_SUBJECT_ALT_NAME,
        section: "4.2.1.6",
        prefer_critical: false,
        name: "subjectAltName",
        applies: Some(san_preference_applies),
        condition: " in a certificate whose subject distinguished name is non-empty",
    },
    // "Where present, conforming CAs SHOULD mark this extension as
    // non-critical."
    CriticalityPreference {
        oid: OID_ISSUER_ALT_NAME,
        section: "4.2.1.7",
        prefer_critical: false,
        name: "issuerAltName",
        applies: None,
        condition: "",
    },
    // "Conforming CAs SHOULD NOT mark this extension as critical if the
    // anyExtendedKeyUsage KeyPurposeId is present."
    CriticalityPreference {
        oid: OID_EXTENDED_KEY_USAGE,
        section: "4.2.1.12",
        prefer_critical: false,
        name: "extendedKeyUsage",
        applies: Some(eku_preference_applies),
        condition: " when the anyExtendedKeyUsage KeyPurposeId is asserted",
    },
    // "The extension SHOULD be non-critical". Phrased about the
    // extension rather than about what a conforming CA marks, which is
    // the only one of the six put that way; the effect is the same.
    CriticalityPreference {
        oid: OID_CRL_DISTRIBUTION_POINTS,
        section: "4.2.1.13",
        prefer_critical: false,
        name: "cRLDistributionPoints",
        applies: None,
        condition: "",
    },
];

/// [RFC 5280][rfc5280] §4.2: the six criticality markings the profile
/// *prefers* but does not require.
///
/// RFC 5280 §4.2 states sixteen rules about whether a certificate
/// extension is marked critical. Ten are MUSTs and belong to
/// [`rfc5280.cert.extensions.criticality`][must-lint]. These are the
/// other six, and they are a separate lint with a separate id because a
/// SHOULD and a MUST are not the same finding: folding them together
/// would make the Error lint's severity a lie for six of its sixteen
/// rules, and an operator cannot deviate from one without deviating from
/// the other.
///
/// | extension | preference | section |
/// |---|---|---|
/// | `keyUsage` | critical | §4.2.1.3 |
/// | `policyMappings` | critical | §4.2.1.5 |
/// | `subjectAltName` | non-critical, when the subject DN is non-empty | §4.2.1.6 |
/// | `issuerAltName` | non-critical | §4.2.1.7 |
/// | `extendedKeyUsage` | non-critical, when `anyExtendedKeyUsage` is asserted | §4.2.1.12 |
/// | `cRLDistributionPoints` | non-critical | §4.2.1.13 |
///
/// # The Error/Warn split is the convention, not a local invention
///
/// Two other implementations partition §4.2's criticality rules the same
/// way. `zlint` carries all sixteen, the six here as
/// `ext_key_usage_not_critical`, `ext_policy_map_not_critical`,
/// `ext_san_not_critical_without_subject`, `ext_ian_critical`,
/// `eku_critical_improperly` and
/// `ext_crl_distribution_marked_critical`. `pkilint` 0.13.4 reports
/// §4.2's MUSTs at `ERROR` and four of these six at `WARNING` —
/// `pkix.key_usage_extension_not_critical`,
/// `pkix.issuer_alt_name_extension_critical`,
/// `pkix.certificate_crldp_extension_critical` and
/// `pkix.san_extension_is_critical_non_empty_subject`. It has no
/// `policyMappings` criticality validation, so that one row has no
/// second implementation to compare against.
///
/// # Two of the six are conditional, and the conditions are not alike
///
/// §4.2.1.6's turns on another field — the subject DN — and §4.2.1.12's
/// on this extension's own contents. See [`san_preference_applies`] and
/// [`eku_preference_applies`]; the first also explains why §4.2.1.6's
/// *empty*-subject case is the other lint's and not this one's.
///
/// # Behavior
///
/// - No extensions → `Pass`.
/// - Every extension in the table marked as §4.2 prefers, and every
///   conditional rule whose condition does not hold → `Pass`.
/// - An extension marked against the preference, with its condition
///   holding → `Warn`, naming the extension, the marking found and the
///   section.
///
/// Reports the first deviation rather than all of them, like the MUST
/// lint: a `LintResult` carries one detail, and a certificate with two
/// is reported again once the first is fixed.
///
/// [rfc5280]: https://www.rfc-editor.org/rfc/rfc5280#section-4.2
/// [must-lint]: Rfc5280ExtensionCriticalityLint
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc5280ExtensionCriticalityPreferenceLint;

impl Lint for Rfc5280ExtensionCriticalityPreferenceLint {
    fn id(&self) -> &'static str {
        "rfc5280.cert.extensions.criticality_preference"
    }

    fn citation(&self) -> &'static str {
        "RFC 5280 §4.2"
    }

    fn severity(&self) -> Severity {
        Severity::Warn
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Any
    }

    fn title(&self) -> &str {
        "extension criticality should follow RFC 5280 §4.2's preferences"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc5280-4.2")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc5280#section-4.2")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        let Some(extensions) = cert.tbs_certificate().extensions() else {
            return LintResult::Pass;
        };

        for ext in extensions {
            let Some(pref) = CRITICALITY_PREFERENCES
                .iter()
                .find(|p| p.oid == ext.extn_id)
            else {
                continue;
            };
            if let Some(applies) = pref.applies {
                if !applies(cert, ext) {
                    continue;
                }
            }
            if ext.critical == pref.prefer_critical {
                continue;
            }
            let preferred = if pref.prefer_critical {
                "critical"
            } else {
                "non-critical"
            };
            let found = if ext.critical {
                "critical"
            } else {
                "non-critical"
            };
            return LintResult::warn(format!(
                "the {} extension is marked {found}; RFC 5280 §{} says a conforming \
                 CA SHOULD mark it {preferred}{}",
                pref.name, pref.section, pref.condition
            ));
        }

        LintResult::Pass
    }
}

// ---------------------------------------------------------------------------
// rfc5280.cert.no_rev_avail.encoding and .exclusive
// ---------------------------------------------------------------------------

/// `id-ce-noRevAvail` — `{ id-ce 56 }`, RFC 9608 §2.
const OID_NO_REV_AVAIL: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.56");
/// `id-ad-ocsp` — the AIA accessMethod RFC 9608 §3 forbids alongside
/// `noRevAvail`.
const OID_AD_OCSP: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1");

/// [RFC 9608][rfc9608] §2: a `noRevAvail` extension is non-critical and
/// its value is `NULL`.
///
/// > name           id-ce-noRevAvail
/// > OID            { id-ce 56 }
/// > syntax         NULL (i.e. '0500'H is the DER encoding)
/// > criticality    MUST be FALSE
///
/// RFC 9608 (2024) updates RFC 5280 to allow a CA to say that no
/// revocation information will ever be published for a certificate —
/// the short-lived-certificate case, where a certificate expires before
/// revocation information could be distributed. The extension itself
/// comes from X.509 (2019) TC2; RFC 9608 is what brings it into the
/// RFC 5280 profile for public key certificates.
///
/// The companion rules — what a certificate carrying it must *not* also
/// contain — are
/// [`rfc5280.cert.no_rev_avail.exclusive`][Rfc5280NoRevAvailExclusiveLint].
/// They are separate lints because the remediation differs: this one is
/// fixed by re-encoding the extension, that one by removing another.
///
/// # A critical `noRevAvail` is also refused by `pkix-path`
///
/// RFC 5280 §6.1.3(a)(3) requires a relying party to reject a
/// certificate carrying a critical extension it cannot process, and
/// `noRevAvail` is not in `pkix-path`'s handled-critical set. So a
/// critical one fails path validation outright with
/// `Error::UnhandledCriticalExtension` and this lint reports the same
/// certificate advisorily. The overlap is the usual one between the two
/// layers.
///
/// # Behavior
///
/// - No `noRevAvail` extension → `NotApplicable`.
/// - Non-critical, value is `NULL` → `Pass`.
/// - Marked critical → `Error`.
/// - Value is anything other than `NULL` → `Error`.
///
/// [rfc9608]: https://www.rfc-editor.org/rfc/rfc9608#section-2
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc5280NoRevAvailEncodingLint;

impl Lint for Rfc5280NoRevAvailEncodingLint {
    fn id(&self) -> &'static str {
        "rfc5280.cert.no_rev_avail.encoding"
    }

    fn citation(&self) -> &'static str {
        "RFC 9608 §2"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Any
    }

    fn title(&self) -> &str {
        "noRevAvail must be non-critical with a NULL value"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc9608-2")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc9608#section-2")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        let Some(ext) = find_extension(cert, OID_NO_REV_AVAIL) else {
            return LintResult::NotApplicable;
        };
        if ext.critical {
            return LintResult::error(
                "the noRevAvail extension is marked critical; RFC 9608 §2 says its \
                 criticality MUST be FALSE",
            );
        }
        // "NULL (i.e. '0500'H is the DER encoding)". Compared as bytes
        // because that is what the section specifies, and because a
        // decoder accepting a non-minimal encoding would accept what the
        // section writes out in hex.
        if ext.extn_value.as_bytes() != [0x05, 0x00] {
            return LintResult::error(format!(
                "the noRevAvail extension value is {} octet(s), not the NULL that \
                 RFC 9608 §2 specifies as '0500'H",
                ext.extn_value.as_bytes().len()
            ));
        }
        LintResult::Pass
    }
}

/// [RFC 9608][rfc9608] §3: a certificate carrying `noRevAvail` does not
/// also point at revocation information, and is not a CA certificate.
///
/// > Certificates for CAs MUST NOT include the noRevAvail extension.
/// > Certificates that include the noRevAvail extension MUST NOT include
/// > certificate extensions that point to CRL repositories or provide
/// > locations of OCSP responders. If the noRevAvail extension is present
/// > in a certificate, then:
/// >
/// > * The certificate MUST NOT also include the basic constraints
/// >   certificate extension with the cA BOOLEAN set to TRUE […]
/// > * The certificate MUST NOT also include the CRL Distribution Points
/// >   certificate extension […]
/// > * The certificate MUST NOT also include the Freshest CRL certificate
/// >   extension […]
/// > * The Authority Information Access certificate extension, if
/// >   present, MUST NOT include an id-ad-ocsp accessMethod […]
/// >
/// > If any of the above are violated in a certificate, then the relying
/// > party MUST consider the certificate invalid.
///
/// # Each rule prevents the certificate contradicting itself
///
/// `noRevAvail` asserts that no revocation information will ever exist.
/// A certificate that also carries a CRL distribution point, a freshest
/// CRL, or an OCSP responder location says both things at once, and a
/// relying party that reads one and not the other reaches a different
/// verdict from one that reads the other. The `cA` prohibition is the
/// same hazard a level up: a CA whose own revocation status can never be
/// published cannot be withdrawn once issued.
///
/// # This lint is advisory and the RFC's sentence is not
///
/// §3 ends "the relying party MUST consider the certificate invalid",
/// which is an instruction to a verifier rather than to an issuer — so
/// unlike most of what this module reports, the rule has a second home
/// in path validation, and `pkix-path` now enforces it there with
/// `Error::NoRevAvailProfileViolation`. It has to: RFC 9608 §4 skips
/// RFC 5280 §6.1.3 step (a)(3) for a `noRevAvail` certificate and
/// `pkix-chain` implements that skip, so §3 is the only thing standing
/// between the skip and a revocation-escape hatch.
///
/// This lint is still the issuance-side half, and reports the same
/// certificate advisorily. The overlap is the usual one between the two
/// layers, and here it is deliberate: a caller that lints before issuing
/// finds the fault without needing a chain, and a relying party that
/// never lints anything is still protected.
///
/// # Behavior
///
/// - No `noRevAvail` extension → `NotApplicable`.
/// - `basicConstraints` asserts `cA=TRUE` → `Error`.
/// - `cRLDistributionPoints` present → `Error`.
/// - `freshestCRL` present → `Error`.
/// - `authorityInfoAccess` carries an `id-ad-ocsp` accessMethod →
///   `Error`.
/// - An `authorityInfoAccess` that does not decode → `Error`; the
///   section's prohibition cannot be shown to hold, and §3's consequence
///   is invalidity rather than a shrug. This is the one place in the
///   module where an undecodable extension is reported here rather than
///   left to `rfc5280.cert.extensions.syntax`.
/// - None of the above → `Pass`.
///
/// [rfc9608]: https://www.rfc-editor.org/rfc/rfc9608#section-3
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc5280NoRevAvailExclusiveLint;

impl Lint for Rfc5280NoRevAvailExclusiveLint {
    fn id(&self) -> &'static str {
        "rfc5280.cert.no_rev_avail.exclusive"
    }

    fn citation(&self) -> &'static str {
        "RFC 9608 §3"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Any
    }

    fn title(&self) -> &str {
        "a noRevAvail certificate must not be a CA or point at revocation information"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc9608-3")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc9608#section-3")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        if find_extension(cert, OID_NO_REV_AVAIL).is_none() {
            return LintResult::NotApplicable;
        }

        if asserts_ca(cert) {
            return LintResult::error(
                "the certificate carries noRevAvail and asserts cA=TRUE; RFC 9608 §3 \
                 says certificates for CAs MUST NOT include noRevAvail",
            );
        }

        for (oid, name) in [
            (OID_CRL_DISTRIBUTION_POINTS, "cRLDistributionPoints"),
            (OID_FRESHEST_CRL, "freshestCRL"),
        ] {
            if find_extension(cert, oid).is_some() {
                return LintResult::error(format!(
                    "the certificate carries noRevAvail and {name}; RFC 9608 §3 says a \
                     certificate including noRevAvail MUST NOT also include it"
                ));
            }
        }

        if let Some(aia_ext) = find_extension(cert, OID_AUTHORITY_INFO_ACCESS) {
            let Ok(aia) = x509_cert::ext::pkix::AuthorityInfoAccessSyntax::from_der(
                aia_ext.extn_value.as_bytes(),
            ) else {
                return LintResult::error(
                    "the certificate carries noRevAvail and an authorityInfoAccess that \
                     does not decode, so RFC 9608 §3's prohibition on an id-ad-ocsp \
                     accessMethod cannot be shown to hold",
                );
            };
            if aia.0.iter().any(|d| d.access_method == OID_AD_OCSP) {
                return LintResult::error(
                    "the certificate carries noRevAvail and an authorityInfoAccess with \
                     an id-ad-ocsp accessMethod; RFC 9608 §3 forbids the combination",
                );
            }
        }

        LintResult::Pass
    }
}

// ---------------------------------------------------------------------------
// rfc5280.cert.policies.explicit_text_encoding
// ---------------------------------------------------------------------------

/// `id-qt-unotice`, the user notice policy qualifier — RFC 5280 §4.2.1.4.
const ID_QT_UNOTICE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.2.2");

/// RFC 5280 §4.2.1.4 **as amended by [RFC 6818][rfc6818] §3**: a user
/// notice's `explicitText` is not an `IA5String`.
///
/// RFC 6818 replaces §4.2.1.4's tenth paragraph outright, and the
/// replacement inverts which encodings are allowed:
///
/// | encoding | RFC 5280 | RFC 6818 §3 |
/// |---|---|---|
/// | `utf8String` | SHOULD | SHOULD |
/// | `ia5String` | MAY | **MUST NOT** |
/// | `visibleString` | MUST NOT | acceptable, less preferred |
/// | `bmpString` | MUST NOT | acceptable, less preferred |
///
/// So a CA that followed RFC 5280 to the letter and chose `IA5String`
/// under its explicit MAY is now non-conforming, and the two encodings
/// RFC 5280 forbade are now permitted. This lint reports the RFC 6818
/// direction, because RFC 6818 is what updates the profile; RFC 5280
/// unamended has not been the specification since January 2013.
///
/// Only the MUST NOT is reported. The preference for `utf8String` over
/// `visibleString` and `bmpString` is a SHOULD, and this lint's
/// [`Severity::Error`] is for the prohibition — same split as
/// `rfc5280.cert.extensions.criticality` and for the same reason.
///
/// # The `DisplayText` tag is read directly
///
/// `x509_cert::ext::pkix::certpolicy::DisplayText` implements only the
/// `ia5String` and `utf8String` alternatives of RFC 5280's four-way
/// CHOICE as of x509-cert 0.3.1, so handing it a conforming
/// RFC 6818-era notice — `visibleString` or `bmpString` — fails to
/// decode, while the one encoding this lint exists to report decodes
/// fine. Using it would make the lint silent on exactly the inputs that
/// matter and noisy on the conforming ones.
///
/// `UserNotice` is unusable for a second reason: its `notice_ref` field
/// is declared `Option<GeneralizedTime>` where RFC 5280 says
/// `NoticeReference`, so a notice carrying a `noticeRef` does not decode
/// either. Both defects are described at
/// [`PolicyTreeNode::qualifiers`][ptn], which passes the qualifier
/// through undecoded for the same reason.
///
/// So this walks the `UserNotice` SEQUENCE at the TLV level and reads the
/// tag of the `DisplayText`, which is all the rule needs: the
/// prohibition is about the encoding, and the encoding *is* the tag.
///
/// [ptn]: https://docs.rs/pkix-path/latest/pkix_path/struct.PolicyTreeNode.html
///
/// # Behavior
///
/// - No `certificatePolicies` extension → `NotApplicable`.
/// - Extension present and not decodable → `NotApplicable`;
///   `rfc5280.cert.extensions.syntax` reports the decode.
/// - No `id-qt-unotice` qualifier → `Pass`.
/// - Every `explicitText` is `utf8String`, `visibleString` or
///   `bmpString` → `Pass`.
/// - An `explicitText` encoded as `IA5String` → `Error`, naming the
///   policy OID it hangs off.
/// - A `UserNotice` whose SEQUENCE cannot be walked → `Pass`; a
///   malformed qualifier is the syntax lint's finding, not this one's.
///
/// [rfc6818]: https://www.rfc-editor.org/rfc/rfc6818#section-3
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc5280ExplicitTextEncodingLint;

impl Lint for Rfc5280ExplicitTextEncodingLint {
    fn id(&self) -> &'static str {
        "rfc5280.cert.policies.explicit_text_encoding"
    }

    fn citation(&self) -> &'static str {
        "RFC 5280 §4.2.1.4 (as amended by RFC 6818 §3)"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Any
    }

    fn title(&self) -> &str {
        "user notice explicitText must not be encoded as IA5String"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc5280-4.2.1.4")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc6818#section-3")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        let Some(ext) = find_extension(cert, OID_CERTIFICATE_POLICIES) else {
            return LintResult::NotApplicable;
        };
        let Ok(policies) =
            x509_cert::ext::pkix::CertificatePolicies::from_der(ext.extn_value.as_bytes())
        else {
            return LintResult::NotApplicable;
        };

        for info in &policies.0 {
            for qualifier in info.policy_qualifiers.as_deref().unwrap_or(&[]) {
                if qualifier.policy_qualifier_id != ID_QT_UNOTICE {
                    continue;
                }
                let Some(any) = qualifier.qualifier.as_ref() else {
                    continue;
                };
                if explicit_text_is_ia5(any) == Some(true) {
                    return LintResult::error(format!(
                        "the user notice on policy {} encodes explicitText as \
                         IA5String; RFC 6818 §3 replaced RFC 5280 §4.2.1.4 and says \
                         conforming CAs MUST NOT. utf8String is preferred; \
                         visibleString and bmpString are acceptable",
                        info.policy_identifier
                    ));
                }
            }
        }

        LintResult::Pass
    }
}

/// Whether a `UserNotice` qualifier's `explicitText` is an `IA5String`.
///
/// `None` when the question cannot be answered — the qualifier is not a
/// SEQUENCE, the walk runs off the end, or there is no `explicitText` at
/// all, `explicitText` being OPTIONAL. A malformed qualifier is
/// `rfc5280.cert.extensions.syntax`'s finding (PKIX-64rb), so `None`
/// produces no report here.
///
/// Walked at the TLV level rather than decoded, because
/// `x509_cert`'s `UserNotice` and `DisplayText` cannot represent two of
/// the four `DisplayText` alternatives or a `noticeRef` at all. See the
/// lint's rustdoc.
///
/// ```text
/// UserNotice ::= SEQUENCE {
///     noticeRef        NoticeReference OPTIONAL,   -- a SEQUENCE
///     explicitText     DisplayText OPTIONAL }      -- a string CHOICE
/// ```
///
/// Both fields are OPTIONAL and their tags are disjoint — `noticeRef` is
/// constructed, every `DisplayText` alternative is a primitive string —
/// so the first element bearing a string tag is the `explicitText`
/// whatever precedes it.
fn explicit_text_is_ia5(qualifier: &der::Any) -> Option<bool> {
    use der::{Encode as _, Header, Reader as _, SliceReader, Tag};

    // The qualifier's own TLV, so the SEQUENCE header is read here rather
    // than assumed.
    let bytes = qualifier.to_der().ok()?;
    let mut reader = SliceReader::new(&bytes).ok()?;
    if Header::decode(&mut reader).ok()?.tag() != Tag::Sequence {
        return None;
    }

    while !reader.is_finished() {
        let header = Header::peek(&reader).ok()?;
        match header.tag() {
            // A DisplayText alternative. The first one is explicitText:
            // noticeRef is constructed and cannot be confused with it.
            Tag::Ia5String => return Some(true),
            Tag::Utf8String | Tag::VisibleString | Tag::BmpString => return Some(false),
            // noticeRef, or anything else this rule has no opinion on.
            _ => {
                reader.tlv_bytes().ok()?;
            }
        }
    }
    // explicitText is OPTIONAL and absent.
    None
}

// ---------------------------------------------------------------------------
// rfc5280.crl.signature.algorithm_match
// ---------------------------------------------------------------------------

/// RFC 5280 §5.1.1.2: a CRL's outer `signatureAlgorithm` and its
/// `tbsCertList.signature` are the same algorithm identifier.
///
/// > This field MUST contain the same algorithm identifier as the
/// > signature field in the sequence TBSCertList.
///
/// The CRL counterpart of
/// [`rfc5280.cert.signature.algorithm_match`][Rfc5280SignatureAlgorithmMatchLint],
/// which is §4.1.1.2's identical rule for a certificate, and it compares
/// the same way: structural equality on the decoded
/// `AlgorithmIdentifier`, so the OID and the `parameters` field must both
/// agree.
///
/// # Why a mismatch matters rather than merely being untidy
///
/// A verifier that reads the algorithm from one field and the signature
/// from the other can be made to check a signature under an algorithm the
/// signer did not use. The two fields exist because the inner one is
/// covered by the signature and the outer one is not, so the outer is the
/// one an attacker can edit — and the rule is what makes editing it
/// detectable rather than effective.
///
/// # This also satisfies the CA/B Forum's tighter wording
///
/// TLS BR §7.2's CRL Fields table requires the encoded `signatureAlgorithm`
/// to be "byte-for-byte identical to the `tbsCertList.signature`", which
/// is stricter than §5.1.1.2's "same algorithm identifier" — the RFC's
/// phrasing admits two encodings of one algorithm, such as absent versus
/// explicit NULL parameters. Structural equality on the decoded value
/// rejects that too, because the `parameters` field compares as the ASN.1
/// value it is. So there is no separate `cabf.br.tls.crl.*` lint for it:
/// one check covers both, and the forum rule is noted in
/// `pkix-lint-cabf/divergences.md` rather than duplicated.
///
/// # Behavior
///
/// - The two algorithm identifiers are equal → `Pass`.
/// - They differ → `Error`, naming both OIDs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc5280CrlSignatureAlgorithmMatchLint;

impl Lint for Rfc5280CrlSignatureAlgorithmMatchLint {
    fn id(&self) -> &'static str {
        "rfc5280.crl.signature.algorithm_match"
    }

    fn citation(&self) -> &'static str {
        "RFC 5280 §5.1.1.2"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Crl
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Any
    }

    fn title(&self) -> &str {
        "CRL signatureAlgorithm must match tbsCertList.signature"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc5280-5.1.1.2")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc5280#section-5.1.1.2")
    }

    fn check_crl(&self, crl: &x509_cert::crl::CertificateList, _now_unix: u64) -> LintResult {
        let outer = &crl.signature_algorithm;
        let inner = &crl.tbs_cert_list.signature;
        if outer == inner {
            LintResult::Pass
        } else {
            LintResult::error(format!(
                "outer signatureAlgorithm ({}) does not match tbsCertList.signature \
                 ({}); RFC 5280 §5.1.1.2 requires both to be identical",
                outer.oid, inner.oid
            ))
        }
    }
}

// ---------------------------------------------------------------------------
// rfc5280.crl.extensions.criticality
// ---------------------------------------------------------------------------

/// `cRLNumber` — RFC 5280 §5.2.3.
const OID_CRL_NUMBER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.20");
/// `deltaCRLIndicator` — RFC 5280 §5.2.4.
const OID_DELTA_CRL_INDICATOR: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.27");
/// `certificateIssuer`, a CRL *entry* extension — RFC 5280 §5.3.3.
const OID_CERTIFICATE_ISSUER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.29");

/// One CRL or CRL-entry extension whose criticality RFC 5280 §5 states as
/// a MUST.
#[derive(Clone, Copy, Debug)]
struct CrlCriticalityRule {
    oid: ObjectIdentifier,
    section: &'static str,
    must_be_critical: bool,
    name: &'static str,
    /// `true` for a CRL entry extension (§5.3), which lives on a
    /// `revokedCertificates` entry rather than on the CRL itself.
    entry_extension: bool,
}

/// Every criticality MUST that RFC 5280 §5.2 and §5.3 state, and nothing
/// weaker.
///
/// Ordered by section. Each entry quotes an explicit MUST; see the lint's
/// rustdoc for the three extensions whose criticality §5 states only
/// declaratively and which are therefore absent.
const CRL_CRITICALITY_RULES: &[CrlCriticalityRule] = &[
    // "CRL issuers conforming to this profile MUST include this extension
    // in all CRLs and MUST mark this extension as non-critical."
    CrlCriticalityRule {
        oid: OID_CRL_NUMBER,
        section: "5.2.3",
        must_be_critical: false,
        name: "cRLNumber",
        entry_extension: false,
    },
    // "A conforming CRL issuer MUST publish the referenced base CRL as a
    // complete CRL [...] MUST include a critical delta CRL indicator
    // extension."
    CrlCriticalityRule {
        oid: OID_DELTA_CRL_INDICATOR,
        section: "5.2.4",
        must_be_critical: true,
        name: "deltaCRLIndicator",
        entry_extension: false,
    },
    // "Conforming CRL issuers MUST mark this extension as non-critical."
    CrlCriticalityRule {
        oid: OID_FRESHEST_CRL,
        section: "5.2.6",
        must_be_critical: false,
        name: "freshestCRL",
        entry_extension: false,
    },
    // "This CRL extension MUST be marked as non-critical."
    CrlCriticalityRule {
        oid: OID_AUTHORITY_INFO_ACCESS,
        section: "5.2.7",
        must_be_critical: false,
        name: "authorityInfoAccess",
        entry_extension: false,
    },
    // "CRL issuers MUST mark this extension as critical since an
    // implementation that ignored this extension could not correctly
    // attribute CRL entries to certificates."
    CrlCriticalityRule {
        oid: OID_CERTIFICATE_ISSUER,
        section: "5.3.3",
        must_be_critical: true,
        name: "certificateIssuer",
        entry_extension: true,
    },
];

/// RFC 5280 §5.2 and §5.3: every CRL or CRL-entry extension whose
/// criticality the profile mandates is marked the way it mandates.
///
/// The CRL counterpart of
/// [`rfc5280.cert.extensions.criticality`][Rfc5280ExtensionCriticalityLint],
/// and the first lint in this workspace with `Scope::Crl`. Five rules:
///
/// | extension | § | requires |
/// |---|---|---|
/// | `cRLNumber` | 5.2.3 | non-critical |
/// | `deltaCRLIndicator` | 5.2.4 | critical |
/// | `freshestCRL` | 5.2.6 | non-critical |
/// | `authorityInfoAccess` | 5.2.7 | non-critical |
/// | `certificateIssuer` (entry) | 5.3.3 | critical |
///
/// `certificateIssuer` is a **CRL entry** extension (§5.3), so it is
/// checked on every `revokedCertificates` entry rather than on the CRL's
/// own extension list. The other four are CRL extensions (§5.2).
///
/// # Only explicit MUSTs, which leaves three out
///
/// §5 also describes criticality declaratively, in the form "the issuing
/// distribution point **is a critical** CRL extension", without a
/// sentence addressed to the issuer. Three extensions are specified that
/// way and only that way, and none is in the table:
///
/// | extension | § | §5 says |
/// |---|---|---|
/// | `issuingDistributionPoint` | 5.2.5 | "is a critical CRL extension" |
/// | `reasonCode` | 5.3.1 | "is a non-critical CRL entry extension" |
/// | `invalidityDate` | 5.3.2 | "is a non-critical CRL entry extension" |
///
/// The declarative form is arguably normative — §5.2.4 uses it for
/// `deltaCRLIndicator` and then backs it with an explicit MUST, which is
/// why that one *is* in the table. Reading it as a requirement on its own
/// is a defensible position and is not the one taken here, because this
/// lint reports `Severity::Error` and an `Error` wants a sentence to quote.
/// `pkix-lint/divergences.md` records the choice; anyone who wants those
/// three should add them with the reasoning written down rather than
/// silently.
///
/// Note that `issuingDistributionPoint` is not unchecked in practice:
/// `pkix-revocation` refuses a CRL carrying an unrecognised critical
/// extension and processes IDP itself, so a *non*-critical IDP is the only
/// unreported case, and it is one that cannot change a verdict.
///
/// # Overlap with `pkix-revocation` is deliberate
///
/// A critical `cRLNumber` is refused outright by `pkix-revocation`
/// (`Error::CrlNumberCritical`, `PKIX-rhmc`) because a CRL that violates
/// §5.2.3 cannot be ordered against the issuer's others. This lint also
/// reports it, at advisory severity, for the operator who wants to know
/// what their CA is emitting rather than only that a check failed. A
/// critical `authorityInfoAccess`, by contrast, is reported only here —
/// nothing about it obstructs a revocation verdict.
///
/// # Behavior
///
/// - No `crlExtensions` and no `revokedCertificates` → `Pass`.
/// - Every extension matching a rule is marked as the rule requires →
///   `Pass`.
/// - A CRL extension marked against its rule → `Error`, naming the
///   extension, the direction and the section.
/// - A `certificateIssuer` entry extension marked non-critical → `Error`,
///   naming the entry's serial number so the issuer can find it.
/// - Extensions this table does not cover → `Pass`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc5280CrlExtensionCriticalityLint;

impl Lint for Rfc5280CrlExtensionCriticalityLint {
    fn id(&self) -> &'static str {
        "rfc5280.crl.extensions.criticality"
    }

    fn citation(&self) -> &'static str {
        "RFC 5280 §5.2, §5.3"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Crl
    }

    /// Not consulted: the runner does not read `applies_to` for a
    /// `Scope::Crl` lint, exactly as it does not for `Scope::Path`. A CRL
    /// has no position in a chain.
    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Any
    }

    fn title(&self) -> &str {
        "CRL extensions whose criticality RFC 5280 mandates must be marked accordingly"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc5280-5.2")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc5280#section-5.2")
    }

    fn check_crl(&self, crl: &x509_cert::crl::CertificateList, _now_unix: u64) -> LintResult {
        let tbs = &crl.tbs_cert_list;

        for ext in tbs.crl_extensions.as_deref().unwrap_or(&[]) {
            let Some(rule) = CRL_CRITICALITY_RULES
                .iter()
                .find(|r| !r.entry_extension && r.oid == ext.extn_id)
            else {
                continue;
            };
            if ext.critical == rule.must_be_critical {
                continue;
            }
            return LintResult::error(crl_criticality_detail(rule, ext.critical, None));
        }

        for entry in tbs.revoked_certificates.as_deref().unwrap_or(&[]) {
            for ext in entry.crl_entry_extensions.as_deref().unwrap_or(&[]) {
                let Some(rule) = CRL_CRITICALITY_RULES
                    .iter()
                    .find(|r| r.entry_extension && r.oid == ext.extn_id)
                else {
                    continue;
                };
                if ext.critical == rule.must_be_critical {
                    continue;
                }
                return LintResult::error(crl_criticality_detail(
                    rule,
                    ext.critical,
                    Some(&entry.serial_number),
                ));
            }
        }

        LintResult::Pass
    }
}

/// Render the finding, naming the revoked entry when the rule is a §5.3
/// entry extension.
///
/// The serial is in the detail because a CRL can carry tens of thousands
/// of entries and "one of them has a non-critical certificateIssuer" is
/// not actionable.
fn crl_criticality_detail(
    rule: &CrlCriticalityRule,
    found_critical: bool,
    serial: Option<&x509_cert::serial_number::SerialNumber>,
) -> String {
    let required = if rule.must_be_critical {
        "critical"
    } else {
        "non-critical"
    };
    let found = if found_critical {
        "critical"
    } else {
        "non-critical"
    };
    match serial {
        Some(s) => format!(
            "the {} CRL entry extension on the entry for serial {s} is marked \
             {found}; RFC 5280 §{} requires it {required}",
            rule.name, rule.section
        ),
        None => format!(
            "the {} CRL extension is marked {found}; RFC 5280 §{} requires it \
             {required}",
            rule.name, rule.section
        ),
    }
}

#[cfg(test)]
mod tests {
    //! Independent oracle for serial-length assertions:
    //!
    //! ```text
    //! openssl x509 -in <fixture> -inform DER -noout -serial \
    //!   | sed 's/serial=//' \
    //!   | awk '{ print length($0)/2 " octets" }'
    //! ```
    //!
    //! Fixture serial-length oracle values (verified 2026-05-11):
    //!
    //! | fixture                                 | serial octets |
    //! |-----------------------------------------|--------------:|
    //! | leaf-rsa2047-365d-san-eku.der           |             3 |
    //! | leaf-p256-50d-post-sc081-100d.der       |            20 |
    //! | leaf-rsa2048-sha1.der                   |            20 |
    //!
    //! These values are the OS `openssl` reading of the certificate's
    //! `tbsCertificate.serialNumber` INTEGER content, independent of the
    //! code under test (which uses the `x509-cert` Rust crate's parser).
    //!
    //! Note on serial-length encoding semantics: `x509_cert::SerialNumber`
    //! is backed by `der::asn1::Int`, whose `as_bytes()` returns the
    //! decoded INTEGER content bytes including any leading `0x00`
    //! sign-padding byte (positive values whose high bit is set). The
    //! `Rfc5280` profile permits decode of up to 21 bytes of INTEGER
    //! content (acknowledging the RFC ambiguity between unsigned-value
    //! and encoded-content readings of "20 octets"); the encoder-side
    //! `SerialNumber::new` constructor caps at 20 bytes unsigned (which
    //! refuses 20-byte high-bit-set inputs that would encode to 21
    //! bytes). See `serial_length_lint_rejects_21_octet_high_bit_set_serial`
    //! below for the negative-path oracle that locks the lint's chosen
    //! encoded-content interpretation.
    //!
    //! Most tests in this module exercise the `> max_octets` branch by
    //! tightening the parameter (cap < the fixture's serial length)
    //! rather than constructing oversize synthetic certs; the
    //! comparison is the same `len > self.max_octets` integer test
    //! either way. The 21-byte-content negative test uses a hand-crafted
    //! serial via DER decode to exercise the high-bit-set encoding case
    //! that no in-repo fixture provides.
    //!
    //! No test uses the code under test as its own oracle.

    use super::*;
    use x509_cert::Certificate;

    fn load_cert(name: &str) -> Certificate {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../pkix-path/tests/fixtures/policy-checks/")
            .join(name);
        let der =
            std::fs::read(&path).unwrap_or_else(|e| panic!("read fixture {}: {e}", path.display()));
        <Certificate as der::Decode>::from_der(&der)
            .unwrap_or_else(|e| panic!("decode fixture {name}: {e}"))
    }

    #[test]
    fn default_lint_accepts_20_octet_serial() {
        // Oracle: `openssl x509 -serial` on leaf-p256-50d-post-sc081-100d.der
        // reports 20 octets.
        let lint = Rfc5280MaxSerialLengthLint::default();
        assert_eq!(lint.max_octets(), 20);
        let cert = load_cert("leaf-p256-50d-post-sc081-100d.der");
        assert_eq!(cert.tbs_certificate().serial_number().as_bytes().len(), 20);
        assert_eq!(
            lint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
    }

    #[test]
    fn default_lint_accepts_short_serial() {
        // Oracle: leaf-rsa2047-365d-san-eku.der has a 3-octet serial.
        let lint = Rfc5280MaxSerialLengthLint::default();
        let cert = load_cert("leaf-rsa2047-365d-san-eku.der");
        assert_eq!(cert.tbs_certificate().serial_number().as_bytes().len(), 3);
        assert_eq!(
            lint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
    }

    #[test]
    fn tightened_cap_rejects_20_octet_serial_with_attribution() {
        // Tighten the cap below the fixture's 20-octet serial — same code
        // path as the RFC-baseline rejection of a hypothetical > 20-octet
        // serial, but constructible from real fixtures (see module-level
        // oracle note).
        let mut lint = Rfc5280MaxSerialLengthLint::default();
        lint.set_parameter("max-octets", "10")
            .expect("set_parameter ok");
        let cert = load_cert("leaf-rsa2048-sha1.der");
        assert_eq!(cert.tbs_certificate().serial_number().as_bytes().len(), 20);
        match lint.check_cert(&cert, SubjectKind::Leaf, 0) {
            LintResult::Error(detail) => {
                assert!(
                    detail.contains("20 octets"),
                    "error detail must name the actual length 20; got: {detail}"
                );
                assert!(
                    detail.contains("10 octets"),
                    "error detail must name the cap 10; got: {detail}"
                );
            }
            other => panic!("expected Error, got: {other:?}"),
        }
    }

    #[test]
    fn set_parameter_to_3_keeps_3_octet_serial_passing() {
        // Boundary case: a 3-octet serial must pass when the cap is set
        // to exactly 3. Verifies the comparison is `>` not `>=`.
        let mut lint = Rfc5280MaxSerialLengthLint::default();
        lint.set_parameter("max-octets", "3").expect("set ok");
        let cert = load_cert("leaf-rsa2047-365d-san-eku.der");
        assert_eq!(cert.tbs_certificate().serial_number().as_bytes().len(), 3);
        assert_eq!(
            lint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
    }

    /// Negative path: a 20-byte unsigned high-bit-set serial encodes to
    /// 21 octets of INTEGER content (sign-byte prepended). Under the
    /// encoded-content reading of RFC 5280 §4.1.2.2, this exceeds the
    /// 20-octet cap.
    ///
    /// Oracle: the test constructs the DER INTEGER content
    /// `0x00 0x80 0x00 0x00 ... 0x00` (21 bytes) externally — the test
    /// knows by construction that the encoded content is 21 octets and
    /// that the lint must report 21. This is independent of the code
    /// under test.
    ///
    /// Locks two behaviors simultaneously: (1) x509-cert's `Int::as_bytes`
    /// does NOT strip the leading `0x00` sign byte (the lint's premise),
    /// and (2) the lint reports the encoded-content length, not the
    /// stripped unsigned-value length.
    #[test]
    fn serial_length_lint_rejects_21_octet_high_bit_set_serial() {
        use der::{Decode, Encode};
        use x509_cert::serial_number::SerialNumber;

        // Hand-craft a DER INTEGER: tag=0x02, length=0x15 (21), content
        // = 0x00 (sign byte) || 0x80 0x00..0x00 (20 unsigned bytes).
        let mut serial_der: Vec<u8> = vec![0x02, 0x15, 0x00, 0x80];
        serial_der.extend(std::iter::repeat_n(0x00, 19));
        assert_eq!(
            serial_der.len(),
            2 + 21,
            "test oracle: 21 octets of INTEGER content"
        );

        let synthetic_serial: SerialNumber = SerialNumber::from_der(&serial_der)
            .expect("Rfc5280 profile permits decode of up to 21 octets");

        // Independent length check on the constructed serial value:
        // this asserts x509-cert's documented behavior (Int::as_bytes
        // returns encoded content) before we exercise the lint.
        assert_eq!(
            synthetic_serial.as_bytes().len(),
            21,
            "x509-cert decoded the 21-byte INTEGER content without stripping the sign byte"
        );

        // Splice the synthetic serial into a real cert and re-decode
        // through the full Certificate path. The round-trip pins
        // end-to-end behavior, not just SerialNumber's surface.
        let cert = crate::raw_cert::edit_cert(&load_cert("leaf-rsa2048-365d-san-eku.der"), |c| {
            c.tbs_certificate.serial_number = synthetic_serial;
        });
        let cert_der = cert.to_der().expect("re-encode mutated cert");
        let decoded = <Certificate as der::Decode>::from_der(&cert_der)
            .expect("decode mutated cert through Rfc5280 profile");
        assert_eq!(
            decoded.tbs_certificate().serial_number().as_bytes().len(),
            21
        );

        let lint = Rfc5280MaxSerialLengthLint::default();
        assert_eq!(lint.max_octets(), 20);
        match lint.check_cert(&decoded, SubjectKind::Any, 0) {
            LintResult::Error(detail) => {
                assert!(
                    detail.contains("21 octets"),
                    "error detail must report the actual encoded length 21; got: {detail}"
                );
                assert!(
                    detail.contains("20 octets"),
                    "error detail must report the cap 20; got: {detail}"
                );
            }
            other => panic!(
                "encoded-content reading: 21-octet INTEGER content must trigger Error; got: {other:?}"
            ),
        }
    }

    #[test]
    fn set_parameter_to_2_rejects_3_octet_serial() {
        // Tighten one octet below the fixture; expect Error with both
        // actual (3) and cap (2) reported.
        let mut lint = Rfc5280MaxSerialLengthLint::default();
        lint.set_parameter("max-octets", "2").expect("set ok");
        let cert = load_cert("leaf-rsa2047-365d-san-eku.der");
        match lint.check_cert(&cert, SubjectKind::Leaf, 0) {
            LintResult::Error(detail) => {
                assert!(detail.contains("3 octets"));
                assert!(detail.contains("2 octets"));
            }
            other => panic!("expected Error, got: {other:?}"),
        }
    }

    #[test]
    fn set_parameter_unknown_id_errors() {
        let mut lint = Rfc5280MaxSerialLengthLint::default();
        let err = lint
            .set_parameter("not-a-real-parameter", "1")
            .expect_err("unknown id must error");
        match err {
            ParameterError::UnknownParameter(id) => {
                assert_eq!(id, "not-a-real-parameter");
            }
            other => panic!("expected UnknownParameter, got: {other:?}"),
        }
    }

    #[test]
    fn set_parameter_invalid_value_errors() {
        let mut lint = Rfc5280MaxSerialLengthLint::default();
        // Non-numeric input.
        let err = lint
            .set_parameter("max-octets", "not-a-number")
            .expect_err("non-numeric value must error");
        match err {
            ParameterError::InvalidValue { id, .. } => assert_eq!(id, "max-octets"),
            other => panic!("expected InvalidValue, got: {other:?}"),
        }
        // Zero is rejected (a zero cap would reject every serialNumber,
        // including valid ones — almost certainly an operator typo).
        // Validator emits a "1..=21" range message; assert the range
        // bounds appear, not a specific phrasing.
        let err_zero = lint
            .set_parameter("max-octets", "0")
            .expect_err("zero value must error");
        match err_zero {
            ParameterError::InvalidValue { id, reason } => {
                assert_eq!(id, "max-octets");
                assert!(
                    reason.contains("1..=21"),
                    "error reason must name the valid range; got: {reason}"
                );
                assert!(
                    reason.contains("got 0"),
                    "error reason must include the offending input; got: {reason}"
                );
            }
            other => panic!("expected InvalidValue, got: {other:?}"),
        }
    }

    /// PKIX-7f92.5 regression: max-octets > 21 must be rejected by
    /// set_parameter (closing the silent-weakening path).
    #[test]
    fn set_parameter_rejects_values_above_21() {
        let mut lint = Rfc5280MaxSerialLengthLint::default();
        for bogus in [
            "22",
            "64",
            "100",
            "18446744073709551615", /* usize::MAX */
        ] {
            let err = lint
                .set_parameter("max-octets", bogus)
                .expect_err("out-of-range value must error");
            match err {
                ParameterError::InvalidValue { id, reason } => {
                    assert_eq!(id, "max-octets");
                    assert!(
                        reason.contains("1..=21"),
                        "error reason must name the valid range; got: {reason}"
                    );
                }
                other => panic!("expected InvalidValue, got: {other:?}"),
            }
        }
    }

    /// PKIX-7f92.5 regression: 21 (the unsigned-value reading) is
    /// the maximum still permitted; 20 (encoded-content reading) is
    /// the default.
    #[test]
    fn set_parameter_accepts_21_for_unsigned_value_reading() {
        let mut lint = Rfc5280MaxSerialLengthLint::default();
        lint.set_parameter("max-octets", "21")
            .expect("21 is permitted (unsigned-value reading)");
        assert_eq!(lint.max_octets(), 21);
    }

    /// PKIX-7f92.39 regression: with_max_octets(0) must panic, not
    /// silently construct a lint that rejects every cert.
    #[test]
    #[should_panic(expected = "max-octets must be in the range 1..=21")]
    fn with_max_octets_zero_panics() {
        let _ = Rfc5280MaxSerialLengthLint::with_max_octets(0);
    }

    /// PKIX-7f92.39 regression: with_max_octets(22) must panic, not
    /// silently weaken the RFC baseline. Matches set_parameter's
    /// rejection semantics.
    #[test]
    #[should_panic(expected = "max-octets must be in the range 1..=21")]
    fn with_max_octets_above_21_panics() {
        let _ = Rfc5280MaxSerialLengthLint::with_max_octets(22);
    }

    #[test]
    fn parameters_advertises_max_octets() {
        let lint = Rfc5280MaxSerialLengthLint::default();
        let params = lint.parameters();
        assert_eq!(params.len(), 1);
        assert_eq!(params[0].id, "max-octets");
        assert_eq!(params[0].default_value, "20");
        assert!(!params[0].label.is_empty());
    }

    #[test]
    fn metadata_matches_rfc_section() {
        let lint = Rfc5280MaxSerialLengthLint::default();
        assert_eq!(lint.id(), "rfc5280.cert.serial_number.max_octets");
        assert_eq!(lint.citation(), "RFC 5280 §4.1.2.2");
        assert_eq!(
            lint.title(),
            "Certificate serialNumber must not exceed 20 octets"
        );
        assert_eq!(lint.spec_section_id(), Some("rfc5280-4.1.2.2"));
        assert_eq!(
            lint.spec_url(),
            Some("https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.2")
        );
    }

    // -----------------------------------------------------------------------
    // Rfc5280BasicConstraintsCaLeafLint
    //
    // Oracle: `openssl x509 -text` reports cA flag for each fixture
    // (verified 2026-05-12):
    //
    // | fixture                              | BC.cA   | cert role |
    // |--------------------------------------|---------|-----------|
    // | leaf-p256-365d-san-eku.der           | FALSE   | leaf      |
    // | webpki-self-signed-365d.der          | TRUE    | self-CA   |
    // | smime-self-signed-365d.der           | TRUE    | self-CA   |
    // | codesign-self-signed-365d.der        | TRUE    | self-CA   |
    //
    // The CA-flagged fixtures are intentionally self-signed CA certs; we
    // exercise the lint by passing them with `SubjectKind::Leaf` to test
    // the lint's negative path, since no all-extensions-set leaf-with-CA
    // fixture exists. The lint's `check_cert` does not consult `kind`
    // beyond what the runner's `applies_to` filter does, so this is a
    // faithful test of the lint's logic.
    // -----------------------------------------------------------------------

    #[test]
    fn bc_ca_leaf_lint_accepts_normal_leaf() {
        let lint = Rfc5280BasicConstraintsCaLeafLint;
        let cert = load_cert("leaf-p256-365d-san-eku.der");
        assert_eq!(
            lint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
    }

    #[test]
    fn bc_ca_leaf_lint_rejects_cert_with_ca_true() {
        let lint = Rfc5280BasicConstraintsCaLeafLint;
        // webpki-self-signed-365d.der has cA=TRUE; passed as Leaf, this
        // must trigger the lint's error path.
        let cert = load_cert("webpki-self-signed-365d.der");
        match lint.check_cert(&cert, SubjectKind::Leaf, 0) {
            LintResult::Error(detail) => {
                assert!(
                    detail.contains("cA=TRUE"),
                    "error detail must mention cA=TRUE; got: {detail}"
                );
            }
            other => panic!("expected Error, got: {other:?}"),
        }
    }

    #[test]
    fn bc_ca_leaf_lint_metadata_matches_rfc_section() {
        let lint = Rfc5280BasicConstraintsCaLeafLint;
        assert_eq!(lint.id(), "rfc5280.cert.bc.leaf_not_ca");
        assert_eq!(lint.citation(), "RFC 5280 §4.2.1.9");
        assert_eq!(
            lint.title(),
            "End-entity certificate must not assert BasicConstraints.cA=TRUE"
        );
        assert_eq!(lint.severity(), Severity::Error);
        assert_eq!(lint.scope(), Scope::Certificate);
        assert_eq!(lint.applies_to(), SubjectKind::Leaf);
        assert_eq!(lint.spec_section_id(), Some("rfc5280-4.2.1.9"));
        assert_eq!(
            lint.spec_url(),
            Some("https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9")
        );
    }

    // -----------------------------------------------------------------------
    // Rfc5280EkuServerAuthLint
    //
    // Oracle: `openssl x509 -text` reports EKU for each fixture
    // (verified 2026-05-12):
    //
    // | fixture                              | EKU                      |
    // |--------------------------------------|--------------------------|
    // | leaf-p256-365d-san-eku.der           | TLS Web Server Auth      |
    // | leaf-p256-365d-no-eku.der            | (absent)                 |
    // | leaf-p256-365d-wrong-eku.der         | E-mail Protection        |
    // -----------------------------------------------------------------------

    #[test]
    fn eku_server_auth_lint_accepts_server_auth_eku() {
        let lint = Rfc5280EkuServerAuthLint;
        let cert = load_cert("leaf-p256-365d-san-eku.der");
        assert_eq!(
            lint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
    }

    #[test]
    fn eku_server_auth_lint_rejects_missing_eku() {
        let lint = Rfc5280EkuServerAuthLint;
        let cert = load_cert("leaf-p256-365d-no-eku.der");
        match lint.check_cert(&cert, SubjectKind::Leaf, 0) {
            LintResult::Error(detail) => {
                assert!(
                    detail.contains("ExtendedKeyUsage extension absent"),
                    "error detail must mention missing EKU; got: {detail}"
                );
            }
            other => panic!("expected Error, got: {other:?}"),
        }
    }

    #[test]
    fn eku_server_auth_lint_rejects_wrong_eku() {
        let lint = Rfc5280EkuServerAuthLint;
        // leaf-p256-365d-wrong-eku.der has E-mail Protection but not Server Auth.
        let cert = load_cert("leaf-p256-365d-wrong-eku.der");
        match lint.check_cert(&cert, SubjectKind::Leaf, 0) {
            LintResult::Error(detail) => {
                assert!(
                    detail.contains("id-kp-serverAuth"),
                    "error detail must mention id-kp-serverAuth; got: {detail}"
                );
            }
            other => panic!("expected Error, got: {other:?}"),
        }
    }

    #[test]
    fn eku_server_auth_lint_metadata_matches_rfc_section() {
        let lint = Rfc5280EkuServerAuthLint;
        assert_eq!(lint.id(), "rfc5280.cert.eku.server_auth");
        assert_eq!(lint.citation(), "RFC 5280 §4.2.1.12");
        assert_eq!(
            lint.title(),
            "TLS server certificate must include id-kp-serverAuth EKU"
        );
        assert_eq!(lint.severity(), Severity::Error);
        assert_eq!(lint.scope(), Scope::Certificate);
        assert_eq!(lint.applies_to(), SubjectKind::Leaf);
        assert_eq!(lint.spec_section_id(), Some("rfc5280-4.2.1.12"));
        assert_eq!(
            lint.spec_url(),
            Some("https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12")
        );
    }

    // -----------------------------------------------------------------------
    // Rfc5280SanRequiredWhenSubjectEmptyLint
    //
    // Oracle: `openssl x509 -text` reads Subject and SAN criticality for
    // each fixture (verified 2026-05-12):
    //
    // | fixture                              | Subject empty? | SAN ext? | SAN critical? |
    // |--------------------------------------|----------------|----------|---------------|
    // | leaf-p256-365d-san-eku.der           | no             | yes      | no            |
    // | leaf-p256-365d-no-san.der            | no             | no       | n/a           |
    // | smime-self-signed-365d.der           | no             | yes      | no            |
    //
    // No empty-subject fixture exists on disk, and none is needed: the
    // lint verifies no signature, so the empty-Subject shapes are built
    // by decoding a fixture into the `raw_cert` mirror, replacing the
    // Subject with an empty `RDNSequence`, editing the extension list,
    // and re-encoding. What the generator will emit is a separate
    // question from what the lint can be shown.
    //
    // That distinction had been missed, and the cost was the whole
    // conditional branch: both tests below have a non-empty Subject, so
    // the lint returns at its first line in each and nothing past that
    // line ran. The clause RFC 5280 §4.2.1.6 states -- the one this lint
    // exists for -- had no test, and a lint that accepted every
    // empty-Subject certificate would have passed the suite.
    // -----------------------------------------------------------------------

    #[test]
    fn san_required_when_subject_empty_passes_when_subject_present() {
        let lint = Rfc5280SanRequiredWhenSubjectEmptyLint;
        let cert = load_cert("leaf-p256-365d-san-eku.der");
        assert!(
            !cert.tbs_certificate().subject().is_empty(),
            "fixture must have a non-empty Subject for this test"
        );
        assert_eq!(
            lint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
    }

    #[test]
    fn san_required_when_subject_empty_passes_with_no_san_when_subject_present() {
        // Lint must not fire on certs that have a non-empty Subject and
        // no SAN — those are out of scope for this RFC 5280 §4.2.1.6
        // clause (which is conditional on an empty Subject).
        let lint = Rfc5280SanRequiredWhenSubjectEmptyLint;
        let cert = load_cert("leaf-p256-365d-no-san.der");
        assert!(!cert.tbs_certificate().subject().is_empty());
        assert_eq!(
            lint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
    }

    /// Build an empty-Subject certificate from `leaf-p256-365d-san-eku.der`,
    /// letting `edit` reshape the extension list first.
    ///
    /// The fixture's extensions are, in order, basicConstraints, SAN and
    /// extendedKeyUsage, all three non-critical (`openssl x509 -text`,
    /// verified 2026-11-27) — which matters for the SAN-lookup tests
    /// below: SAN is not the first extension, so a predicate that found
    /// any extension other than SAN would find basicConstraints and read
    /// its criticality instead.
    fn empty_subject_cert(edit: impl FnOnce(&mut x509_cert::ext::Extensions)) -> Certificate {
        let base = load_cert("leaf-p256-365d-san-eku.der");
        let cert = crate::raw_cert::edit_cert(&base, |c| {
            c.tbs_certificate.subject = x509_cert::name::Name::default();
            let exts = c
                .tbs_certificate
                .extensions
                .as_mut()
                .expect("fixture carries extensions");
            edit(exts);
        });
        assert!(
            cert.tbs_certificate().subject().is_empty(),
            "the edited certificate must have an empty Subject"
        );
        cert
    }

    /// RFC 5280 §4.2.1.6: an empty-Subject certificate carrying a
    /// critical `subjectAltName` satisfies the clause.
    ///
    /// Also the test that pins *which* extension the lint looks at. The
    /// predicate selecting the SAN survived inversion, because with a
    /// non-empty Subject the lint never reaches it; here, inverted, it
    /// selects basicConstraints and reports the non-critical extension
    /// the certificate is allowed to have.
    #[test]
    fn san_required_when_subject_empty_passes_with_critical_san() {
        let lint = Rfc5280SanRequiredWhenSubjectEmptyLint;
        let cert = empty_subject_cert(|exts| {
            let san = exts
                .iter_mut()
                .find(|e| e.extn_id == OID_SUBJECT_ALT_NAME)
                .expect("fixture carries a SAN extension");
            san.critical = true;
        });
        assert_eq!(
            lint.check_cert(&cert, SubjectKind::Any, 0),
            LintResult::Pass
        );
    }

    /// RFC 5280 §4.2.1.6: the `subjectAltName` an empty-Subject
    /// certificate carries must be marked critical.
    ///
    /// A non-critical SAN is the subtle half of the rule. The extension
    /// is present and names the subject, so a relying party that reads it
    /// anyway sees an identity — but one it was permitted to ignore,
    /// which is the whole reason the RFC requires criticality here: with
    /// no Subject DN there is no other binding to fall back on.
    #[test]
    fn san_required_when_subject_empty_errors_on_non_critical_san() {
        let lint = Rfc5280SanRequiredWhenSubjectEmptyLint;
        // The fixture's SAN is non-critical already; leave it alone.
        let cert = empty_subject_cert(|_exts| {});
        match lint.check_cert(&cert, SubjectKind::Any, 0) {
            LintResult::Error(detail) => assert!(
                detail.contains("not marked critical"),
                "detail must name the criticality failure; got: {detail}"
            ),
            other => panic!("expected Error, got: {other:?}"),
        }
    }

    /// RFC 5280 §4.2.1.6: an empty-Subject certificate with no
    /// `subjectAltName` at all names nothing and is refused.
    #[test]
    fn san_required_when_subject_empty_errors_when_san_absent() {
        let lint = Rfc5280SanRequiredWhenSubjectEmptyLint;
        let cert = empty_subject_cert(|exts| {
            exts.retain(|e| e.extn_id != OID_SUBJECT_ALT_NAME);
        });
        match lint.check_cert(&cert, SubjectKind::Any, 0) {
            LintResult::Error(detail) => assert!(
                detail.contains("omits subjectAltName"),
                "detail must say the extension is absent, not uncritical; got: {detail}"
            ),
            other => panic!("expected Error, got: {other:?}"),
        }
    }

    /// An empty-Subject certificate with no extensions whatsoever is the
    /// same violation reached by a different route.
    #[test]
    fn san_required_when_subject_empty_errors_when_no_extensions() {
        let lint = Rfc5280SanRequiredWhenSubjectEmptyLint;
        let base = load_cert("leaf-p256-365d-san-eku.der");
        let cert = crate::raw_cert::edit_cert(&base, |c| {
            c.tbs_certificate.subject = x509_cert::name::Name::default();
            c.tbs_certificate.extensions = None;
        });
        assert!(cert.tbs_certificate().extensions().is_none());
        match lint.check_cert(&cert, SubjectKind::Any, 0) {
            LintResult::Error(detail) => assert!(
                detail.contains("no extensions"),
                "detail must name the absent extension list; got: {detail}"
            ),
            other => panic!("expected Error, got: {other:?}"),
        }
    }

    #[test]
    fn san_required_when_subject_empty_metadata_matches_rfc_section() {
        let lint = Rfc5280SanRequiredWhenSubjectEmptyLint;
        assert_eq!(lint.id(), "rfc5280.cert.san.required_when_subject_empty");
        assert_eq!(lint.citation(), "RFC 5280 §4.2.1.6");
        assert_eq!(
            lint.title(),
            "Empty-subject certificate must include a critical subjectAltName"
        );
        assert_eq!(lint.severity(), Severity::Error);
        assert_eq!(lint.scope(), Scope::Certificate);
        assert_eq!(lint.applies_to(), SubjectKind::Any);
        assert_eq!(lint.spec_section_id(), Some("rfc5280-4.2.1.6"));
        assert_eq!(
            lint.spec_url(),
            Some("https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.6")
        );
    }

    // -----------------------------------------------------------------------
    // Rfc5280SignatureAlgorithmMatchLint
    //
    // Positive-path oracle: `openssl asn1parse -i -in <fixture> -inform DER`
    // reads both the inner `tbsCertificate.signature` and outer
    // `signatureAlgorithm` SEQUENCEs. Well-formed certificates produced by
    // OpenSSL and pyca always have byte-identical outer/inner identifiers,
    // including the NULL parameters value for RSA-PKCS1 algorithms.
    // Verified 2026-05-12: all of the policy-checks/*.der fixtures pass the
    // lint.
    //
    // Negative-path oracle: x509-cert's `AlgorithmIdentifier` is
    // `AlgorithmIdentifier<Any>` with derived `PartialEq` (verified in
    // RustCrypto/formats spki/src/algorithm.rs at v0.7.x). The derived
    // impl compares the `oid` field and the `Option<Any>` parameters
    // field pairwise. `Option<T>: PartialEq where T: PartialEq` discriminates
    // `Some` from `None` at the discriminant level. `Any` itself derives
    // `PartialEq` over `(Tag, BytesOwned)`, so `Some(Any::null())` (NULL
    // tag, empty value) differs from `Some(Any { tag: OctetString, ... })`.
    // The negative tests below construct mismatched-AlgorithmIdentifier
    // certs in-memory and via DER round-trip, exercising the three
    // distinguishable mismatch cases — and lock both the lint's `Error`
    // behavior and x509-cert's decode preservation of the `Option`
    // distinction.
    // -----------------------------------------------------------------------

    #[test]
    fn signature_algorithm_match_passes_on_well_formed_rsa_fixture() {
        let lint = Rfc5280SignatureAlgorithmMatchLint;
        let cert = load_cert("leaf-rsa2048-365d-san-eku.der");
        assert_eq!(
            lint.check_cert(&cert, SubjectKind::Any, 0),
            LintResult::Pass
        );
    }

    #[test]
    fn signature_algorithm_match_passes_on_well_formed_ecdsa_fixture() {
        let lint = Rfc5280SignatureAlgorithmMatchLint;
        let cert = load_cert("leaf-p256-365d-san-eku.der");
        assert_eq!(
            lint.check_cert(&cert, SubjectKind::Any, 0),
            LintResult::Pass
        );
    }

    /// Negative path: outer `signatureAlgorithm` has `parameters: Some(NULL)`
    /// (the canonical RSA-PKCS1 shape), inner `tbsCertificate.signature` has
    /// `parameters: None`. The lint must report `Error`.
    ///
    /// Exercises the `Option` discriminant arm of the derived
    /// `AlgorithmIdentifier` `PartialEq`.
    #[test]
    fn signature_algorithm_match_rejects_outer_null_inner_absent() {
        use der::asn1::Any;

        let lint = Rfc5280SignatureAlgorithmMatchLint;
        let cert = load_cert("leaf-rsa2048-365d-san-eku.der");

        // Fixture invariant: well-formed RSA cert has matching Some(NULL)
        // on both sides; mutate only the inner to None.
        assert!(cert.signature_algorithm().parameters.is_some());
        assert_eq!(
            cert.signature_algorithm(),
            cert.tbs_certificate().signature(),
            "fixture must start with matching outer/inner identifiers"
        );

        let cert = crate::raw_cert::edit_cert(&cert, |c| {
            c.tbs_certificate.signature.parameters = None;
        });
        // Outer still has Some(NULL); confirm the mutation produced the
        // intended mismatch shape before invoking the lint.
        assert_eq!(
            cert.signature_algorithm().parameters.as_ref().unwrap(),
            &Any::null()
        );
        assert!(cert.tbs_certificate().signature().parameters.is_none());

        match lint.check_cert(&cert, SubjectKind::Any, 0) {
            LintResult::Error(detail) => {
                assert!(
                    detail.contains("does not match"),
                    "error detail must report mismatch; got: {detail}"
                );
            }
            other => panic!("expected Error on outer-NULL/inner-absent mismatch, got: {other:?}"),
        }
    }

    /// Negative path: outer has `parameters: None`, inner has `Some(NULL)`.
    /// Symmetric to the preceding test.
    #[test]
    fn signature_algorithm_match_rejects_outer_absent_inner_null() {
        let lint = Rfc5280SignatureAlgorithmMatchLint;
        let cert = crate::raw_cert::edit_cert(&load_cert("leaf-rsa2048-365d-san-eku.der"), |c| {
            c.signature_algorithm.parameters = None;
        });
        // Inner unchanged — still Some(NULL).
        assert!(cert.tbs_certificate().signature().parameters.is_some());

        match lint.check_cert(&cert, SubjectKind::Any, 0) {
            LintResult::Error(detail) => {
                assert!(
                    detail.contains("does not match"),
                    "error detail must report mismatch; got: {detail}"
                );
            }
            other => panic!("expected Error on outer-absent/inner-NULL mismatch, got: {other:?}"),
        }
    }

    /// Negative path: outer and inner carry different algorithm OIDs.
    /// Exercises the OID-mismatch arm of the comparison.
    #[test]
    fn signature_algorithm_match_rejects_oid_mismatch() {
        use der::oid::ObjectIdentifier;

        let lint = Rfc5280SignatureAlgorithmMatchLint;
        // ecdsa-with-SHA256 OID (different from RSA fixture's sha256WithRSAEncryption).
        let ecdsa_with_sha256: ObjectIdentifier = "1.2.840.10045.4.3.2".parse().unwrap();
        let cert = crate::raw_cert::edit_cert(&load_cert("leaf-rsa2048-365d-san-eku.der"), |c| {
            c.tbs_certificate.signature.oid = ecdsa_with_sha256;
        });

        match lint.check_cert(&cert, SubjectKind::Any, 0) {
            LintResult::Error(detail) => {
                assert!(
                    detail.contains("1.2.840.10045.4.3.2"),
                    "error detail must name the mutated inner OID; got: {detail}"
                );
            }
            other => panic!("expected Error on OID mismatch, got: {other:?}"),
        }
    }

    /// DER round-trip oracle: encode a Certificate whose
    /// `signature_algorithm.parameters` is `None`, decode it back, and
    /// confirm the decoded value preserves `None` rather than normalizing
    /// to `Some(NULL)`. Locks x509-cert's decode behavior — the worry the
    /// review bead raised — directly.
    #[test]
    fn algorithm_identifier_decode_preserves_option_discriminant() {
        use der::{Decode, Encode};

        let cert = crate::raw_cert::edit_cert(&load_cert("leaf-rsa2048-365d-san-eku.der"), |c| {
            c.signature_algorithm.parameters = None;
        });

        // Re-encode (signature bytes are arbitrary from the lint's POV;
        // the lint only inspects the algorithm-identifier SEQUENCEs).
        let der_bytes = cert.to_der().expect("encode mutated cert");
        let decoded = x509_cert::Certificate::from_der(&der_bytes).expect("decode mutated cert");

        assert!(
            decoded.signature_algorithm().parameters.is_none(),
            "x509-cert decode normalized None to Some(NULL); the lint's premise is invalidated"
        );

        // The lint must fire Error against the round-tripped cert — the
        // inner (unchanged, Some(NULL)) and outer (now None) differ.
        let lint = Rfc5280SignatureAlgorithmMatchLint;
        match lint.check_cert(&decoded, SubjectKind::Any, 0) {
            LintResult::Error(_) => {}
            other => panic!("expected Error after DER round-trip, got: {other:?}"),
        }
    }

    #[test]
    fn signature_algorithm_match_metadata_matches_rfc_section() {
        let lint = Rfc5280SignatureAlgorithmMatchLint;
        assert_eq!(lint.id(), "rfc5280.cert.signature.algorithm_match");
        assert_eq!(lint.citation(), "RFC 5280 §4.1.1.2");
        assert_eq!(
            lint.title(),
            "Outer signatureAlgorithm must equal tbsCertificate.signature"
        );
        assert_eq!(lint.severity(), Severity::Error);
        assert_eq!(lint.scope(), Scope::Certificate);
        assert_eq!(lint.applies_to(), SubjectKind::Any);
        assert_eq!(lint.spec_section_id(), Some("rfc5280-4.1.1.2"));
        assert_eq!(
            lint.spec_url(),
            Some("https://www.rfc-editor.org/rfc/rfc5280#section-4.1.1.2")
        );
    }

    // -----------------------------------------------------------------
    // PKIX-9kag: the §4.2.1 / §4.2.2 extension lints
    //
    // Oracle for every certificate shape below: the extension DER is
    // written out byte by byte from the ASN.1 in the cited RFC section,
    // or built with x509-cert's own encoder for that extension type, and
    // the three base fixtures' contents are read from
    // `openssl x509 -inform DER -noout -text`:
    //
    //   leaf-p256-365d-san-eku.der  issuer != subject, cA=FALSE,
    //                               SAN dNSName test.example.com, EKU
    //                               serverAuth. No AKI, no SKI, no KU.
    //   int-p256.der                issuer != subject, cA=TRUE critical,
    //                               KU keyCertSign+cRLSign, SKI. No AKI.
    //   root-p256.der               issuer == subject, cA=TRUE critical,
    //                               KU keyCertSign+cRLSign, SKI. No AKI.
    //
    // No test uses the code under test as its own oracle: the expected
    // verdict for each shape comes from the quoted normative text, and
    // the shapes themselves from `raw_cert`, which edits the DER rather
    // than going through any lint.
    // -----------------------------------------------------------------

    use der::Encode as _;
    use x509_cert::ext::Extension;

    /// Return `cert` with `oid`'s extension replaced by `value` (or
    /// added if absent), marked `critical`.
    fn with_ext(
        cert: &Certificate,
        oid: ObjectIdentifier,
        critical: bool,
        value: &[u8],
    ) -> Certificate {
        crate::raw_cert::edit_cert(cert, |c| {
            let ext = Extension {
                extn_id: oid,
                critical,
                extn_value: der::asn1::OctetString::new(value).expect("wrap extension value"),
            };
            let exts = c.tbs_certificate.extensions.get_or_insert_with(Vec::new);
            exts.retain(|e| e.extn_id != oid);
            exts.push(ext);
        })
    }

    /// Return `cert` with `oid`'s extension removed.
    fn without_ext(cert: &Certificate, oid: ObjectIdentifier) -> Certificate {
        crate::raw_cert::edit_cert(cert, |c| {
            if let Some(exts) = c.tbs_certificate.extensions.as_mut() {
                exts.retain(|e| e.extn_id != oid);
            }
        })
    }

    /// DER for an `AuthorityKeyIdentifier` with the given fields.
    fn aki_der(
        key_identifier: Option<&[u8]>,
        authority_cert_issuer: bool,
        authority_cert_serial_number: bool,
    ) -> Vec<u8> {
        use x509_cert::ext::pkix::{name::GeneralName, AuthorityKeyIdentifier};
        AuthorityKeyIdentifier {
            key_identifier: key_identifier
                .map(|k| der::asn1::OctetString::new(k).expect("wrap keyIdentifier")),
            authority_cert_issuer: authority_cert_issuer.then(|| {
                vec![GeneralName::DnsName(
                    der::asn1::Ia5String::new("issuer.example.com").expect("ia5"),
                )]
            }),
            authority_cert_serial_number: authority_cert_serial_number.then(|| {
                x509_cert::serial_number::SerialNumber::new(&[0x04, 0xd2]).expect("serial")
            }),
        }
        .to_der()
        .expect("encode AuthorityKeyIdentifier")
    }

    /// DER for a `NameConstraints` whose subtree lists hold the given
    /// `GeneralName` bases. `None` means the field is absent;
    /// `Some(&[])` means it is present and empty.
    fn nc_der(
        permitted: Option<&[x509_cert::ext::pkix::name::GeneralName]>,
        excluded: Option<&[x509_cert::ext::pkix::name::GeneralName]>,
    ) -> Vec<u8> {
        use x509_cert::ext::pkix::{constraints::name::GeneralSubtree, NameConstraints};
        let wrap = |names: Option<&[x509_cert::ext::pkix::name::GeneralName]>| {
            names.map(|ns| {
                ns.iter()
                    .map(|base| GeneralSubtree {
                        base: base.clone(),
                        minimum: 0,
                        maximum: None,
                    })
                    .collect::<Vec<_>>()
            })
        };
        NameConstraints {
            permitted_subtrees: wrap(permitted),
            excluded_subtrees: wrap(excluded),
        }
        .to_der()
        .expect("encode NameConstraints")
    }

    /// A `dNSName` `GeneralName`.
    fn dns(name: &str) -> x509_cert::ext::pkix::name::GeneralName {
        x509_cert::ext::pkix::name::GeneralName::DnsName(
            der::asn1::Ia5String::new(name).expect("dNSName is IA5"),
        )
    }

    /// DER for a `BasicConstraints` asserting `cA` and an optional
    /// `pathLenConstraint`.
    fn bc_der(ca: bool, path_len: Option<u8>) -> Vec<u8> {
        x509_cert::ext::pkix::BasicConstraints {
            ca,
            path_len_constraint: path_len,
        }
        .to_der()
        .expect("encode BasicConstraints")
    }

    /// An `rfc822Name` `GeneralName`.
    fn rfc822(addr: &str) -> x509_cert::ext::pkix::name::GeneralName {
        x509_cert::ext::pkix::name::GeneralName::Rfc822Name(
            der::asn1::Ia5String::new(addr).expect("rfc822Name is IA5"),
        )
    }

    /// DER for a `SubjectAltName` holding the given `GeneralName`s.
    fn san_der(names: &[x509_cert::ext::pkix::name::GeneralName]) -> Vec<u8> {
        x509_cert::ext::pkix::SubjectAltName(names.to_vec())
            .to_der()
            .expect("encode SubjectAltName")
    }

    /// DER for a `KeyUsage` asserting exactly `flags`.
    ///
    /// Built by folding the slice rather than taking a `FlagSet`
    /// directly: `FlagSet` belongs to the `flagset` crate, which
    /// `pkix-lint` does not depend on by name, and the fold lets the
    /// type be inferred from `KeyUsage`'s field.
    ///
    /// # Panics
    ///
    /// Panics if `flags` is empty. A `KeyUsage` asserting nothing is not
    /// a shape any test here wants, and RFC 5280 §4.2.1.3 rules it out
    /// ("When the keyUsage extension appears in a certificate, at least
    /// one of the bits MUST be set to 1").
    fn ku_der(flags: &[x509_cert::ext::pkix::KeyUsages]) -> Vec<u8> {
        let (first, rest) = flags
            .split_first()
            .expect("a KeyUsage should assert at least one bit");
        let mut set = (*first).into();
        for flag in rest {
            set |= *flag;
        }
        x509_cert::ext::pkix::KeyUsage(set)
            .to_der()
            .expect("encode KeyUsage")
    }

    /// Unwrap an `Error` result's detail, or panic naming what came back.
    #[track_caller]
    fn error_detail(result: LintResult) -> String {
        match result {
            LintResult::Error(detail) => detail.into_owned(),
            other => panic!("expected Error, got {other:?}"),
        }
    }

    // --- crate::cert predicates ---------------------------------------

    /// Oracle: `openssl x509 -noout -subject -issuer` on each fixture.
    /// root-p256 prints the same DN for both; int-p256 does not.
    #[test]
    fn self_issued_is_decided_by_the_two_name_fields() {
        assert!(is_self_issued(&load_cert("root-p256.der")));
        assert!(!is_self_issued(&load_cert("int-p256.der")));
        assert!(!is_self_issued(&load_cert("leaf-p256-365d-san-eku.der")));
    }

    /// Oracle: the `X509v3 Basic Constraints` line of each fixture's
    /// `openssl x509 -text`. A malformed extension is not an assertion
    /// of cA, so it answers `false` like an absent one.
    #[test]
    fn asserts_ca_follows_basic_constraints() {
        let leaf = load_cert("leaf-p256-365d-san-eku.der");
        assert!(asserts_ca(&load_cert("root-p256.der")));
        assert!(asserts_ca(&load_cert("int-p256.der")));
        assert!(!asserts_ca(&leaf));
        assert!(!asserts_ca(&without_ext(&leaf, OID_BASIC_CONSTRAINTS)));
        assert!(!asserts_ca(&with_ext(
            &leaf,
            OID_BASIC_CONSTRAINTS,
            true,
            b"not DER"
        )));
    }

    // --- rfc5280.cert.aki.required ------------------------------------

    /// RFC 5280 §4.2.1.1's own exception: "where a CA distributes its
    /// public key in the form of a 'self-signed' certificate, the
    /// authority key identifier MAY be omitted". root-p256 carries no
    /// AKI and must not be faulted for it.
    #[test]
    fn aki_required_exempts_a_self_issued_certificate() {
        let root = load_cert("root-p256.der");
        assert!(find_extension(&root, OID_AUTHORITY_KEY_IDENTIFIER).is_none());
        assert_eq!(
            Rfc5280AkiRequiredLint.check_cert(&root, SubjectKind::IntermediateCa, 0),
            LintResult::NotApplicable
        );
    }

    /// int-p256 is issued by root-p256 and carries no AKI, which
    /// §4.2.1.1 requires of "all certificates generated by conforming
    /// CAs".
    #[test]
    fn aki_required_faults_an_issued_certificate_with_no_aki() {
        let detail = error_detail(Rfc5280AkiRequiredLint.check_cert(
            &load_cert("int-p256.der"),
            SubjectKind::IntermediateCa,
            0,
        ));
        assert!(
            detail.contains("no authorityKeyIdentifier extension"),
            "got {detail}"
        );
    }

    #[test]
    fn aki_required_accepts_an_aki_carrying_a_key_identifier() {
        let cert = with_ext(
            &load_cert("int-p256.der"),
            OID_AUTHORITY_KEY_IDENTIFIER,
            false,
            &aki_der(Some(&[0xaa; 20]), false, false),
        );
        assert_eq!(
            Rfc5280AkiRequiredLint.check_cert(&cert, SubjectKind::IntermediateCa, 0),
            LintResult::Pass
        );
    }

    /// The rule is about the `keyIdentifier` field, not the extension.
    /// An AKI naming the issuer by name and serial satisfies the ASN.1
    /// and not §4.2.1.1.
    #[test]
    fn aki_required_faults_an_aki_without_a_key_identifier() {
        let cert = with_ext(
            &load_cert("int-p256.der"),
            OID_AUTHORITY_KEY_IDENTIFIER,
            false,
            &aki_der(None, true, true),
        );
        let detail =
            error_detail(Rfc5280AkiRequiredLint.check_cert(&cert, SubjectKind::IntermediateCa, 0));
        assert!(detail.contains("carries no \nkeyIdentifier") || detail.contains("keyIdentifier"));
        assert!(detail.contains("not merely the extension"), "got {detail}");
    }

    // --- rfc5280.cert.ski.required ------------------------------------

    /// §4.2.1.2 states its own applicability: "all certificates
    /// including the basic constraints extension [...] where the value
    /// of cA is TRUE". int-p256 is one and carries an SKI.
    #[test]
    fn ski_required_accepts_a_ca_carrying_an_ski() {
        assert_eq!(
            Rfc5280SkiRequiredLint.check_cert(
                &load_cert("int-p256.der"),
                SubjectKind::IntermediateCa,
                0
            ),
            LintResult::Pass
        );
    }

    #[test]
    fn ski_required_faults_a_ca_with_no_ski() {
        let cert = without_ext(&load_cert("int-p256.der"), OID_SUBJECT_KEY_IDENTIFIER);
        let detail =
            error_detail(Rfc5280SkiRequiredLint.check_cert(&cert, SubjectKind::IntermediateCa, 0));
        assert!(
            detail.contains("no \nsubjectKeyIdentifier") || detail.contains("subjectKeyIdentifier")
        );
        assert!(detail.contains("cA=TRUE"), "got {detail}");
    }

    /// The gate is `cA=TRUE`, not the position the runner passes. A
    /// certificate asserting cA=FALSE owes no SKI even when the runner
    /// hands it over in an intermediate's slot.
    #[test]
    fn ski_required_ignores_a_non_ca_whatever_its_position() {
        let leaf = load_cert("leaf-p256-365d-san-eku.der");
        assert!(find_extension(&leaf, OID_SUBJECT_KEY_IDENTIFIER).is_none());
        for kind in [SubjectKind::IntermediateCa, SubjectKind::AnchorIssued] {
            assert_eq!(
                Rfc5280SkiRequiredLint.check_cert(&leaf, kind, 0),
                LintResult::NotApplicable,
                "at {kind:?}"
            );
        }
    }

    // --- rfc5280.cert.nc.ca_only --------------------------------------

    #[test]
    fn nc_ca_only_accepts_a_leaf_without_name_constraints() {
        assert_eq!(
            Rfc5280NameConstraintsCaOnlyLint.check_cert(
                &load_cert("leaf-p256-365d-san-eku.der"),
                SubjectKind::Leaf,
                0
            ),
            LintResult::Pass
        );
    }

    /// "The name constraints extension, which MUST be used only in a CA
    /// certificate" — criticality is not part of the rule, so both
    /// spellings are faulted, and the detail says which one it saw.
    #[test]
    fn nc_ca_only_faults_a_leaf_at_either_criticality() {
        let leaf = load_cert("leaf-p256-365d-san-eku.der");
        let value = nc_der(Some(&[dns("example.com")]), None);

        let critical = with_ext(&leaf, OID_NAME_CONSTRAINTS, true, &value);
        let detail = error_detail(Rfc5280NameConstraintsCaOnlyLint.check_cert(
            &critical,
            SubjectKind::Leaf,
            0,
        ));
        assert!(detail.contains("critical nameConstraints"), "got {detail}");

        let noncritical = with_ext(&leaf, OID_NAME_CONSTRAINTS, false, &value);
        let detail = error_detail(Rfc5280NameConstraintsCaOnlyLint.check_cert(
            &noncritical,
            SubjectKind::Leaf,
            0,
        ));
        assert!(
            detail.contains("a nameConstraints extension"),
            "got {detail}"
        );
        assert!(!detail.contains("critical nameConstraints"), "got {detail}");
    }

    // --- rfc5280.cert.nc.non_empty ------------------------------------

    #[test]
    fn nc_non_empty_ignores_a_certificate_without_name_constraints() {
        assert_eq!(
            Rfc5280NameConstraintsNonEmptyLint.check_cert(
                &load_cert("int-p256.der"),
                SubjectKind::IntermediateCa,
                0
            ),
            LintResult::NotApplicable
        );
    }

    /// "Conforming CAs MUST NOT issue certificates where name
    /// constraints is an empty sequence." The DER is `30 00` — written
    /// out from §4.2.1.10's ASN.1, and the same bytes x509-limbo's
    /// `webpki::nc::intermediate-permitted-excluded-subtrees-both-null`
    /// carries.
    #[test]
    fn nc_non_empty_faults_an_empty_sequence() {
        let cert = with_ext(
            &load_cert("int-p256.der"),
            OID_NAME_CONSTRAINTS,
            true,
            &[0x30, 0x00],
        );
        let detail = error_detail(Rfc5280NameConstraintsNonEmptyLint.check_cert(
            &cert,
            SubjectKind::IntermediateCa,
            0,
        ));
        assert!(detail.contains("empty SEQUENCE"), "got {detail}");
        assert!(detail.contains("constrains \nnothing") || detail.contains("constrains"));
    }

    /// `GeneralSubtrees ::= SEQUENCE SIZE (1..MAX)`, so two present but
    /// empty subtree lists constrain nothing either. The DER is
    /// `30 04 A0 00 A1 00` — the bytes x509-limbo's
    /// `webpki::nc::intermediate-permitted-excluded-subtrees-both-empty-sequences`
    /// carries, and the shape x509-cert decodes into two empty `Vec`s
    /// rather than rejecting.
    #[test]
    fn nc_non_empty_faults_two_present_but_empty_subtree_lists() {
        let cert = with_ext(
            &load_cert("int-p256.der"),
            OID_NAME_CONSTRAINTS,
            true,
            &[0x30, 0x04, 0xa0, 0x00, 0xa1, 0x00],
        );
        let detail = error_detail(Rfc5280NameConstraintsNonEmptyLint.check_cert(
            &cert,
            SubjectKind::IntermediateCa,
            0,
        ));
        assert!(detail.contains("both are empty SEQUENCEs"), "got {detail}");
    }

    /// One empty list and one absent: still nothing constrained, and the
    /// detail must say which field it found.
    #[test]
    fn nc_non_empty_faults_one_empty_list_with_the_other_absent() {
        let int = load_cert("int-p256.der");

        let cert = with_ext(&int, OID_NAME_CONSTRAINTS, true, &nc_der(Some(&[]), None));
        let detail = error_detail(Rfc5280NameConstraintsNonEmptyLint.check_cert(
            &cert,
            SubjectKind::IntermediateCa,
            0,
        ));
        assert!(detail.contains("empty permittedSubtrees"), "got {detail}");

        let cert = with_ext(&int, OID_NAME_CONSTRAINTS, true, &nc_der(None, Some(&[])));
        let detail = error_detail(Rfc5280NameConstraintsNonEmptyLint.check_cert(
            &cert,
            SubjectKind::IntermediateCa,
            0,
        ));
        assert!(detail.contains("empty excludedSubtrees"), "got {detail}");
    }

    #[test]
    fn nc_non_empty_accepts_one_non_empty_list() {
        let int = load_cert("int-p256.der");
        for value in [
            nc_der(Some(&[dns("example.com")]), None),
            nc_der(None, Some(&[dns("bad.example.com")])),
            nc_der(Some(&[]), Some(&[dns("bad.example.com")])),
        ] {
            let cert = with_ext(&int, OID_NAME_CONSTRAINTS, true, &value);
            assert_eq!(
                Rfc5280NameConstraintsNonEmptyLint.check_cert(
                    &cert,
                    SubjectKind::IntermediateCa,
                    0
                ),
                LintResult::Pass
            );
        }
    }

    // --- rfc5280.cert.extensions.criticality_preference ----------------

    /// The table is RFC 5280 §4.2's six criticality SHOULDs, pinned by
    /// OID, section and preferred marking. Pinned rather than counted,
    /// because "six" is also what a table with a duplicated row and a
    /// missing one adds up to.
    ///
    /// Oracle: RFC 5280 §4.2, each sentence read from the RFC:
    /// §4.2.1.3 "SHOULD mark this extension as critical";
    /// §4.2.1.5 "SHOULD mark this extension as critical";
    /// §4.2.1.6 "SHOULD mark the subjectAltName extension as
    /// non-critical" (non-empty subject);
    /// §4.2.1.7 "SHOULD mark this extension as non-critical";
    /// §4.2.1.12 "SHOULD NOT mark this extension as critical if the
    /// anyExtendedKeyUsage KeyPurposeId is present";
    /// §4.2.1.13 "The extension SHOULD be non-critical".
    #[test]
    fn the_preference_table_is_rfc5280_4_2s_six_criticality_shoulds() {
        let listed: Vec<(&str, String, bool)> = CRITICALITY_PREFERENCES
            .iter()
            .map(|p| (p.section, p.oid.to_string(), p.prefer_critical))
            .collect();
        let listed: Vec<(&str, &str, bool)> = listed
            .iter()
            .map(|(s, o, c)| (*s, o.as_str(), *c))
            .collect();
        assert_eq!(
            listed,
            [
                ("4.2.1.3", "2.5.29.15", true),
                ("4.2.1.5", "2.5.29.33", true),
                ("4.2.1.6", "2.5.29.17", false),
                ("4.2.1.7", "2.5.29.18", false),
                ("4.2.1.12", "2.5.29.37", false),
                ("4.2.1.13", "2.5.29.31", false),
            ]
        );
    }

    /// The two criticality tables are disjoint. A rule in both would be
    /// reported twice at two severities, which is the exact confusion
    /// splitting them was meant to prevent.
    ///
    /// §4.2.1.6 is the section that states both a MUST and a SHOULD
    /// about `subjectAltName`'s criticality, and it is still not an
    /// overlap: the MUST half is not in either table. It belongs to
    /// `rfc5280.cert.san.required_when_subject_empty`, which owns
    /// §4.2.1.6's empty-subject rule whole — present *and* critical.
    /// Asserted here too, because "not in this table" is only reassuring
    /// if the rule is somewhere.
    #[test]
    fn the_two_criticality_tables_are_disjoint() {
        for pref in CRITICALITY_PREFERENCES {
            assert!(
                !CRITICALITY_RULES.iter().any(|r| r.oid == pref.oid),
                "{} is in both tables; one rule cannot be both a MUST and a SHOULD",
                pref.name
            );
        }

        // And §4.2.1.6's MUST half is implemented, by the lint that owns
        // the whole empty-subject rule.
        let empty_non_critical = empty_subject_cert(|exts| {
            exts.retain(|e| e.extn_id != OID_SUBJECT_ALT_NAME);
            exts.push(Extension {
                extn_id: OID_SUBJECT_ALT_NAME,
                critical: false,
                extn_value: der::asn1::OctetString::new([0x30, 0x00]).expect("wrap"),
            });
        });
        assert!(
            matches!(
                Rfc5280SanRequiredWhenSubjectEmptyLint.check_cert(
                    &empty_non_critical,
                    SubjectKind::Leaf,
                    0
                ),
                LintResult::Error(_)
            ),
            "§4.2.1.6's criticality MUST has to be reported by someone"
        );
    }

    /// Each unconditional preference, in both directions: marked as §4.2
    /// prefers → `Pass`, marked against it → `Warn`.
    #[test]
    fn each_unconditional_preference_is_reported_only_when_deviated_from() {
        for (oid, name, prefer_critical) in [
            (OID_KEY_USAGE, "keyUsage", true),
            (OID_POLICY_MAPPINGS, "policyMappings", true),
            (OID_ISSUER_ALT_NAME, "issuerAltName", false),
            (OID_CRL_DISTRIBUTION_POINTS, "cRLDistributionPoints", false),
        ] {
            let base = load_cert("leaf-p256-365d-san-eku.der");

            let conforming = with_ext(&base, oid, prefer_critical, &[0x30, 0x00]);
            assert_eq!(
                Rfc5280ExtensionCriticalityPreferenceLint.check_cert(
                    &conforming,
                    SubjectKind::Leaf,
                    0
                ),
                LintResult::Pass,
                "{name} marked as §4.2 prefers"
            );

            let deviating = with_ext(&base, oid, !prefer_critical, &[0x30, 0x00]);
            let result = Rfc5280ExtensionCriticalityPreferenceLint.check_cert(
                &deviating,
                SubjectKind::Leaf,
                0,
            );
            let LintResult::Warn(detail) = result else {
                panic!("{name} marked against §4.2's preference must warn, got {result:?}");
            };
            assert!(detail.contains(name), "{name}: got {detail}");
        }
    }

    /// RFC 5280 §4.2.1.6: the preference applies only when the subject
    /// distinguished name is non-empty. With an empty subject the same
    /// section states the opposite as a MUST, which is the other lint's.
    ///
    /// Both halves asserted, because getting the condition backwards
    /// would report a certificate that is obeying a MUST.
    #[test]
    fn the_san_preference_applies_only_to_a_non_empty_subject() {
        // Non-empty subject, critical SAN: against the preference.
        let non_empty = load_cert("leaf-p256-365d-san-eku.der");
        assert!(!non_empty.tbs_certificate().subject().is_empty());
        let critical_san = with_ext(&non_empty, OID_SUBJECT_ALT_NAME, true, &[0x30, 0x00]);
        assert!(matches!(
            Rfc5280ExtensionCriticalityPreferenceLint.check_cert(
                &critical_san,
                SubjectKind::Leaf,
                0
            ),
            LintResult::Warn(_)
        ));

        // Empty subject, critical SAN: §4.2.1.6 REQUIRES critical here,
        // so this lint must be silent and the MUST lint must pass it.
        let empty = empty_subject_cert(|exts| {
            exts.retain(|e| e.extn_id != OID_SUBJECT_ALT_NAME);
            exts.push(Extension {
                extn_id: OID_SUBJECT_ALT_NAME,
                critical: true,
                extn_value: der::asn1::OctetString::new([0x30, 0x00]).expect("wrap"),
            });
        });
        assert!(empty.tbs_certificate().subject().is_empty());
        assert_eq!(
            Rfc5280ExtensionCriticalityPreferenceLint.check_cert(&empty, SubjectKind::Leaf, 0),
            LintResult::Pass,
            "with an empty subject a critical SAN obeys §4.2.1.6's MUST; warning \
             about it would contradict the other lint"
        );
        assert_eq!(
            Rfc5280SanRequiredWhenSubjectEmptyLint.check_cert(&empty, SubjectKind::Leaf, 0),
            LintResult::Pass,
            "and the lint that owns §4.2.1.6's empty-subject rule agrees"
        );
    }

    /// RFC 5280 §4.2.1.12: the preference applies only when
    /// `anyExtendedKeyUsage` is asserted. A critical EKU without it is
    /// explicitly permitted — "This extension MAY, at the option of the
    /// certificate issuer, be either critical or non-critical."
    #[test]
    fn the_eku_preference_applies_only_when_any_extended_key_usage_is_asserted() {
        use x509_cert::ext::pkix::ExtendedKeyUsage;

        let base = load_cert("leaf-p256-365d-san-eku.der");
        let eku = |oids: &[&str]| {
            ExtendedKeyUsage(
                oids.iter()
                    .map(|o| ObjectIdentifier::new_unwrap(o))
                    .collect(),
            )
            .to_der()
            .expect("encode ExtendedKeyUsage")
        };

        // Critical EKU, no anyExtendedKeyUsage: §4.2.1.12 permits either
        // marking, so nothing to report.
        let serverauth_only = with_ext(
            &base,
            OID_EXTENDED_KEY_USAGE,
            true,
            &eku(&["1.3.6.1.5.5.7.3.1"]),
        );
        assert_eq!(
            Rfc5280ExtensionCriticalityPreferenceLint.check_cert(
                &serverauth_only,
                SubjectKind::Leaf,
                0
            ),
            LintResult::Pass,
            "§4.2.1.12 leaves criticality to the issuer unless anyExtendedKeyUsage \
             is present"
        );

        // Critical EKU asserting anyExtendedKeyUsage: against the
        // preference.
        let with_any = with_ext(
            &base,
            OID_EXTENDED_KEY_USAGE,
            true,
            &eku(&["1.3.6.1.5.5.7.3.1", "2.5.29.37.0"]),
        );
        let result =
            Rfc5280ExtensionCriticalityPreferenceLint.check_cert(&with_any, SubjectKind::Leaf, 0);
        let LintResult::Warn(detail) = result else {
            panic!("got {result:?}");
        };
        assert!(detail.contains("anyExtendedKeyUsage"), "got {detail}");

        // Non-critical and asserting it: conforming.
        let non_critical_any =
            with_ext(&base, OID_EXTENDED_KEY_USAGE, false, &eku(&["2.5.29.37.0"]));
        assert_eq!(
            Rfc5280ExtensionCriticalityPreferenceLint.check_cert(
                &non_critical_any,
                SubjectKind::Leaf,
                0
            ),
            LintResult::Pass
        );
    }

    /// An `extendedKeyUsage` that does not decode leaves the condition
    /// unestablished, so this lint says nothing and
    /// `rfc5280.cert.extensions.syntax` reports the decode (PKIX-64rb).
    /// Fail-quiet is right for a SHOULD whose condition cannot be read.
    #[test]
    fn an_undecodable_eku_is_not_this_lints_finding() {
        let cert = with_ext(
            &load_cert("leaf-p256-365d-san-eku.der"),
            OID_EXTENDED_KEY_USAGE,
            true,
            &[0xff, 0xfe],
        );
        assert_eq!(
            Rfc5280ExtensionCriticalityPreferenceLint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
        assert!(matches!(
            Rfc5280ExtensionSyntaxLint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Error(_)
        ));
    }

    #[test]
    fn criticality_preference_metadata_is_a_warn_lint() {
        assert_eq!(
            Rfc5280ExtensionCriticalityPreferenceLint.id(),
            "rfc5280.cert.extensions.criticality_preference"
        );
        assert_eq!(
            Rfc5280ExtensionCriticalityPreferenceLint.severity(),
            Severity::Warn
        );
        assert_eq!(
            Rfc5280ExtensionCriticalityPreferenceLint.citation(),
            "RFC 5280 §4.2"
        );
        // The MUST lint stays an Error. Both ids are published config
        // keys and the severities are what distinguish them.
        assert_eq!(Rfc5280ExtensionCriticalityLint.severity(), Severity::Error);
    }

    // --- RFC 9925 unsigned certificates --------------------------------

    /// Turn a certificate into a conforming RFC 9925 §3.1 unsigned one:
    /// both `AlgorithmIdentifier`s set to `id-alg-unsigned` with
    /// parameters omitted, and a zero-length `signatureValue`.
    ///
    /// `placeholder_issuer` picks between §3.2's two permitted forms.
    /// `true` gives the single-RDN `id-rdna-unsigned` name, which is the
    /// form that is *not* structurally self-issued and so the one that
    /// reaches the lint's RFC 9925 §3.3 exception rather than RFC 5280
    /// §4.2.1.1's.
    fn make_unsigned(base: &Certificate, placeholder_issuer: bool) -> Certificate {
        let unsigned_alg = x509_cert::spki::AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.36"),
            parameters: None,
        };
        crate::raw_cert::edit_cert(base, |c| {
            c.tbs_certificate.signature = unsigned_alg.clone();
            c.signature_algorithm = unsigned_alg;
            c.signature = der::asn1::BitString::new(0, []).expect("empty BIT STRING");
            if placeholder_issuer {
                // 1.3.6.1.5.5.7.25.1=#0C00 — RFC 9925 §3.2's
                // id-rdna-unsigned with a zero-length UTF8String.
                c.tbs_certificate.issuer = x509_cert::name::Name::from_der(&[
                    0x30, 0x10, 0x31, 0x0e, 0x30, 0x0c, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05,
                    0x07, 0x19, 0x01, 0x0c, 0x00,
                ])
                .expect("decode the id-rdna-unsigned placeholder name");
            }
        })
    }

    /// The predicate reads the inner `signature` field, and an ordinary
    /// certificate is not unsigned.
    #[test]
    fn is_unsigned_certificate_reads_the_tbs_signature_field() {
        let plain = load_cert("leaf-p256-365d-san-eku.der");
        assert!(!is_unsigned_certificate(&plain));
        assert!(is_unsigned_certificate(&make_unsigned(&plain, false)));
        assert!(is_unsigned_certificate(&make_unsigned(&plain, true)));
    }

    /// The placeholder-issuer form is the case RFC 9925 §3.3 exists for.
    /// Its issuer is not its subject, so RFC 5280 §4.2.1.1's self-issued
    /// exception does not reach it, and before §3.3 was honoured the lint
    /// reported a conforming certificate for omitting an extension the
    /// RFC that defines it says to omit.
    ///
    /// Oracle: RFC 9925 §3.3, "This document updates \[RFC5280\] to also
    /// permit omitting the authority key identifier in unsigned
    /// certificates."
    #[test]
    fn aki_required_honours_rfc9925_for_the_placeholder_issuer_form() {
        let base = load_cert("leaf-p256-365d-san-eku.der");
        let unsigned = make_unsigned(&base, true);

        assert!(
            !is_self_issued(&unsigned),
            "the placeholder-issuer form must not be structurally self-issued, \
             or this test proves nothing about the RFC 9925 exception"
        );
        assert!(
            find_extension(&unsigned, OID_AUTHORITY_KEY_IDENTIFIER).is_none(),
            "fixture must carry no AKI"
        );
        assert_eq!(
            Rfc5280AkiRequiredLint.check_cert(&unsigned, SubjectKind::Leaf, 0),
            LintResult::NotApplicable
        );

        // The control: the same certificate still signed, same missing
        // AKI, is still reported. Without this the test above would pass
        // on a lint that had stopped checking anything.
        assert!(matches!(
            Rfc5280AkiRequiredLint.check_cert(&base, SubjectKind::Leaf, 0),
            LintResult::Error(_)
        ));
    }

    /// RFC 9925 §3.2's other form sets issuer = subject, so RFC 5280
    /// §4.2.1.1's own exception already covers it. Pinned because §3.2
    /// says such a certificate "is not considered self-signed or
    /// self-issued" while `is_self_issued` answers `true` for it — the
    /// outcome is right and the route is the one the scope note on that
    /// predicate describes.
    #[test]
    fn aki_required_reaches_the_same_answer_for_the_issuer_equals_subject_form() {
        let unsigned = make_unsigned(&load_cert("root-p256.der"), false);
        assert!(is_self_issued(&unsigned));
        assert!(is_unsigned_certificate(&unsigned));
        assert_eq!(
            Rfc5280AkiRequiredLint.check_cert(&unsigned, SubjectKind::Leaf, 0),
            LintResult::NotApplicable
        );
    }

    /// RFC 9925 §3.1 sets both algorithm fields to `id-alg-unsigned`, so
    /// a conforming unsigned certificate satisfies the match lint. Worth
    /// pinning: the predicate reads only the inner field, and this is
    /// what keeps that from being a gap — a certificate claiming
    /// `id-alg-unsigned` in one field only is still reported.
    #[test]
    fn an_unsigned_certificate_satisfies_the_signature_algorithm_match_lint() {
        let unsigned = make_unsigned(&load_cert("leaf-p256-365d-san-eku.der"), true);
        assert_eq!(
            Rfc5280SignatureAlgorithmMatchLint.check_cert(&unsigned, SubjectKind::Leaf, 0),
            LintResult::Pass
        );

        // Inner field only: the two no longer agree, and the match lint
        // is what says so.
        let half = crate::raw_cert::edit_cert(&load_cert("leaf-p256-365d-san-eku.der"), |c| {
            c.tbs_certificate.signature = x509_cert::spki::AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.36"),
                parameters: None,
            };
        });
        assert!(is_unsigned_certificate(&half));
        assert!(matches!(
            Rfc5280SignatureAlgorithmMatchLint.check_cert(&half, SubjectKind::Leaf, 0),
            LintResult::Error(_)
        ));
    }

    // --- rfc5280.cert.no_rev_avail.encoding and .exclusive -------------

    /// DER for a `NULL`, the value RFC 9608 §2 gives `noRevAvail`.
    const NO_REV_AVAIL_NULL: &[u8] = &[0x05, 0x00];

    fn with_no_rev_avail(base: &Certificate, critical: bool, value: &[u8]) -> Certificate {
        with_ext(base, OID_NO_REV_AVAIL, critical, value)
    }

    /// A conforming leaf: non-critical, `NULL`, no CA flag, nothing
    /// pointing at revocation information.
    fn conforming_no_rev_avail() -> Certificate {
        // leaf-p256-365d-no-san.der carries basicConstraints cA=FALSE and
        // an EKU, and no CDP, freshestCRL or AIA. Oracle: `openssl x509
        // -text` (verified 2026-11-29).
        with_no_rev_avail(
            &load_cert("leaf-p256-365d-no-san.der"),
            false,
            NO_REV_AVAIL_NULL,
        )
    }

    #[test]
    fn no_rev_avail_accepts_a_conforming_certificate() {
        let cert = conforming_no_rev_avail();
        assert_eq!(
            Rfc5280NoRevAvailEncodingLint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
        assert_eq!(
            Rfc5280NoRevAvailExclusiveLint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
    }

    /// Both lints are silent on a certificate that does not carry the
    /// extension, which is almost every certificate.
    #[test]
    fn no_rev_avail_is_not_applicable_without_the_extension() {
        let plain = load_cert("leaf-p256-365d-no-san.der");
        assert_eq!(
            Rfc5280NoRevAvailEncodingLint.check_cert(&plain, SubjectKind::Leaf, 0),
            LintResult::NotApplicable
        );
        assert_eq!(
            Rfc5280NoRevAvailExclusiveLint.check_cert(&plain, SubjectKind::Leaf, 0),
            LintResult::NotApplicable
        );
    }

    /// RFC 9608 §2: "criticality MUST be FALSE".
    #[test]
    fn no_rev_avail_encoding_faults_a_critical_extension() {
        let cert = with_no_rev_avail(
            &load_cert("leaf-p256-365d-no-san.der"),
            true,
            NO_REV_AVAIL_NULL,
        );
        let detail =
            error_detail(Rfc5280NoRevAvailEncodingLint.check_cert(&cert, SubjectKind::Leaf, 0));
        assert!(detail.contains("critical"), "got {detail}");
        assert!(detail.contains("9608"), "got {detail}");
    }

    /// RFC 9608 §2: "syntax NULL (i.e. '0500'H is the DER encoding)".
    #[test]
    fn no_rev_avail_encoding_faults_a_non_null_value() {
        for value in [&[0x30, 0x00][..], &[0x01, 0x01, 0xff][..], &[][..]] {
            let cert = with_no_rev_avail(&load_cert("leaf-p256-365d-no-san.der"), false, value);
            assert!(
                matches!(
                    Rfc5280NoRevAvailEncodingLint.check_cert(&cert, SubjectKind::Leaf, 0),
                    LintResult::Error(_)
                ),
                "{value:02x?} is not the NULL RFC 9608 §2 specifies"
            );
        }
    }

    /// RFC 9608 §3: "Certificates for CAs MUST NOT include the noRevAvail
    /// extension."
    ///
    /// The hazard this one prevents is a CA whose own revocation status
    /// can never be published, and so cannot be withdrawn once issued.
    #[test]
    fn no_rev_avail_exclusive_faults_a_ca_certificate() {
        let ca = with_no_rev_avail(&load_cert("int-p256.der"), false, NO_REV_AVAIL_NULL);
        assert!(asserts_ca(&ca), "fixture must assert cA");
        let detail = error_detail(Rfc5280NoRevAvailExclusiveLint.check_cert(
            &ca,
            SubjectKind::IntermediateCa,
            0,
        ));
        assert!(detail.contains("cA=TRUE"), "got {detail}");
        assert!(detail.contains("9608"), "got {detail}");
    }

    /// RFC 9608 §3's two extension prohibitions. A certificate carrying
    /// both `noRevAvail` and one of these says no revocation information
    /// exists and names where to find it.
    #[test]
    fn no_rev_avail_exclusive_faults_a_crl_pointer() {
        for (oid, name) in [
            (OID_CRL_DISTRIBUTION_POINTS, "cRLDistributionPoints"),
            (OID_FRESHEST_CRL, "freshestCRL"),
        ] {
            let cert = with_ext(&conforming_no_rev_avail(), oid, false, &[0x30, 0x00]);
            let detail = error_detail(Rfc5280NoRevAvailExclusiveLint.check_cert(
                &cert,
                SubjectKind::Leaf,
                0,
            ));
            assert!(detail.contains(name), "got {detail}");
        }
    }

    /// RFC 9608 §3: an `authorityInfoAccess` may be present but "MUST NOT
    /// include an id-ad-ocsp accessMethod". So the prohibition is on one
    /// accessMethod and not on the extension.
    #[test]
    fn no_rev_avail_exclusive_faults_only_the_ocsp_access_method() {
        use x509_cert::ext::pkix::name::GeneralName;
        use x509_cert::ext::pkix::{AccessDescription, AuthorityInfoAccessSyntax};

        let aia = |method: &str| {
            AuthorityInfoAccessSyntax(vec![AccessDescription {
                access_method: ObjectIdentifier::new_unwrap(method),
                access_location: GeneralName::UniformResourceIdentifier(
                    der::asn1::Ia5String::new("http://example.com").expect("ia5"),
                ),
            }])
            .to_der()
            .expect("encode AuthorityInfoAccessSyntax")
        };

        // id-ad-caIssuers: permitted alongside noRevAvail.
        let ca_issuers = with_ext(
            &conforming_no_rev_avail(),
            OID_AUTHORITY_INFO_ACCESS,
            false,
            &aia("1.3.6.1.5.5.7.48.2"),
        );
        assert_eq!(
            Rfc5280NoRevAvailExclusiveLint.check_cert(&ca_issuers, SubjectKind::Leaf, 0),
            LintResult::Pass,
            "§3 forbids an id-ad-ocsp accessMethod, not the AIA extension"
        );

        // id-ad-ocsp: forbidden.
        let ocsp = with_ext(
            &conforming_no_rev_avail(),
            OID_AUTHORITY_INFO_ACCESS,
            false,
            &aia("1.3.6.1.5.5.7.48.1"),
        );
        let detail =
            error_detail(Rfc5280NoRevAvailExclusiveLint.check_cert(&ocsp, SubjectKind::Leaf, 0));
        assert!(detail.contains("id-ad-ocsp"), "got {detail}");
    }

    /// An undecodable AIA is reported here rather than deferred, because
    /// §3's consequence is that the relying party "MUST consider the
    /// certificate invalid" and a prohibition that cannot be shown to
    /// hold has not been met. This is the one place in the module where
    /// an unreadable extension is this lint's finding.
    #[test]
    fn no_rev_avail_exclusive_faults_an_undecodable_aia() {
        let cert = with_ext(
            &conforming_no_rev_avail(),
            OID_AUTHORITY_INFO_ACCESS,
            false,
            &[0xff, 0xfe],
        );
        let detail =
            error_detail(Rfc5280NoRevAvailExclusiveLint.check_cert(&cert, SubjectKind::Leaf, 0));
        assert!(detail.contains("does not decode"), "got {detail}");
    }

    /// The two lints answer different questions, so a certificate can
    /// fail one and pass the other. Worth pinning: it is why they are two
    /// ids an operator can deviate separately.
    #[test]
    fn no_rev_avail_encoding_and_exclusive_are_independent() {
        // Correct encoding, prohibited companion.
        let bad_companion = with_ext(
            &conforming_no_rev_avail(),
            OID_CRL_DISTRIBUTION_POINTS,
            false,
            &[0x30, 0x00],
        );
        assert_eq!(
            Rfc5280NoRevAvailEncodingLint.check_cert(&bad_companion, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
        assert!(matches!(
            Rfc5280NoRevAvailExclusiveLint.check_cert(&bad_companion, SubjectKind::Leaf, 0),
            LintResult::Error(_)
        ));

        // Critical extension, nothing else wrong.
        let bad_encoding = with_no_rev_avail(
            &load_cert("leaf-p256-365d-no-san.der"),
            true,
            NO_REV_AVAIL_NULL,
        );
        assert!(matches!(
            Rfc5280NoRevAvailEncodingLint.check_cert(&bad_encoding, SubjectKind::Leaf, 0),
            LintResult::Error(_)
        ));
        assert_eq!(
            Rfc5280NoRevAvailExclusiveLint.check_cert(&bad_encoding, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
    }

    #[test]
    fn no_rev_avail_metadata_cites_rfc9608() {
        assert_eq!(
            Rfc5280NoRevAvailEncodingLint.id(),
            "rfc5280.cert.no_rev_avail.encoding"
        );
        assert_eq!(Rfc5280NoRevAvailEncodingLint.citation(), "RFC 9608 §2");
        assert_eq!(
            Rfc5280NoRevAvailExclusiveLint.id(),
            "rfc5280.cert.no_rev_avail.exclusive"
        );
        assert_eq!(Rfc5280NoRevAvailExclusiveLint.citation(), "RFC 9608 §3");
        assert_eq!(Rfc5280NoRevAvailEncodingLint.severity(), Severity::Error);
        assert_eq!(Rfc5280NoRevAvailExclusiveLint.severity(), Severity::Error);
    }

    // --- rfc5280.cert.policies.explicit_text_encoding ------------------

    /// DER for a `certificatePolicies` holding one policy whose user
    /// notice carries an `explicitText` with the given tag.
    ///
    /// Hand-encoded because the point is the tag: `x509_cert`'s
    /// `DisplayText` cannot represent `visibleString` or `bmpString` at
    /// all, so the two encodings RFC 6818 newly permits are unreachable
    /// through the typed API. `notice_ref` is omitted — it is OPTIONAL,
    /// and the upstream type declares it as a `GeneralizedTime` anyway.
    fn policies_with_explicit_text(tag: u8, body: &[u8]) -> Vec<u8> {
        // DisplayText, the chosen alternative.
        let mut display = vec![tag, u8::try_from(body.len()).expect("short body")];
        display.extend_from_slice(body);
        // UserNotice ::= SEQUENCE { noticeRef OPTIONAL, explicitText OPTIONAL }
        let mut notice = vec![0x30, u8::try_from(display.len()).expect("short notice")];
        notice.extend_from_slice(&display);
        // PolicyQualifierInfo ::= SEQUENCE { id, qualifier }
        // id-qt-unotice = 1.3.6.1.5.5.7.2.2
        let oid = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x02];
        let mut qinfo_body = oid.to_vec();
        qinfo_body.extend_from_slice(&notice);
        let mut qinfo = vec![0x30, u8::try_from(qinfo_body.len()).expect("short qinfo")];
        qinfo.extend_from_slice(&qinfo_body);
        // policyQualifiers ::= SEQUENCE OF PolicyQualifierInfo
        let mut quals = vec![0x30, u8::try_from(qinfo.len()).expect("short quals")];
        quals.extend_from_slice(&qinfo);
        // PolicyInformation ::= SEQUENCE { policyIdentifier, qualifiers }
        // 2.23.140.1.2.1 (CABF domain-validated), as a recognisable OID.
        let policy_oid = [0x06, 0x06, 0x67, 0x81, 0x0c, 0x01, 0x02, 0x01];
        let mut info_body = policy_oid.to_vec();
        info_body.extend_from_slice(&quals);
        let mut info = vec![0x30, u8::try_from(info_body.len()).expect("short info")];
        info.extend_from_slice(&info_body);
        // CertificatePolicies ::= SEQUENCE OF PolicyInformation
        let mut out = vec![0x30, u8::try_from(info.len()).expect("short policies")];
        out.extend_from_slice(&info);
        out
    }

    fn cert_with_policies(der: Vec<u8>) -> Certificate {
        with_ext(
            &load_cert("leaf-p256-365d-no-san.der"),
            OID_CERTIFICATE_POLICIES,
            false,
            &der,
        )
    }

    /// RFC 6818 §3: "Conforming CAs MUST NOT encode explicitText as
    /// IA5String." Under unamended RFC 5280 this was an explicit MAY, so
    /// a CA that chose it was following the specification at the time.
    #[test]
    fn explicit_text_faults_ia5string() {
        let cert = cert_with_policies(policies_with_explicit_text(0x16, b"a notice"));
        let detail =
            error_detail(Rfc5280ExplicitTextEncodingLint.check_cert(&cert, SubjectKind::Any, 0));
        assert!(detail.contains("IA5String"), "got {detail}");
        assert!(detail.contains("6818"), "names what changed: {detail}");
        assert!(
            detail.contains("2.23.140.1.2.1"),
            "names the policy it hangs off: {detail}"
        );
    }

    /// The preferred encoding, unchanged by RFC 6818.
    #[test]
    fn explicit_text_accepts_utf8string() {
        let cert = cert_with_policies(policies_with_explicit_text(0x0c, b"a notice"));
        assert_eq!(
            Rfc5280ExplicitTextEncodingLint.check_cert(&cert, SubjectKind::Any, 0),
            LintResult::Pass
        );
    }

    /// **The cases RFC 6818 reversed.** `visibleString` and `bmpString`
    /// were MUST NOT under RFC 5280 and are "acceptable but less
    /// preferred alternatives" under RFC 6818 §3, so reporting either
    /// would be enforcing the superseded text.
    ///
    /// These are also the two `x509_cert`'s `DisplayText` cannot decode,
    /// which is why this lint reads the tag instead — a typed
    /// implementation would report them as malformed rather than accept
    /// them.
    #[test]
    fn explicit_text_accepts_what_rfc6818_unprohibited() {
        for (tag, name) in [(0x1a_u8, "VisibleString"), (0x1e_u8, "BMPString")] {
            let cert = cert_with_policies(policies_with_explicit_text(tag, b"hi"));
            assert_eq!(
                Rfc5280ExplicitTextEncodingLint.check_cert(&cert, SubjectKind::Any, 0),
                LintResult::Pass,
                "{name} is acceptable under RFC 6818 §3, which replaced RFC 5280's \
                 MUST NOT"
            );
        }
    }

    /// A `noticeRef` precedes `explicitText` in the SEQUENCE and is
    /// constructed, so the walk must step over it rather than mistake it
    /// for the `DisplayText`.
    ///
    /// This is the case the upstream type cannot express at all:
    /// `UserNotice::notice_ref` is declared `Option<GeneralizedTime>`
    /// where RFC 5280 says `NoticeReference`.
    #[test]
    fn explicit_text_steps_over_a_notice_ref() {
        // NoticeReference ::= SEQUENCE { organization DisplayText,
        //                                noticeNumbers SEQUENCE OF INTEGER }
        let notice_ref: &[u8] = &[
            0x30, 0x0a, // SEQUENCE
            0x0c, 0x03, b'A', b'C', b'M', // organization, UTF8String "ACM"
            0x30, 0x03, 0x02, 0x01, 0x01, // noticeNumbers { 1 }
        ];
        let display: &[u8] = &[0x16, 0x02, b'h', b'i']; // IA5String "hi"

        let mut notice_body = notice_ref.to_vec();
        notice_body.extend_from_slice(display);
        let mut notice = vec![0x30, u8::try_from(notice_body.len()).expect("short")];
        notice.extend_from_slice(&notice_body);

        let oid = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x02];
        let mut qinfo_body = oid.to_vec();
        qinfo_body.extend_from_slice(&notice);
        let mut qinfo = vec![0x30, u8::try_from(qinfo_body.len()).expect("short")];
        qinfo.extend_from_slice(&qinfo_body);
        let mut quals = vec![0x30, u8::try_from(qinfo.len()).expect("short")];
        quals.extend_from_slice(&qinfo);
        let policy_oid = [0x06, 0x06, 0x67, 0x81, 0x0c, 0x01, 0x02, 0x01];
        let mut info_body = policy_oid.to_vec();
        info_body.extend_from_slice(&quals);
        let mut info = vec![0x30, u8::try_from(info_body.len()).expect("short")];
        info.extend_from_slice(&info_body);
        let mut der = vec![0x30, u8::try_from(info.len()).expect("short")];
        der.extend_from_slice(&info);

        let cert = cert_with_policies(der);
        let detail =
            error_detail(Rfc5280ExplicitTextEncodingLint.check_cert(&cert, SubjectKind::Any, 0));
        assert!(
            detail.contains("IA5String"),
            "the explicitText after a noticeRef must still be read: {detail}"
        );
    }

    /// A CPS qualifier is an `IA5String` by definition — `CPSuri ::=
    /// IA5String` — and RFC 6818 §3 says nothing about it. Reporting one
    /// would be the obvious way to get this lint wrong.
    #[test]
    fn explicit_text_ignores_a_cps_qualifier() {
        // PolicyQualifierInfo { id-qt-cps (1.3.6.1.5.5.7.2.1), IA5String }
        let oid = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x01];
        let uri: &[u8] = &[0x16, 0x05, b'h', b't', b't', b'p', b':'];
        let mut qinfo_body = oid.to_vec();
        qinfo_body.extend_from_slice(uri);
        let mut qinfo = vec![0x30, u8::try_from(qinfo_body.len()).expect("short")];
        qinfo.extend_from_slice(&qinfo_body);
        let mut quals = vec![0x30, u8::try_from(qinfo.len()).expect("short")];
        quals.extend_from_slice(&qinfo);
        let policy_oid = [0x06, 0x06, 0x67, 0x81, 0x0c, 0x01, 0x02, 0x01];
        let mut info_body = policy_oid.to_vec();
        info_body.extend_from_slice(&quals);
        let mut info = vec![0x30, u8::try_from(info_body.len()).expect("short")];
        info.extend_from_slice(&info_body);
        let mut der = vec![0x30, u8::try_from(info.len()).expect("short")];
        der.extend_from_slice(&info);

        assert_eq!(
            Rfc5280ExplicitTextEncodingLint.check_cert(
                &cert_with_policies(der),
                SubjectKind::Any,
                0
            ),
            LintResult::Pass,
            "CPSuri is an IA5String by definition and is not explicitText"
        );
    }

    #[test]
    fn explicit_text_ignores_a_certificate_without_policies() {
        assert_eq!(
            Rfc5280ExplicitTextEncodingLint.check_cert(
                &load_cert("leaf-p256-365d-no-san.der"),
                SubjectKind::Any,
                0
            ),
            LintResult::NotApplicable
        );
    }

    #[test]
    fn explicit_text_metadata_cites_rfc6818() {
        let lint = Rfc5280ExplicitTextEncodingLint;
        assert_eq!(lint.id(), "rfc5280.cert.policies.explicit_text_encoding");
        assert_eq!(
            lint.citation(),
            "RFC 5280 §4.2.1.4 (as amended by RFC 6818 §3)"
        );
        assert_eq!(lint.severity(), Severity::Error);
        assert_eq!(
            lint.spec_url(),
            Some("https://www.rfc-editor.org/rfc/rfc6818#section-3"),
            "the URL points at what changed, not at the superseded paragraph"
        );
    }

    // --- rfc5280.crl.extensions.criticality ----------------------------

    /// Build a CRL carrying `exts` as `crlExtensions`, and optionally one
    /// revoked entry carrying `entry_exts`.
    ///
    /// Built rather than loaded: this lint reads two extension lists and
    /// never verifies the signature, so a `CertificateList` assembled here
    /// exercises exactly what it looks at. The signature field is a
    /// placeholder for the same reason.
    fn crl_with(
        exts: Vec<x509_cert::ext::Extension>,
        entry_exts: Option<Vec<x509_cert::ext::Extension>>,
    ) -> x509_cert::crl::CertificateList {
        use x509_cert::crl::{CertificateList, RevokedCert, TbsCertList};

        let name = x509_cert::name::Name::default();
        let time = x509_cert::time::Time::UtcTime(
            der::asn1::UtcTime::from_unix_duration(core::time::Duration::from_secs(1_760_000_000))
                .expect("representable UTCTime"),
        );
        let alg = spki::AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
            parameters: None,
        };

        let revoked = entry_exts.map(|e| {
            vec![RevokedCert {
                serial_number: x509_cert::serial_number::SerialNumber::new(&[0x2a])
                    .expect("one-octet serial"),
                revocation_date: time,
                crl_entry_extensions: Some(e),
            }]
        });

        CertificateList {
            tbs_cert_list: TbsCertList {
                version: x509_cert::Version::V2,
                signature: alg.clone(),
                issuer: name,
                this_update: time,
                next_update: Some(time),
                revoked_certificates: revoked,
                crl_extensions: if exts.is_empty() { None } else { Some(exts) },
            },
            signature_algorithm: alg,
            signature: der::asn1::BitString::from_bytes(&[0x00])
                .expect("placeholder signature encodes"),
        }
    }

    fn ext(oid: ObjectIdentifier, critical: bool) -> x509_cert::ext::Extension {
        x509_cert::ext::Extension {
            extn_id: oid,
            critical,
            // Any well-formed value: this lint never decodes one.
            extn_value: der::asn1::OctetString::new(vec![0x30, 0x00]).expect("wrap value"),
        }
    }

    /// Every row of `CRL_CRITICALITY_RULES`, with the direction and
    /// section written out independently of the table, for the reason the
    /// certificate version of this test gives: a case that read the table
    /// would pass with a transposed `must_be_critical`.
    ///
    /// Oracle: RFC 5280 §5.2 and §5.3, read section by section
    /// (2026-11-29). Each row quotes an explicit MUST; the table's rustdoc
    /// names the three extensions whose criticality §5 states only
    /// declaratively and which are deliberately absent.
    #[test]
    fn crl_criticality_faults_every_extension_marked_against_its_rule() {
        // (oid, section, must_be_critical, is an entry extension)
        let rules: &[(ObjectIdentifier, &str, bool, bool)] = &[
            (OID_CRL_NUMBER, "5.2.3", false, false),
            (OID_DELTA_CRL_INDICATOR, "5.2.4", true, false),
            (OID_FRESHEST_CRL, "5.2.6", false, false),
            (OID_AUTHORITY_INFO_ACCESS, "5.2.7", false, false),
            (OID_CERTIFICATE_ISSUER, "5.3.3", true, true),
        ];
        assert_eq!(
            rules.len(),
            CRL_CRITICALITY_RULES.len(),
            "a rule was added to the table without a case here"
        );

        for (oid, section, must_be_critical, is_entry) in rules {
            let wrong = ext(*oid, !*must_be_critical);
            let crl = if *is_entry {
                crl_with(vec![], Some(vec![wrong]))
            } else {
                crl_with(vec![wrong], None)
            };
            let detail = error_detail(Rfc5280CrlExtensionCriticalityLint.check_crl(&crl, 0));
            assert!(
                detail.contains(section),
                "{oid}: detail must cite §{section}; got {detail}"
            );
            let required = if *must_be_critical {
                "requires it critical"
            } else {
                "requires it non-critical"
            };
            assert!(
                detail.contains(required),
                "{oid}: detail must say it {required}; got {detail}"
            );

            // The conforming direction passes.
            let right = ext(*oid, *must_be_critical);
            let ok = if *is_entry {
                crl_with(vec![], Some(vec![right]))
            } else {
                crl_with(vec![right], None)
            };
            assert_eq!(
                Rfc5280CrlExtensionCriticalityLint.check_crl(&ok, 0),
                LintResult::Pass,
                "{oid}: marked as §{section} requires, so it must pass"
            );
        }
    }

    /// §5.3.3 is an *entry* extension, so it must be found on a
    /// `revokedCertificates` entry and not on the CRL's own list.
    ///
    /// This is the distinction a single flat extension scan would lose:
    /// put `certificateIssuer` in `crlExtensions` and a careless
    /// implementation reports it there, where §5.3.3 says nothing about
    /// it.
    #[test]
    fn crl_criticality_looks_for_entry_extensions_only_on_entries() {
        // Non-critical certificateIssuer in the wrong list: not §5.3.3's
        // subject, so no finding.
        let misplaced = crl_with(vec![ext(OID_CERTIFICATE_ISSUER, false)], None);
        assert_eq!(
            Rfc5280CrlExtensionCriticalityLint.check_crl(&misplaced, 0),
            LintResult::Pass,
            "certificateIssuer in crlExtensions is not the §5.3.3 case"
        );

        // And a CRL extension rule is not applied to an entry.
        let also_misplaced = crl_with(vec![], Some(vec![ext(OID_CRL_NUMBER, true)]));
        assert_eq!(
            Rfc5280CrlExtensionCriticalityLint.check_crl(&also_misplaced, 0),
            LintResult::Pass,
            "cRLNumber on an entry is not the §5.2.3 case"
        );
    }

    /// The finding names the entry's serial, because a CRL can carry tens
    /// of thousands of entries.
    #[test]
    fn crl_criticality_names_the_offending_entry() {
        let crl = crl_with(vec![], Some(vec![ext(OID_CERTIFICATE_ISSUER, false)]));
        let detail = error_detail(Rfc5280CrlExtensionCriticalityLint.check_crl(&crl, 0));
        assert!(
            detail.contains("2A") || detail.contains("42"),
            "got {detail}"
        );
        assert!(detail.contains("entry"), "got {detail}");
    }

    /// The three §5 extensions specified only declaratively are not in the
    /// table, and this pins that so none is added at `Error` without the
    /// reasoning being written down. See the lint's rustdoc.
    #[test]
    fn crl_criticality_is_silent_on_the_declaratively_specified_extensions() {
        const OID_ISSUING_DISTRIBUTION_POINT: ObjectIdentifier =
            ObjectIdentifier::new_unwrap("2.5.29.28");
        const OID_CRL_REASONS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.21");
        const OID_INVALIDITY_DATE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.24");

        // IDP "is a critical CRL extension" (§5.2.5), marked non-critical.
        let idp = crl_with(vec![ext(OID_ISSUING_DISTRIBUTION_POINT, false)], None);
        assert_eq!(
            Rfc5280CrlExtensionCriticalityLint.check_crl(&idp, 0),
            LintResult::Pass
        );

        // reasonCode and invalidityDate "is a non-critical CRL entry
        // extension" (§5.3.1, §5.3.2), marked critical.
        for oid in [OID_CRL_REASONS, OID_INVALIDITY_DATE] {
            let crl = crl_with(vec![], Some(vec![ext(oid, true)]));
            assert_eq!(
                Rfc5280CrlExtensionCriticalityLint.check_crl(&crl, 0),
                LintResult::Pass,
                "{oid} carries only a declarative statement, not a MUST"
            );
        }
    }

    #[test]
    fn crl_criticality_ignores_a_crl_with_no_extensions() {
        let bare = crl_with(vec![], None);
        assert_eq!(
            Rfc5280CrlExtensionCriticalityLint.check_crl(&bare, 0),
            LintResult::Pass
        );
    }

    /// A `Scope::Crl` lint answers nothing about a certificate, and the
    /// trait's defaults are what guarantee it: `check_cert` and
    /// `check_path` are left unoverridden, so both report
    /// `NotApplicable`.
    #[test]
    fn crl_criticality_says_nothing_about_a_certificate_or_a_path() {
        let lint = Rfc5280CrlExtensionCriticalityLint;
        assert_eq!(lint.scope(), Scope::Crl);
        assert_eq!(
            lint.check_cert(&load_cert("int-p256.der"), SubjectKind::Any, 0),
            LintResult::NotApplicable
        );
    }

    #[test]
    fn crl_criticality_metadata_matches_the_rfc_sections() {
        let lint = Rfc5280CrlExtensionCriticalityLint;
        assert_eq!(lint.id(), "rfc5280.crl.extensions.criticality");
        assert_eq!(lint.citation(), "RFC 5280 §5.2, §5.3");
        assert_eq!(lint.severity(), Severity::Error);
        assert_eq!(lint.scope(), Scope::Crl);
        assert_eq!(lint.spec_section_id(), Some("rfc5280-5.2"));
    }

    // --- rfc5280.cert.extensions.criticality ---------------------------

    /// Every row of `CRITICALITY_RULES`, driven through the lint.
    ///
    /// Table-driven because the lint is: a per-extension test would prove
    /// the loop works ten times and prove nothing about whether the table
    /// matches RFC 5280. Pairing each OID with the direction and section
    /// *here*, written out independently of the table, is what makes a
    /// wrong row visible — a transposed `must_be_critical` would pass a
    /// test that read the table it was testing.
    ///
    /// Oracle: RFC 5280 §4.2, read section by section (2026-11-29).
    #[test]
    fn criticality_faults_every_extension_marked_against_its_rule() {
        // (oid, section, must_be_critical, needs a CA cert)
        let rules: &[(ObjectIdentifier, &str, bool, bool)] = &[
            (OID_AUTHORITY_KEY_IDENTIFIER, "4.2.1.1", false, false),
            (OID_SUBJECT_KEY_IDENTIFIER, "4.2.1.2", false, false),
            (OID_SUBJECT_DIRECTORY_ATTRIBUTES, "4.2.1.8", false, false),
            (OID_BASIC_CONSTRAINTS, "4.2.1.9", true, true),
            (OID_NAME_CONSTRAINTS, "4.2.1.10", true, false),
            (OID_POLICY_CONSTRAINTS, "4.2.1.11", true, false),
            (OID_INHIBIT_ANY_POLICY, "4.2.1.14", true, false),
            (OID_FRESHEST_CRL, "4.2.1.15", false, false),
            (OID_AUTHORITY_INFO_ACCESS, "4.2.2.1", false, false),
            (OID_SUBJECT_INFO_ACCESS, "4.2.2.2", false, false),
        ];
        assert_eq!(
            rules.len(),
            CRITICALITY_RULES.len(),
            "a rule was added to the table without a case here"
        );

        for (oid, section, must_be_critical, needs_ca) in rules {
            // `int-p256.der` asserts cA=TRUE, which the one ca_only rule
            // needs; the others do not care.
            let base = load_cert(if *needs_ca {
                "int-p256.der"
            } else {
                "leaf-p256-365d-no-san.der"
            });
            // Any well-formed value will do -- this lint never decodes
            // one -- EXCEPT for basicConstraints, whose value decides
            // whether the ca_only rule applies at all. An empty SEQUENCE
            // is a valid BasicConstraints with `cA` defaulted to FALSE,
            // which would make the rule skip and the case prove nothing.
            let value: &[u8] = &if *oid == OID_BASIC_CONSTRAINTS {
                bc_der(true, None)
            } else {
                vec![0x30, 0x00]
            };
            let wrong = with_ext(&base, *oid, !*must_be_critical, value);
            let detail = error_detail(Rfc5280ExtensionCriticalityLint.check_cert(
                &wrong,
                SubjectKind::Any,
                0,
            ));
            assert!(
                detail.contains(section),
                "{oid}: detail must cite §{section}; got {detail}"
            );
            let required = if *must_be_critical {
                "requires it critical"
            } else {
                "requires it non-critical"
            };
            assert!(
                detail.contains(required),
                "{oid}: detail must say it {required}; got {detail}"
            );

            // And the conforming direction passes.
            let right = with_ext(&base, *oid, *must_be_critical, value);
            assert_eq!(
                Rfc5280ExtensionCriticalityLint.check_cert(&right, SubjectKind::Any, 0),
                LintResult::Pass,
                "{oid}: marked as §{section} requires, so it must pass"
            );
        }
    }

    /// §4.2.1.9's criticality sentence is scoped: "MUST include this
    /// extension in all CA certificates ... and MUST mark the extension as
    /// critical in such certificates". An end-entity certificate carrying
    /// a non-critical `basicConstraints` is addressed nowhere in it.
    ///
    /// This is the one conditional rule in the table, so it is the one
    /// place a careless reading would over-report. `leaf-p256.der` does
    /// not assert cA.
    #[test]
    fn criticality_leaves_a_non_ca_basic_constraints_alone() {
        // No `with_ext` needed: this fixture already carries a
        // non-critical `basicConstraints` with `cA=FALSE`, which is the
        // case exactly. Oracle: `openssl x509 -text` shows
        // "X509v3 Basic Constraints:" with no "critical" marker and
        // "CA:FALSE".
        let leaf = load_cert("leaf-p256-365d-no-san.der");
        assert!(!asserts_ca(&leaf), "fixture must not assert cA");
        assert_eq!(
            Rfc5280ExtensionCriticalityLint.check_cert(&leaf, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
    }

    /// The same extension on a CA certificate is the violation §4.2.1.9
    /// does state.
    #[test]
    fn criticality_faults_a_non_critical_basic_constraints_on_a_ca() {
        let ca = with_ext(
            &load_cert("int-p256.der"),
            OID_BASIC_CONSTRAINTS,
            false,
            &bc_der(true, None),
        );
        assert!(asserts_ca(&ca), "fixture must assert cA");
        let detail = error_detail(Rfc5280ExtensionCriticalityLint.check_cert(
            &ca,
            SubjectKind::IntermediateCa,
            0,
        ));
        assert!(detail.contains("4.2.1.9"), "got {detail}");
        assert!(detail.contains("in a CA certificate"), "got {detail}");
    }

    /// The six SHOULD-strength preferences in §4.2 are not this lint's,
    /// and this pins that so a later reader does not add one quietly at
    /// `Error`. See the lint's rustdoc for the table and
    /// `pkix-lint/divergences.md` for why.
    #[test]
    fn criticality_is_silent_on_the_should_strength_preferences() {
        // keyUsage SHOULD be critical (§4.2.1.3); policyMappings SHOULD be
        // critical (§4.2.1.5); issuerAltName and cRLDistributionPoints
        // SHOULD be non-critical (§4.2.1.7, §4.2.1.13). Each is marked the
        // way its section discourages.
        for (oid, critical) in [
            (OID_KEY_USAGE, false),
            (OID_POLICY_MAPPINGS, false),
            (OID_ISSUER_ALT_NAME, true),
            (OID_CRL_DISTRIBUTION_POINTS, true),
        ] {
            let cert = with_ext(
                &load_cert("leaf-p256-365d-no-san.der"),
                oid,
                critical,
                &[0x30, 0x00],
            );
            assert_eq!(
                Rfc5280ExtensionCriticalityLint.check_cert(&cert, SubjectKind::Any, 0),
                LintResult::Pass,
                "{oid} carries a SHOULD, not a MUST, so this lint says nothing"
            );
        }
    }

    /// The committed fixtures are conforming, so the lint is silent on
    /// all of them. Worth asserting rather than assuming: a lint whose
    /// table had a transposed direction would fire here, and these are the
    /// certificates every other test in this module is built on.
    #[test]
    fn criticality_is_silent_on_the_conforming_fixtures() {
        for name in [
            "leaf-p256-365d-no-san.der",
            "leaf-p256-365d-san-eku.der",
            "int-p256.der",
            "root-p256.der",
        ] {
            assert_eq!(
                Rfc5280ExtensionCriticalityLint.check_cert(&load_cert(name), SubjectKind::Any, 0),
                LintResult::Pass,
                "{name} is a conforming fixture"
            );
        }
    }

    #[test]
    fn criticality_metadata_matches_the_rfc_section() {
        let lint = Rfc5280ExtensionCriticalityLint;
        assert_eq!(lint.id(), "rfc5280.cert.extensions.criticality");
        assert_eq!(lint.citation(), "RFC 5280 §4.2");
        assert_eq!(lint.severity(), Severity::Error);
        assert_eq!(lint.applies_to(), SubjectKind::Any);
        assert_eq!(lint.spec_section_id(), Some("rfc5280-4.2"));
    }

    // --- rfc5280.cert.nc.rfc822_host_or_domain ------------------------

    /// The two shapes RFC 9549 §2.2 kept: a bare host and a
    /// leading-period domain.
    #[test]
    fn nc_rfc822_form_accepts_a_host_and_a_domain() {
        let cert = with_ext(
            &load_cert("int-p256.der"),
            OID_NAME_CONSTRAINTS,
            true,
            &nc_der(
                Some(&[rfc822("example.com")]),
                Some(&[rfc822(".internal.example.com")]),
            ),
        );
        assert_eq!(
            Rfc5280NameConstraintsRfc822FormLint.check_cert(&cert, SubjectKind::IntermediateCa, 0),
            LintResult::Pass
        );
    }

    /// The shape RFC 9549 §2.2 removed. The RFC's own example is
    /// `root@example.com`.
    #[test]
    fn nc_rfc822_form_faults_a_mailbox_in_permitted_subtrees() {
        let cert = with_ext(
            &load_cert("int-p256.der"),
            OID_NAME_CONSTRAINTS,
            true,
            &nc_der(Some(&[rfc822("root@example.com")]), None),
        );
        let detail = error_detail(Rfc5280NameConstraintsRfc822FormLint.check_cert(
            &cert,
            SubjectKind::IntermediateCa,
            0,
        ));
        assert!(detail.contains("permittedSubtrees"), "got {detail}");
        assert!(detail.contains("root@example.com"), "got {detail}");
        assert!(detail.contains("single mailbox"), "got {detail}");
    }

    /// Both subtree lists are checked, not just the first. An excluded
    /// mailbox base is the case where `pkix-path` deliberately keeps
    /// enforcing what this lint reports — see the lint's rustdoc.
    #[test]
    fn nc_rfc822_form_faults_a_mailbox_in_excluded_subtrees() {
        let cert = with_ext(
            &load_cert("int-p256.der"),
            OID_NAME_CONSTRAINTS,
            true,
            &nc_der(
                Some(&[rfc822("example.com")]),
                Some(&[rfc822("root@example.com")]),
            ),
        );
        let detail = error_detail(Rfc5280NameConstraintsRfc822FormLint.check_cert(
            &cert,
            SubjectKind::IntermediateCa,
            0,
        ));
        assert!(detail.contains("excludedSubtrees"), "got {detail}");
    }

    /// A `dNSName` base is not this lint's business, even one that
    /// somehow contains an `@`.
    #[test]
    fn nc_rfc822_form_ignores_bases_of_other_types() {
        let cert = with_ext(
            &load_cert("int-p256.der"),
            OID_NAME_CONSTRAINTS,
            true,
            &nc_der(Some(&[dns("example.com")]), None),
        );
        assert_eq!(
            Rfc5280NameConstraintsRfc822FormLint.check_cert(&cert, SubjectKind::IntermediateCa, 0),
            LintResult::Pass
        );
    }

    #[test]
    fn nc_rfc822_form_ignores_a_certificate_without_name_constraints() {
        assert_eq!(
            Rfc5280NameConstraintsRfc822FormLint.check_cert(
                &load_cert("int-p256.der"),
                SubjectKind::IntermediateCa,
                0
            ),
            LintResult::NotApplicable
        );
    }

    // --- rfc5280.cert.nc.dnsname_syntax -------------------------------

    #[test]
    fn nc_dnsname_syntax_accepts_a_well_formed_base() {
        let cert = with_ext(
            &load_cert("int-p256.der"),
            OID_NAME_CONSTRAINTS,
            true,
            &nc_der(Some(&[dns("example.com"), dns("sub.example.com")]), None),
        );
        assert_eq!(
            Rfc5280NameConstraintsDnsNameSyntaxLint.check_cert(
                &cert,
                SubjectKind::IntermediateCa,
                0
            ),
            LintResult::Pass
        );
    }

    /// §4.2.1.10 grants the leading period to the
    /// `uniformResourceIdentifier` form only. For a `dNSName` it leaves
    /// an empty first label, which no domain name has. This is
    /// x509-limbo's `rfc5280::nc::invalid-dnsname-leading-period`.
    #[test]
    fn nc_dnsname_syntax_faults_a_leading_period() {
        let cert = with_ext(
            &load_cert("int-p256.der"),
            OID_NAME_CONSTRAINTS,
            true,
            &nc_der(Some(&[dns(".example.com")]), None),
        );
        let detail = error_detail(Rfc5280NameConstraintsDnsNameSyntaxLint.check_cert(
            &cert,
            SubjectKind::IntermediateCa,
            0,
        ));
        assert!(detail.contains("permittedSubtrees"), "got {detail}");
        assert!(detail.contains(".example.com"), "got {detail}");
        assert!(detail.contains("label 1 is empty"), "got {detail}");
    }

    /// Excluded subtrees are examined too, and the detail names the
    /// field so an operator knows where to look.
    #[test]
    fn nc_dnsname_syntax_examines_excluded_subtrees() {
        let cert = with_ext(
            &load_cert("int-p256.der"),
            OID_NAME_CONSTRAINTS,
            true,
            &nc_der(
                Some(&[dns("example.com")]),
                Some(&[dns("foo_bar.example.com")]),
            ),
        );
        let detail = error_detail(Rfc5280NameConstraintsDnsNameSyntaxLint.check_cert(
            &cert,
            SubjectKind::IntermediateCa,
            0,
        ));
        assert!(detail.contains("excludedSubtrees"), "got {detail}");
        assert!(detail.contains('_'), "got {detail}");
    }

    /// No spec permits a wildcard in a name-constraint base, and a
    /// `GeneralSubtree` already covers everything below its base, so
    /// `*.example.com` is just an invalid name here. Contrast
    /// `rfc5280.cert.san.dnsname_syntax`, which accepts it.
    #[test]
    fn nc_dnsname_syntax_does_not_accept_a_wildcard_base() {
        let cert = with_ext(
            &load_cert("int-p256.der"),
            OID_NAME_CONSTRAINTS,
            true,
            &nc_der(Some(&[dns("*.example.com")]), None),
        );
        let detail = error_detail(Rfc5280NameConstraintsDnsNameSyntaxLint.check_cert(
            &cert,
            SubjectKind::IntermediateCa,
            0,
        ));
        assert!(detail.contains('*'), "got {detail}");
    }

    /// A lint named for `dNSName` syntax must not quietly become the
    /// `iPAddress` or `directoryName` lint.
    #[test]
    fn nc_dnsname_syntax_ignores_other_name_forms() {
        use x509_cert::ext::pkix::name::GeneralName;
        let ip = GeneralName::IpAddress(
            der::asn1::OctetString::new([192, 0, 2, 0, 255, 255, 255, 0].as_slice())
                .expect("wrap iPAddress"),
        );
        let cert = with_ext(
            &load_cert("int-p256.der"),
            OID_NAME_CONSTRAINTS,
            true,
            &nc_der(Some(&[ip]), None),
        );
        assert_eq!(
            Rfc5280NameConstraintsDnsNameSyntaxLint.check_cert(
                &cert,
                SubjectKind::IntermediateCa,
                0
            ),
            LintResult::Pass
        );
    }

    // --- rfc5280.cert.san.dnsname_syntax ------------------------------

    /// leaf-p256-365d-san-eku.der's SAN is `DNS:test.example.com`.
    #[test]
    fn san_dnsname_syntax_accepts_the_base_fixture() {
        assert_eq!(
            Rfc5280SanDnsNameSyntaxLint.check_cert(
                &load_cert("leaf-p256-365d-san-eku.der"),
                SubjectKind::Leaf,
                0
            ),
            LintResult::Pass
        );
    }

    #[test]
    fn san_dnsname_syntax_ignores_a_certificate_with_no_san() {
        assert_eq!(
            Rfc5280SanDnsNameSyntaxLint.check_cert(
                &load_cert("leaf-p256-365d-no-san.der"),
                SubjectKind::Leaf,
                0
            ),
            LintResult::NotApplicable
        );
    }

    /// The preferred name syntax allows letters, digits and hyphens.
    /// This is x509-limbo's `rfc5280::san::underscore-dns`.
    #[test]
    fn san_dnsname_syntax_faults_an_underscore() {
        let cert = with_ext(
            &load_cert("leaf-p256-365d-san-eku.der"),
            OID_SUBJECT_ALT_NAME,
            false,
            &san_der(&[dns("foo_bar.example.com")]),
        );
        let detail =
            error_detail(Rfc5280SanDnsNameSyntaxLint.check_cert(&cert, SubjectKind::Leaf, 0));
        assert!(detail.contains("foo_bar.example.com"), "got {detail}");
        assert!(
            detail.contains("letters, digits and hyphens"),
            "got {detail}"
        );
    }

    /// The documented wildcard deviation, and how narrowly it is drawn:
    /// `*` is accepted as the whole first label and nowhere else.
    #[test]
    fn san_dnsname_syntax_accepts_only_a_leading_whole_label_wildcard() {
        let leaf = load_cert("leaf-p256-365d-san-eku.der");

        for ok in ["*.example.com", "*.sub.example.com"] {
            let cert = with_ext(&leaf, OID_SUBJECT_ALT_NAME, false, &san_der(&[dns(ok)]));
            assert_eq!(
                Rfc5280SanDnsNameSyntaxLint.check_cert(&cert, SubjectKind::Leaf, 0),
                LintResult::Pass,
                "{ok} should pass"
            );
        }
        for bad in ["*foo.example.com", "foo.*.example.com", "www.*", "*"] {
            let cert = with_ext(&leaf, OID_SUBJECT_ALT_NAME, false, &san_der(&[dns(bad)]));
            let detail =
                error_detail(Rfc5280SanDnsNameSyntaxLint.check_cert(&cert, SubjectKind::Leaf, 0));
            assert!(detail.contains("preferred name syntax"), "{bad}: {detail}");
        }
    }

    /// The syntax rules, each with the shape that breaks it. The " "
    /// case is §4.2.1.6's own explicit prohibition, which the
    /// empty-label rule would miss because a space is not a period.
    #[test]
    fn san_dnsname_syntax_faults_each_malformed_shape() {
        let leaf = load_cert("leaf-p256-365d-san-eku.der");
        let long_label = "a".repeat(64);
        let long_name = (0..40).map(|_| "abcdef").collect::<Vec<_>>().join(".");
        let cases: &[(&str, &str)] = &[
            ("", "the empty string"),
            (" ", "a single space"),
            (".example.com", "label 1 is empty"),
            ("example.com.", "is empty"),
            ("foo..example.com", "is empty"),
            ("-foo.example.com", "begins or ends with a hyphen"),
            ("foo-.example.com", "begins or ends with a hyphen"),
            (&long_label, "at most 63"),
            (&long_name, "at most 253"),
        ];
        for (name, expected) in cases {
            let cert = with_ext(&leaf, OID_SUBJECT_ALT_NAME, false, &san_der(&[dns(name)]));
            let detail =
                error_detail(Rfc5280SanDnsNameSyntaxLint.check_cert(&cert, SubjectKind::Leaf, 0));
            assert!(
                detail.contains(expected),
                "{name:?} should report {expected:?}; got {detail}"
            );
        }
        assert_eq!(long_name.len(), 40 * 7 - 1);
    }

    /// Digit-only labels are legal after RFC 1123 §2.1 relaxed RFC
    /// 1034's "must start with a letter", which matters because an IPv4
    /// address in a dNSName is common and is not a syntax defect.
    #[test]
    fn san_dnsname_syntax_accepts_digit_labels() {
        let cert = with_ext(
            &load_cert("leaf-p256-365d-san-eku.der"),
            OID_SUBJECT_ALT_NAME,
            false,
            &san_der(&[dns("127.0.0.1"), dns("3com.example.com")]),
        );
        assert_eq!(
            Rfc5280SanDnsNameSyntaxLint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
    }

    // --- rfc5280.cert.ku.keycertsign_ca_only ----------------

    /// §4.2.1.9's rule is conditional on a keyUsage extension existing.
    #[test]
    fn keycertsign_ignores_a_certificate_with_no_key_usage() {
        let leaf = load_cert("leaf-p256-365d-san-eku.der");
        assert!(find_extension(&leaf, OID_KEY_USAGE).is_none());
        assert_eq!(
            Rfc5280KeyCertSignCaOnlyLint.check_cert(&leaf, SubjectKind::Leaf, 0),
            LintResult::NotApplicable
        );
    }

    /// root-p256 and int-p256 both assert cA=TRUE and keyCertSign,
    /// which is what a CA is supposed to look like.
    #[test]
    fn keycertsign_accepts_a_ca_asserting_both() {
        for name in ["root-p256.der", "int-p256.der"] {
            assert_eq!(
                Rfc5280KeyCertSignCaOnlyLint.check_cert(
                    &load_cert(name),
                    SubjectKind::IntermediateCa,
                    0
                ),
                LintResult::Pass,
                "{name}"
            );
        }
    }

    /// x509-limbo's `rfc5280::leaf-ku-keycertsign`: cA=FALSE with
    /// keyCertSign asserted.
    #[test]
    fn keycertsign_faults_ca_false_with_keycertsign() {
        use x509_cert::ext::pkix::KeyUsages;
        let cert = with_ext(
            &load_cert("leaf-p256-365d-san-eku.der"),
            OID_KEY_USAGE,
            true,
            &ku_der(&[KeyUsages::DigitalSignature, KeyUsages::KeyCertSign]),
        );
        let detail =
            error_detail(Rfc5280KeyCertSignCaOnlyLint.check_cert(&cert, SubjectKind::Leaf, 0));
        assert!(detail.contains("does not assert cA=TRUE"), "got {detail}");
    }

    /// §4.2.1.9 gives an absent basicConstraints the same meaning as
    /// cA=FALSE, and the detail says so rather than leaving an operator
    /// to wonder which extension is missing.
    #[test]
    fn keycertsign_faults_keycertsign_with_no_basic_constraints() {
        use x509_cert::ext::pkix::KeyUsages;
        let cert = with_ext(
            &without_ext(
                &load_cert("leaf-p256-365d-san-eku.der"),
                OID_BASIC_CONSTRAINTS,
            ),
            OID_KEY_USAGE,
            true,
            &ku_der(&[KeyUsages::KeyCertSign]),
        );
        let detail =
            error_detail(Rfc5280KeyCertSignCaOnlyLint.check_cert(&cert, SubjectKind::Leaf, 0));
        assert!(detail.contains("no basicConstraints"), "got {detail}");
    }

    /// A CA that declines to assert keyCertSign is unusual, not
    /// non-conforming: the rule only forbids the bit, it never requires
    /// it.
    #[test]
    fn keycertsign_accepts_any_certificate_not_asserting_the_bit() {
        use x509_cert::ext::pkix::KeyUsages;
        let value = ku_der(&[KeyUsages::DigitalSignature]);
        for (name, kind) in [
            ("leaf-p256-365d-san-eku.der", SubjectKind::Leaf),
            ("int-p256.der", SubjectKind::IntermediateCa),
        ] {
            let cert = with_ext(&load_cert(name), OID_KEY_USAGE, true, &value);
            assert_eq!(
                Rfc5280KeyCertSignCaOnlyLint.check_cert(&cert, kind, 0),
                LintResult::Pass,
                "{name}"
            );
        }
    }

    /// The rule is over `cA`, not over chain position, so a cA=FALSE
    /// certificate asserting keyCertSign is faulted wherever the runner
    /// found it. A leaf-only lint would stay silent on the alarming
    /// case.
    #[test]
    fn keycertsign_is_faulted_at_every_position() {
        use x509_cert::ext::pkix::KeyUsages;
        let cert = with_ext(
            &load_cert("leaf-p256-365d-san-eku.der"),
            OID_KEY_USAGE,
            true,
            &ku_der(&[KeyUsages::KeyCertSign]),
        );
        for kind in [
            SubjectKind::Leaf,
            SubjectKind::IntermediateCa,
            SubjectKind::AnchorIssued,
            SubjectKind::Any,
        ] {
            assert!(
                matches!(
                    Rfc5280KeyCertSignCaOnlyLint.check_cert(&cert, kind, 0),
                    LintResult::Error(_)
                ),
                "at {kind:?}"
            );
        }
    }

    // --- rfc5280.cert.aia.non_empty --------------------------------------

    /// §4.2.2.1 constrains the extension's contents, not its presence.
    #[test]
    fn aia_non_empty_ignores_a_certificate_with_no_aia() {
        let leaf = load_cert("leaf-p256-365d-san-eku.der");
        assert!(find_extension(&leaf, OID_AUTHORITY_INFO_ACCESS).is_none());
        assert_eq!(
            Rfc5280AiaNonEmptyLint.check_cert(&leaf, SubjectKind::Leaf, 0),
            LintResult::NotApplicable
        );
    }

    /// `SEQUENCE SIZE (1..MAX)`, which x509-cert's
    /// `Vec<AccessDescription>` does not enforce, so the lint must.
    #[test]
    fn aia_non_empty_faults_an_empty_sequence() {
        let cert = with_ext(
            &load_cert("leaf-p256-365d-san-eku.der"),
            OID_AUTHORITY_INFO_ACCESS,
            false,
            &[0x30, 0x00],
        );
        let detail = error_detail(Rfc5280AiaNonEmptyLint.check_cert(&cert, SubjectKind::Leaf, 0));
        assert!(detail.contains("empty SEQUENCE"), "got {detail}");
        assert!(detail.contains("SIZE (1..MAX)"), "got {detail}");
    }

    #[test]
    fn aia_non_empty_accepts_one_access_description() {
        use x509_cert::ext::pkix::{
            name::GeneralName, AccessDescription, AuthorityInfoAccessSyntax,
        };
        let value = AuthorityInfoAccessSyntax(vec![AccessDescription {
            // id-ad-ocsp, RFC 5280 §4.2.2.1.
            access_method: ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1"),
            access_location: GeneralName::UniformResourceIdentifier(
                der::asn1::Ia5String::new("http://ocsp.example.com").expect("ia5"),
            ),
        }])
        .to_der()
        .expect("encode AuthorityInfoAccessSyntax");
        let cert = with_ext(
            &load_cert("leaf-p256-365d-san-eku.der"),
            OID_AUTHORITY_INFO_ACCESS,
            false,
            &value,
        );
        assert_eq!(
            Rfc5280AiaNonEmptyLint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
    }

    // --- rfc5280.cert.extensions.syntax, and the convention it owns ---

    /// The table is the seventeen extensions RFC 5280 defines for a
    /// certificate — §4.2.1.1 through §4.2.1.15, §4.2.2.1 and §4.2.2.2 —
    /// plus `noRevAvail`, which RFC 9608 §2 added to the profile for
    /// public key certificates. Each is paired with the section that
    /// defines it. Pinned by OID and section rather than by count,
    /// because "eighteen" is also what a table with a duplicated row and
    /// a missing one adds up to.
    ///
    /// Oracle: RFC 5280's own section numbering, read from the RFC, and
    /// RFC 9608 §2's definition table.
    #[test]
    fn the_extension_table_is_the_rfc_5280_certificate_extensions() {
        let listed: Vec<(&str, &str)> = CERTIFICATE_EXTENSION_DECODERS
            .iter()
            .map(|e| (e.section, e.oid.to_string()))
            .map(|(section, oid)| (section, Box::leak(oid.into_boxed_str()) as &str))
            .collect();
        assert_eq!(
            listed,
            [
                ("4.2.1.1", "2.5.29.35"),
                ("4.2.1.2", "2.5.29.14"),
                ("4.2.1.3", "2.5.29.15"),
                ("4.2.1.4", "2.5.29.32"),
                ("4.2.1.5", "2.5.29.33"),
                ("4.2.1.6", "2.5.29.17"),
                ("4.2.1.7", "2.5.29.18"),
                ("4.2.1.8", "2.5.29.9"),
                ("4.2.1.9", "2.5.29.19"),
                ("4.2.1.10", "2.5.29.30"),
                ("4.2.1.11", "2.5.29.36"),
                ("4.2.1.12", "2.5.29.37"),
                ("4.2.1.13", "2.5.29.31"),
                ("4.2.1.14", "2.5.29.54"),
                ("4.2.1.15", "2.5.29.46"),
                ("4.2.2.1", "1.3.6.1.5.5.7.1.1"),
                ("4.2.2.2", "1.3.6.1.5.5.7.1.11"),
                ("RFC 9608 §2", "2.5.29.56"),
            ]
        );
    }

    /// Each decoder in the table must actually belong to the OID beside
    /// it. A transposed pair would leave the lint reporting a conforming
    /// certificate as malformed and missing the real thing, and the
    /// shapes are similar enough that the compiler cannot tell: every
    /// entry is `fn(&[u8]) -> Result<(), der::Error>`.
    ///
    /// The probe is the fixtures' own extensions, which `openssl x509
    /// -text` renders, so a decoder paired with the wrong OID is caught
    /// by the extension it then fails to decode.
    #[test]
    fn each_table_decoder_belongs_to_its_oid() {
        let certs = [
            load_cert("leaf-p256-365d-san-eku.der"),
            load_cert("int-p256.der"),
            load_cert("root-p256.der"),
            load_cert("leaf-p256-365d-cn-matches-san.der"),
        ];
        let mut probed = 0usize;
        for cert in &certs {
            let exts = cert
                .tbs_certificate()
                .extensions()
                .cloned()
                .unwrap_or_default();
            for ext in &exts {
                let Some(entry) = CERTIFICATE_EXTENSION_DECODERS
                    .iter()
                    .find(|e| e.oid == ext.extn_id)
                else {
                    continue;
                };
                probed += 1;
                assert!(
                    (entry.decode)(ext.extn_value.as_bytes()).is_ok(),
                    "the §{} decoder rejected a conforming {} extension",
                    entry.section,
                    ext.extn_id
                );
            }
        }
        // basicConstraints, subjectAltName, extKeyUsage, keyUsage and
        // subjectKeyIdentifier across the four fixtures.
        assert!(probed >= 12, "only {probed} extensions probed");
    }

    #[test]
    fn extension_syntax_passes_conforming_certificates() {
        for name in [
            "leaf-p256-365d-san-eku.der",
            "int-p256.der",
            "root-p256.der",
            "leaf-p256-365d-cn-matches-san.der",
        ] {
            assert_eq!(
                Rfc5280ExtensionSyntaxLint.check_cert(&load_cert(name), SubjectKind::Any, 0),
                LintResult::Pass,
                "{name}"
            );
        }
    }

    /// An `extnID` of a standard extension over bytes that are not that
    /// extension. x509-limbo's `webpki::malformed-aia` is this shape: the
    /// authorityInfoAccess value is the nine ASCII bytes of the word
    /// "malformed".
    #[test]
    fn extension_syntax_faults_an_undecodable_extension() {
        let cert = with_ext(
            &load_cert("leaf-p256-365d-san-eku.der"),
            OID_AUTHORITY_INFO_ACCESS,
            false,
            b"malformed",
        );
        let detail =
            error_detail(Rfc5280ExtensionSyntaxLint.check_cert(&cert, SubjectKind::Any, 0));
        assert!(detail.contains("1 extension"), "got {detail}");
        assert!(detail.contains("1.3.6.1.5.5.7.1.1"), "got {detail}");
        assert!(detail.contains("§4.2.2.1"), "got {detail}");
    }

    /// One finding covers a certificate with several malformed
    /// extensions, and names all of them: an operator fixing an issuance
    /// pipeline wants the list, not the first item of it.
    #[test]
    fn extension_syntax_reports_every_malformed_extension_in_one_finding() {
        let cert = with_ext(
            &with_ext(
                &load_cert("leaf-p256-365d-san-eku.der"),
                OID_SUBJECT_ALT_NAME,
                false,
                b"not a SubjectAltName",
            ),
            OID_KEY_USAGE,
            true,
            b"not a KeyUsage",
        );
        let detail =
            error_detail(Rfc5280ExtensionSyntaxLint.check_cert(&cert, SubjectKind::Any, 0));
        assert!(detail.contains("2 extensions"), "got {detail}");
        assert!(detail.contains("2.5.29.17"), "got {detail}");
        assert!(detail.contains("2.5.29.15"), "got {detail}");
    }

    /// An unrecognised `extnID` is not a defect — RFC 5280 §4.2 provides
    /// for private extensions, and this lint cannot know their ASN.1.
    /// Real certificates are full of them, so a lint that faulted them
    /// would fault almost everything.
    #[test]
    fn extension_syntax_ignores_an_extension_it_does_not_know() {
        // 1.3.6.1.4.1.11129.2.4.2 is Google's SCT list, which is RFC 6962
        // and deliberately outside the table.
        let sct = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.11129.2.4.2");
        let cert = with_ext(
            &load_cert("leaf-p256-365d-san-eku.der"),
            sct,
            false,
            b"not anything",
        );
        assert_eq!(
            Rfc5280ExtensionSyntaxLint.check_cert(&cert, SubjectKind::Any, 0),
            LintResult::Pass,
            "the certificate's own extensions still decode"
        );
    }

    /// A certificate carrying none of the seventeen has nothing for this
    /// lint to check, which is not the same as passing it.
    #[test]
    fn extension_syntax_is_not_applicable_with_nothing_it_knows() {
        let bare = without_ext(
            &without_ext(
                &without_ext(
                    &load_cert("leaf-p256-365d-san-eku.der"),
                    OID_BASIC_CONSTRAINTS,
                ),
                OID_SUBJECT_ALT_NAME,
            ),
            OID_EXTENDED_KEY_USAGE,
        );
        assert_eq!(
            Rfc5280ExtensionSyntaxLint.check_cert(&bare, SubjectKind::Any, 0),
            LintResult::NotApplicable
        );
    }

    /// The convention PKIX-64rb settled, stated once for every lint in
    /// this crate that decodes an extension: the decode belongs to
    /// `rfc5280.cert.extensions.syntax`, and every reader returns
    /// `NotApplicable`.
    ///
    /// Each row plants a malformed value for one extension on a fixture
    /// that otherwise satisfies the lint, then asserts two things: the
    /// reader is silent, and the syntax lint is not. The second half is
    /// what keeps this from being a test that deletes coverage — the
    /// defect is still reported, by the lint whose id names it.
    #[test]
    fn a_malformed_extension_is_reported_once_by_the_syntax_lint() {
        let leaf = load_cert("leaf-p256-365d-san-eku.der");
        let int = load_cert("int-p256.der");

        let cases: Vec<(&str, Certificate, LintResult)> = vec![
            (
                "rfc5280.cert.bc.leaf_not_ca",
                with_ext(&leaf, OID_BASIC_CONSTRAINTS, true, b"x"),
                Rfc5280BasicConstraintsCaLeafLint.check_cert(
                    &with_ext(&leaf, OID_BASIC_CONSTRAINTS, true, b"x"),
                    SubjectKind::Leaf,
                    0,
                ),
            ),
            (
                "rfc5280.cert.eku.server_auth",
                with_ext(&leaf, OID_EXTENDED_KEY_USAGE, false, b"x"),
                Rfc5280EkuServerAuthLint.check_cert(
                    &with_ext(&leaf, OID_EXTENDED_KEY_USAGE, false, b"x"),
                    SubjectKind::Leaf,
                    0,
                ),
            ),
            (
                "rfc5280.cert.aki.required",
                with_ext(&int, OID_AUTHORITY_KEY_IDENTIFIER, false, b"x"),
                Rfc5280AkiRequiredLint.check_cert(
                    &with_ext(&int, OID_AUTHORITY_KEY_IDENTIFIER, false, b"x"),
                    SubjectKind::IntermediateCa,
                    0,
                ),
            ),
            (
                "rfc5280.cert.nc.non_empty",
                with_ext(&int, OID_NAME_CONSTRAINTS, true, b"x"),
                Rfc5280NameConstraintsNonEmptyLint.check_cert(
                    &with_ext(&int, OID_NAME_CONSTRAINTS, true, b"x"),
                    SubjectKind::IntermediateCa,
                    0,
                ),
            ),
            (
                "rfc5280.cert.nc.dnsname_syntax",
                with_ext(&int, OID_NAME_CONSTRAINTS, true, b"x"),
                Rfc5280NameConstraintsDnsNameSyntaxLint.check_cert(
                    &with_ext(&int, OID_NAME_CONSTRAINTS, true, b"x"),
                    SubjectKind::IntermediateCa,
                    0,
                ),
            ),
            (
                "rfc5280.cert.san.dnsname_syntax",
                with_ext(&leaf, OID_SUBJECT_ALT_NAME, false, b"x"),
                Rfc5280SanDnsNameSyntaxLint.check_cert(
                    &with_ext(&leaf, OID_SUBJECT_ALT_NAME, false, b"x"),
                    SubjectKind::Leaf,
                    0,
                ),
            ),
            (
                "rfc5280.cert.ku.keycertsign_ca_only",
                with_ext(&leaf, OID_KEY_USAGE, true, b"x"),
                Rfc5280KeyCertSignCaOnlyLint.check_cert(
                    &with_ext(&leaf, OID_KEY_USAGE, true, b"x"),
                    SubjectKind::Leaf,
                    0,
                ),
            ),
            (
                "rfc5280.cert.aia.non_empty",
                with_ext(&leaf, OID_AUTHORITY_INFO_ACCESS, false, b"x"),
                Rfc5280AiaNonEmptyLint.check_cert(
                    &with_ext(&leaf, OID_AUTHORITY_INFO_ACCESS, false, b"x"),
                    SubjectKind::Leaf,
                    0,
                ),
            ),
        ];

        for (id, cert, reader_result) in cases {
            assert_eq!(
                reader_result,
                LintResult::NotApplicable,
                "{id} must defer the decode"
            );
            assert!(
                matches!(
                    Rfc5280ExtensionSyntaxLint.check_cert(&cert, SubjectKind::Any, 0),
                    LintResult::Error(_)
                ),
                "the defect {id} deferred must still be reported"
            );
        }
    }

    /// `asserts_ca` is the same decision in predicate form, and answers
    /// `false` rather than reporting anything, which is what lets the
    /// lints above stay silent without treating a malformed
    /// `basicConstraints` as `cA=TRUE`.
    #[test]
    fn asserts_ca_defers_the_decode_too() {
        let cert = with_ext(
            &load_cert("int-p256.der"),
            OID_BASIC_CONSTRAINTS,
            true,
            b"not a BasicConstraints",
        );
        assert!(!asserts_ca(&cert));
        assert_eq!(
            Rfc5280SkiRequiredLint.check_cert(&cert, SubjectKind::IntermediateCa, 0),
            LintResult::NotApplicable,
            "a certificate whose cA cannot be read is not a CA for §4.2.1.2"
        );
    }

    // --- metadata -----------------------------------------------------

    /// Every lint added under PKIX-9kag carries its citation, its
    /// severity and the position it applies to. Pinned because the
    /// classification report in pkix-difftest keys on the ids and the
    /// scope stance in pkix-path cites the applicability.
    #[test]
    fn the_new_lints_declare_their_metadata() {
        let expected: &[(&dyn Lint, &str, &str, SubjectKind)] = &[
            (
                &Rfc5280AkiRequiredLint,
                "rfc5280.cert.aki.required",
                "RFC 5280 §4.2.1.1",
                SubjectKind::Any,
            ),
            (
                &Rfc5280SkiRequiredLint,
                "rfc5280.cert.ski.required",
                "RFC 5280 §4.2.1.2",
                SubjectKind::IntermediateCa,
            ),
            (
                &Rfc5280NameConstraintsCaOnlyLint,
                "rfc5280.cert.nc.ca_only",
                "RFC 5280 §4.2.1.10",
                SubjectKind::Leaf,
            ),
            (
                &Rfc5280NameConstraintsNonEmptyLint,
                "rfc5280.cert.nc.non_empty",
                "RFC 5280 §4.2.1.10",
                SubjectKind::Any,
            ),
            (
                &Rfc5280NameConstraintsDnsNameSyntaxLint,
                "rfc5280.cert.nc.dnsname_syntax",
                "RFC 5280 §4.2.1.10",
                SubjectKind::Any,
            ),
            (
                &Rfc5280SanDnsNameSyntaxLint,
                "rfc5280.cert.san.dnsname_syntax",
                "RFC 5280 §4.2.1.6",
                SubjectKind::Any,
            ),
            (
                &Rfc5280KeyCertSignCaOnlyLint,
                "rfc5280.cert.ku.keycertsign_ca_only",
                "RFC 5280 §4.2.1.9",
                SubjectKind::Any,
            ),
            (
                &Rfc5280AiaNonEmptyLint,
                "rfc5280.cert.aia.non_empty",
                "RFC 5280 §4.2.2.1",
                SubjectKind::Any,
            ),
        ];
        for (lint, id, citation, applies_to) in expected {
            assert_eq!(lint.id(), *id);
            assert_eq!(lint.citation(), *citation);
            assert_eq!(lint.applies_to(), *applies_to, "{id}");
            assert_eq!(lint.severity(), Severity::Error, "{id}");
            assert_eq!(lint.scope(), Scope::Certificate, "{id}");
            assert!(
                lint.spec_section_id()
                    .is_some_and(|s| s.starts_with("rfc5280-")),
                "{id} must carry an OSCAL-shaped spec_section_id"
            );
            assert!(
                lint.spec_url()
                    .is_some_and(|u| u.starts_with("https://www.rfc-editor.org/rfc/rfc5280#")),
                "{id} must carry a spec_url"
            );
        }
    }
}
