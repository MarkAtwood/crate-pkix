//! RFC 9525 conformance lints.
//!
//! This module ships [`Lint`] implementations for [RFC 9525][rfc9525] —
//! Service Identity in TLS — which obsoletes RFC 6125.
//!
//! [rfc9525]: https://www.rfc-editor.org/rfc/rfc9525
//!
//! # What RFC 9525 changed, and what that cost this module
//!
//! RFC 9525 (2023) obsoletes RFC 6125. Reading it under `PKIX-vmur` —
//! the migration from the retired document — showed that the single
//! lint this module used to ship, `rfc6125.cert.san.dns_or_ip`, asserted
//! a requirement neither document makes.
//!
//! That lint reported `Error` when a leaf's `subjectAltName` carried no
//! `dNSName` and no `iPAddress`. Its rustdoc justified the rule with a
//! quote, and the quote is real, but it says something else:
//!
//! > As noted, a client MUST NOT seek a match for a reference identifier
//! > of CN-ID if the presented identifiers include a DNS-ID, SRV-ID,
//! > URI-ID, or any application-specific identifier types supported by
//! > the client.
//!
//! That is RFC 6125 **§6.4.4**, not the §6.4.1 the lint cited in its
//! `citation`, `spec_section_id` and `spec_url`. More importantly it is a
//! rule for a **client deciding what to match**, and a rule about
//! matching does not establish what a CA must **issue**. The lint
//! inferred an issuance MUST from a verification MUST NOT.
//!
//! RFC 9525 §4.1 states the issuance rules outright, and they do not
//! agree with the old lint:
//!
//! > 1. The certificate MUST include at least one identifier.
//! >
//! > 2. The certificate SHOULD include a DNS-ID as a baseline for
//! >    interoperability. This is not mandatory because it is legitimate
//! >    for a certificate to include only an SRV-ID or URI-ID so as to
//! >    scope its use to a particular application type.
//!
//! So a certificate carrying only an SRV-ID is **conforming**, and RFC
//! 9525 names XMPP as the deployed case; one carrying only a URI-ID is
//! conforming, and it names SIP. The retired lint reported `Error` on
//! both. An `Error` on a conforming certificate is worse than no lint,
//! because the operator who trusts it changes something that was right.
//!
//! The two rules are therefore two lints, at the two severities the
//! document actually uses:
//!
//! | lint | §4.1 rule | severity |
//! |---|---|---|
//! | [`rfc9525.cert.san.identifier_required`][Rfc9525IdentifierRequiredLint] | 1, a MUST | `Error` |
//! | [`rfc9525.cert.san.dns_id_baseline`][Rfc9525DnsIdBaselineLint] | 2, a SHOULD | `Warn` |
//!
//! `rfc6125.cert.san.dns_or_ip` is retired in
//! [`crate::ids::RETIRED_LINT_IDS`] and aliases to the MUST half, which
//! is the half that keeps an `Error` verdict. A `DeviationStore` keyed on
//! the old id therefore keeps suppressing the finding it was written for.
//! The SHOULD half is a new id on purpose: it is a new verdict, and
//! nobody's recorded deviation ever accepted it.
//!
//! # Provenance
//!
//! Added in PKIX-9vnx.9.2.1 as `rfc6125`, to provide RFC-conformance
//! shape checks for the `BasicTlsProfile` shipped in `pkix-profiles`.
//! Migrated to RFC 9525 and split under `PKIX-vmur`. CA/B-Forum-shaped
//! variants of these checks live in
//! [`pkix-lint-cabf::cabf_tls_br`][cabf_tls_br].
//!
//! [cabf_tls_br]: https://docs.rs/pkix-lint-cabf/latest/pkix_lint_cabf/cabf_tls_br/

use der::{Decode as _, asn1::ObjectIdentifier};
use x509_cert::Certificate;
use x509_cert::ext::pkix::name::GeneralName;

use crate::{Lint, LintResult, Scope, Severity, SubjectKind};

// ---------------------------------------------------------------------------
// OID constants
// ---------------------------------------------------------------------------

/// `SubjectAltName` extension OID — RFC 5280 §4.2.1.6.
const OID_SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");

/// `id-on-dnsSRV`, the SRV-ID `otherName` form — RFC 4985 §2.
const OID_SRV_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.8.7");

// ---------------------------------------------------------------------------
// Shared identifier classification
// ---------------------------------------------------------------------------

/// Which of RFC 9525's four identifier types a `GeneralName` carries.
///
/// RFC 9525 §1.5 names exactly four: DNS-ID (`dNSName`), IP-ID
/// (`iPAddress`), SRV-ID (the `id-on-dnsSRV` `otherName`) and URI-ID
/// (`uniformResourceIdentifier`). §4.1 rule 6 permits "other
/// application-specific identifiers" and puts them out of scope, so
/// anything else is deliberately `None` here rather than being guessed
/// at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IdentifierKind {
    /// A `dNSName` — RFC 9525's DNS-ID, which §4.1 rule 2 asks for as
    /// the interoperability baseline.
    Dns,
    /// An `iPAddress` — IP-ID. RFC 9525 added this type, building on the
    /// definition in RFC 9110 §4.3.5.
    Ip,
    /// An `id-on-dnsSRV` `otherName` — SRV-ID, the form XMPP deploys.
    Srv,
    /// A `uniformResourceIdentifier` — URI-ID, the form SIP deploys.
    Uri,
}

/// Classify one `GeneralName` as an RFC 9525 identifier, or `None` when
/// it is not one of the four the document defines.
fn classify(name: &GeneralName) -> Option<IdentifierKind> {
    match name {
        GeneralName::DnsName(_) => Some(IdentifierKind::Dns),
        GeneralName::IpAddress(_) => Some(IdentifierKind::Ip),
        GeneralName::UniformResourceIdentifier(_) => Some(IdentifierKind::Uri),
        GeneralName::OtherName(other) if other.type_id == OID_SRV_NAME => Some(IdentifierKind::Srv),
        _ => None,
    }
}

/// Decode a leaf's `subjectAltName` into the RFC 9525 identifiers it
/// carries, or report why that was not possible.
///
/// `Ok(None)` means the SAN extension is absent — a distinct outcome
/// from `Ok(Some(vec![]))`, which means it is present and holds no
/// identifier at all. Both lints below need to tell those apart in their
/// detail strings.
fn san_identifiers(cert: &Certificate) -> Result<Option<Vec<IdentifierKind>>, LintResult> {
    let Some(extensions) = cert.tbs_certificate().extensions() else {
        return Ok(None);
    };

    let Some(san_ext) = extensions
        .iter()
        .find(|e| e.extn_id == OID_SUBJECT_ALT_NAME)
    else {
        return Ok(None);
    };

    // `pkix_lint::x509_profile::Rfc5280ExtensionSyntaxLint` reports the
    // decode (PKIX-64rb): a lint about an extension's contents has
    // nothing to say about contents it cannot read.
    let Ok(san) = x509_cert::ext::pkix::SubjectAltName::from_der(san_ext.extn_value.as_bytes())
    else {
        return Err(LintResult::NotApplicable);
    };

    Ok(Some(san.0.iter().filter_map(classify).collect()))
}

// ---------------------------------------------------------------------------
// rfc9525.cert.san.identifier_required
// ---------------------------------------------------------------------------

/// RFC 9525 §4.1 rule 1: a TLS server certificate MUST include at least
/// one identifier.
///
/// > 1. The certificate MUST include at least one identifier.
///
/// RFC 9525 §1.5 defines four identifier types, and this lint accepts
/// any of them: DNS-ID (`dNSName`), IP-ID (`iPAddress`), SRV-ID (the
/// `id-on-dnsSRV` `otherName`, RFC 4985 §2) and URI-ID
/// (`uniformResourceIdentifier`).
///
/// §4.1 rule 6 also permits "other application-specific identifiers for
/// compatibility with a deployed base" and declares them out of scope.
/// This lint does not count them, which is the conservative direction
/// for a MUST: a certificate whose only identifier is one RFC 9525 does
/// not define gets an `Error` naming that fact, rather than a `Pass`
/// this module cannot justify from the text. See
/// `pkix-lint/divergences.md`.
///
/// Note that RFC 9525 removed CN-ID entirely — "it is no longer valid to
/// use the commonName RDN" (Appendix A) — so a `commonName` holding a
/// domain name is not an identifier and this lint does not look at the
/// subject DN at all.
///
/// # Use-case applicability — operator contract
///
/// This lint is **use-case specific** to TLS server certificates, whose
/// identities RFC 9525 §1.4.1 scopes it to. Registering it against
/// arbitrary leaves produces false-positive `Error` findings on S/MIME,
/// code-signing, OCSP-responder, or any other non-TLS-server end-entity
/// certificate.
///
/// **Operators MUST register this lint only through a use-case-specific
/// [`LintProfile`][crate::LintProfile] that bundles it with other
/// TLS-server lints.** `pkix_profiles::BasicTlsProfile` is the canonical
/// bundler. See [`crate::Lint`] trait rustdoc for the contract.
///
/// # Behavior
///
/// - `SubjectAltName` extension absent → `Error`.
/// - `SubjectAltName` present with no entries → `Error`.
/// - `SubjectAltName` present with entries, none of them an RFC 9525
///   identifier → `Error`.
/// - `SubjectAltName` present with at least one DNS-ID, IP-ID, SRV-ID or
///   URI-ID → `Pass`.
/// - `SubjectAltName` extension value is not decodable →
///   `NotApplicable`; `rfc5280.cert.extensions.syntax` reports the decode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc9525IdentifierRequiredLint;

impl Lint for Rfc9525IdentifierRequiredLint {
    fn id(&self) -> &'static str {
        "rfc9525.cert.san.identifier_required"
    }

    fn citation(&self) -> &'static str {
        "RFC 9525 §4.1 rule 1"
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
        "TLS server certificate must include at least one SAN identifier"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc9525-4.1")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc9525#section-4.1")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        let found = match san_identifiers(cert) {
            Ok(found) => found,
            Err(result) => return result,
        };

        let Some(identifiers) = found else {
            return LintResult::error(
                "SubjectAltName extension absent from leaf certificate; RFC 9525 §4.1 \
                 requires at least one identifier (DNS-ID, IP-ID, SRV-ID or URI-ID)",
            );
        };

        if identifiers.is_empty() {
            return LintResult::error(
                "SubjectAltName contains no RFC 9525 identifier; §4.1 requires at least \
                 one dNSName, iPAddress, id-on-dnsSRV otherName or \
                 uniformResourceIdentifier entry",
            );
        }

        LintResult::Pass
    }
}

// ---------------------------------------------------------------------------
// rfc9525.cert.san.dns_id_baseline
// ---------------------------------------------------------------------------

/// RFC 9525 §4.1 rule 2: a TLS server certificate SHOULD include a
/// DNS-ID as a baseline for interoperability.
///
/// > 2. The certificate SHOULD include a DNS-ID as a baseline for
/// >    interoperability. This is not mandatory because it is legitimate
/// >    for a certificate to include only an SRV-ID or URI-ID so as to
/// >    scope its use to a particular application type.
///
/// A SHOULD, so this lint is `Severity::Warn` and nothing stronger. The
/// second sentence is the reason: a certificate scoped to XMPP with only
/// an SRV-ID, or to SIP with only a URI-ID, is conforming, and RFC 9525
/// §4.1 rules 3 and 4 say such certificates SHOULD carry those
/// identifiers. Reporting an `Error` there — which
/// `rfc6125.cert.san.dns_or_ip` did — is a false positive on a
/// certificate built the way its own protocol specification asks.
///
/// The finding is still worth surfacing, because a certificate with no
/// DNS-ID will not interoperate with a client that only looks for one,
/// and that is usually an accident rather than a scoping decision.
///
/// An `iPAddress` does not satisfy this lint. RFC 9525 §4.1 rule 2 asks
/// for a DNS-ID specifically, and §7.4 treats IP-IDs as a distinct case
/// with its own considerations. A certificate carrying only an IP-ID
/// gets a `Warn` saying so.
///
/// # Use-case applicability — operator contract
///
/// Same contract as
/// [`Rfc9525IdentifierRequiredLint`]: **use-case specific** to TLS
/// server certificates, and operators MUST register it only through a
/// use-case-specific [`LintProfile`][crate::LintProfile].
/// `pkix_profiles::BasicTlsProfile` is the canonical bundler.
///
/// # Behavior
///
/// - `SubjectAltName` absent, or present with no RFC 9525 identifier →
///   `NotApplicable`. `rfc9525.cert.san.identifier_required` owns that
///   finding; a SHOULD about *which* identifier has nothing to add about
///   a certificate that has none.
/// - At least one `dNSName` entry → `Pass`.
/// - Identifiers present, none a `dNSName` → `Warn`, naming the kinds
///   that are present.
/// - `SubjectAltName` extension value is not decodable →
///   `NotApplicable`; `rfc5280.cert.extensions.syntax` reports the decode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc9525DnsIdBaselineLint;

impl Lint for Rfc9525DnsIdBaselineLint {
    fn id(&self) -> &'static str {
        "rfc9525.cert.san.dns_id_baseline"
    }

    fn citation(&self) -> &'static str {
        "RFC 9525 §4.1 rule 2"
    }

    fn severity(&self) -> Severity {
        Severity::Warn
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Leaf
    }

    fn title(&self) -> &str {
        "TLS server certificate should include a SAN dNSName as an interoperability baseline"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc9525-4.1")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc9525#section-4.1")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        let found = match san_identifiers(cert) {
            Ok(found) => found,
            Err(result) => return result,
        };

        // No SAN, or a SAN with no identifier at all, belongs to
        // `identifier_required`. Two findings for one defect trains
        // operators to read neither.
        let Some(identifiers) = found else {
            return LintResult::NotApplicable;
        };
        if identifiers.is_empty() {
            return LintResult::NotApplicable;
        }

        if identifiers.contains(&IdentifierKind::Dns) {
            return LintResult::Pass;
        }

        let mut kinds: Vec<&str> = identifiers
            .iter()
            .map(|k| match k {
                IdentifierKind::Dns => "DNS-ID",
                IdentifierKind::Ip => "IP-ID",
                IdentifierKind::Srv => "SRV-ID",
                IdentifierKind::Uri => "URI-ID",
            })
            .collect();
        kinds.sort_unstable();
        kinds.dedup();

        LintResult::warn(format!(
            "SubjectAltName carries {} but no dNSName; RFC 9525 §4.1 rule 2 asks for a \
             DNS-ID as an interoperability baseline. This is a SHOULD: a certificate \
             deliberately scoped to one application type is conforming without one.",
            kinds.join(" and ")
        ))
    }
}

#[cfg(test)]
mod tests {
    //! Independent oracle for SAN content: `openssl x509 -text` reports
    //! the SAN GeneralName types for each fixture (verified 2026-11-29):
    //!
    //! | fixture | SAN content |
    //! |---|---|
    //! | `leaf-p256-365d-san-eku.der` | `DNS:test.example.com` |
    //! | `leaf-p256-365d-no-san.der` | (SAN extension absent) |
    //! | `smime-self-signed-365d.der` | `email:test@example.com` |
    //! | `leaf-srv-id-only.der` | `othername: SRVName::_xmpp-server.example.com` |
    //! | `leaf-uri-id-only.der` | `URI:sip:example.com` |
    //! | `leaf-ip-id-only.der` | `IP Address:192.0.2.1` |
    //! | `leaf-registered-id-only.der` | `Registered ID:1.3.6.1.4.1.99999` |
    //!
    //! The last four were written for these tests by
    //! `pkix-lint/tests/gen_rfc9525_fixtures.py`, because the lint this
    //! module replaces got exactly those shapes wrong and nothing in the
    //! fixture tree had one. Every leaf on hand carried a `dNSName`, so
    //! the false positive had nothing to fire on. See that generator's
    //! docstring.
    //!
    //! `smime-self-signed-365d.der` is a CA cert (`cA=TRUE`) used as a
    //! leaf-shape case; `check_cert` does not consult `kind` beyond what
    //! the runner's `applies_to` filter does, so this is a faithful test
    //! of the lint's logic.

    use super::*;

    /// Fixtures shared with `pkix-path`'s policy-check corpus.
    fn load_shared(name: &str) -> Certificate {
        load(
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../pkix-path/tests/fixtures/policy-checks/")
                .join(name),
        )
    }

    /// Fixtures written for this module by `gen_rfc9525_fixtures.py`.
    fn load_local(name: &str) -> Certificate {
        load(
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/")
                .join(name),
        )
    }

    fn load(path: std::path::PathBuf) -> Certificate {
        let der =
            std::fs::read(&path).unwrap_or_else(|e| panic!("read fixture {}: {e}", path.display()));
        <Certificate as der::Decode>::from_der(&der)
            .unwrap_or_else(|e| panic!("decode fixture {}: {e}", path.display()))
    }

    // -- rfc9525.cert.san.identifier_required --------------------------

    #[test]
    fn identifier_required_accepts_dns_san() {
        let cert = load_shared("leaf-p256-365d-san-eku.der");
        assert_eq!(
            Rfc9525IdentifierRequiredLint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
    }

    #[test]
    fn identifier_required_rejects_missing_san() {
        let cert = load_shared("leaf-p256-365d-no-san.der");
        match Rfc9525IdentifierRequiredLint.check_cert(&cert, SubjectKind::Leaf, 0) {
            LintResult::Error(detail) => assert!(
                detail.contains("SubjectAltName extension absent"),
                "detail must mention the absent extension; got: {detail}"
            ),
            other => panic!("expected Error, got: {other:?}"),
        }
    }

    /// An `rfc822Name` is a `GeneralName` but not one of RFC 9525's four
    /// identifier types, so §4.1 rule 1 is unsatisfied.
    #[test]
    fn identifier_required_rejects_rfc822_name_only() {
        let cert = load_shared("smime-self-signed-365d.der");
        match Rfc9525IdentifierRequiredLint.check_cert(&cert, SubjectKind::Leaf, 0) {
            LintResult::Error(detail) => assert!(
                detail.contains("no RFC 9525 identifier"),
                "detail must say no identifier was found; got: {detail}"
            ),
            other => panic!("expected Error, got: {other:?}"),
        }
    }

    /// §4.1 rule 6's "other application-specific identifiers", which the
    /// document declares out of scope. The SAN is present and non-empty,
    /// which is what separates this case from the absent-SAN one.
    #[test]
    fn identifier_required_rejects_registered_id_only() {
        let cert = load_local("leaf-registered-id-only.der");
        match Rfc9525IdentifierRequiredLint.check_cert(&cert, SubjectKind::Leaf, 0) {
            LintResult::Error(detail) => assert!(
                detail.contains("no RFC 9525 identifier"),
                "detail must distinguish an unrecognised identifier from an absent SAN; \
                 got: {detail}"
            ),
            other => panic!("expected Error, got: {other:?}"),
        }
    }

    /// **The regression the migration exists for.** RFC 9525 §4.1 rule 2
    /// names an SRV-ID-only certificate as legitimate, and the retired
    /// `rfc6125.cert.san.dns_or_ip` reported `Error` on it.
    #[test]
    fn identifier_required_accepts_srv_id_only() {
        let cert = load_local("leaf-srv-id-only.der");
        assert_eq!(
            Rfc9525IdentifierRequiredLint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass,
            "an SRV-ID-only certificate is conforming per RFC 9525 §4.1 rule 2"
        );
    }

    /// The same regression in the URI-ID shape RFC 9525 §4.1 rule 4
    /// names for SIP.
    #[test]
    fn identifier_required_accepts_uri_id_only() {
        let cert = load_local("leaf-uri-id-only.der");
        assert_eq!(
            Rfc9525IdentifierRequiredLint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass,
            "a URI-ID-only certificate is conforming per RFC 9525 §4.1 rule 2"
        );
    }

    #[test]
    fn identifier_required_accepts_ip_id_only() {
        let cert = load_local("leaf-ip-id-only.der");
        assert_eq!(
            Rfc9525IdentifierRequiredLint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
    }

    // -- rfc9525.cert.san.dns_id_baseline ------------------------------

    #[test]
    fn dns_id_baseline_accepts_dns_san() {
        let cert = load_shared("leaf-p256-365d-san-eku.der");
        assert_eq!(
            Rfc9525DnsIdBaselineLint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
    }

    /// The scoped certificate is conforming but still worth a `Warn`:
    /// a client that only looks for a DNS-ID will not match it.
    #[test]
    fn dns_id_baseline_warns_on_srv_id_only() {
        let cert = load_local("leaf-srv-id-only.der");
        match Rfc9525DnsIdBaselineLint.check_cert(&cert, SubjectKind::Leaf, 0) {
            LintResult::Warn(detail) => {
                assert!(
                    detail.contains("SRV-ID"),
                    "detail must name the identifier that is present; got: {detail}"
                );
                assert!(
                    detail.contains("SHOULD"),
                    "detail must say the rule is a SHOULD, so an operator does not \
                     read it as a violation; got: {detail}"
                );
            }
            other => panic!("expected Warn, got: {other:?}"),
        }
    }

    #[test]
    fn dns_id_baseline_warns_on_uri_id_only() {
        let cert = load_local("leaf-uri-id-only.der");
        match Rfc9525DnsIdBaselineLint.check_cert(&cert, SubjectKind::Leaf, 0) {
            LintResult::Warn(detail) => assert!(
                detail.contains("URI-ID"),
                "detail must name URI-ID; got: {detail}"
            ),
            other => panic!("expected Warn, got: {other:?}"),
        }
    }

    /// RFC 9525 §4.1 rule 2 asks for a DNS-ID specifically, and §7.4
    /// treats IP-IDs as their own case, so an `iPAddress` does not
    /// satisfy the baseline.
    #[test]
    fn dns_id_baseline_warns_on_ip_id_only() {
        let cert = load_local("leaf-ip-id-only.der");
        match Rfc9525DnsIdBaselineLint.check_cert(&cert, SubjectKind::Leaf, 0) {
            LintResult::Warn(detail) => assert!(
                detail.contains("IP-ID"),
                "detail must name IP-ID; got: {detail}"
            ),
            other => panic!("expected Warn, got: {other:?}"),
        }
    }

    /// A certificate with no identifier at all is
    /// `identifier_required`'s finding. Reporting it twice trains
    /// operators to read neither.
    #[test]
    fn dns_id_baseline_defers_when_no_identifier_exists() {
        assert_eq!(
            Rfc9525DnsIdBaselineLint.check_cert(
                &load_shared("leaf-p256-365d-no-san.der"),
                SubjectKind::Leaf,
                0
            ),
            LintResult::NotApplicable,
            "the absent-SAN finding belongs to identifier_required"
        );
        assert_eq!(
            Rfc9525DnsIdBaselineLint.check_cert(
                &load_local("leaf-registered-id-only.der"),
                SubjectKind::Leaf,
                0
            ),
            LintResult::NotApplicable,
            "a SAN with no RFC 9525 identifier is identifier_required's finding"
        );
    }

    // -- classification ------------------------------------------------

    #[test]
    fn classify_recognises_the_four_identifier_types_and_nothing_else() {
        // Driven through whole certificates rather than hand-built
        // GeneralName values, so the OID comparison for the SRV-ID
        // otherName is exercised against real DER.
        let cases: [(&str, IdentifierKind); 3] = [
            ("leaf-srv-id-only.der", IdentifierKind::Srv),
            ("leaf-uri-id-only.der", IdentifierKind::Uri),
            ("leaf-ip-id-only.der", IdentifierKind::Ip),
        ];
        for (name, expected) in cases {
            let cert = load_local(name);
            assert_eq!(
                san_identifiers(&cert).expect("fixture SAN decodes"),
                Some(vec![expected]),
                "{name} must classify as {expected:?}"
            );
        }

        assert_eq!(
            san_identifiers(&load_shared("leaf-p256-365d-san-eku.der"))
                .expect("fixture SAN decodes"),
            Some(vec![IdentifierKind::Dns])
        );
        assert_eq!(
            san_identifiers(&load_local("leaf-registered-id-only.der"))
                .expect("fixture SAN decodes"),
            Some(vec![]),
            "a registeredID is not an RFC 9525 identifier"
        );
        assert_eq!(
            san_identifiers(&load_shared("leaf-p256-365d-no-san.der")).expect("fixture has no SAN"),
            None,
            "an absent SAN is None, distinct from a SAN holding no identifier"
        );
    }

    // -- metadata ------------------------------------------------------

    #[test]
    fn metadata_matches_the_rfc_sections() {
        let must = Rfc9525IdentifierRequiredLint;
        assert_eq!(must.id(), "rfc9525.cert.san.identifier_required");
        assert_eq!(must.citation(), "RFC 9525 §4.1 rule 1");
        assert_eq!(must.severity(), Severity::Error);
        assert_eq!(must.scope(), Scope::Certificate);
        assert_eq!(must.applies_to(), SubjectKind::Leaf);
        assert_eq!(must.spec_section_id(), Some("rfc9525-4.1"));
        assert_eq!(
            must.spec_url(),
            Some("https://www.rfc-editor.org/rfc/rfc9525#section-4.1")
        );

        let should = Rfc9525DnsIdBaselineLint;
        assert_eq!(should.id(), "rfc9525.cert.san.dns_id_baseline");
        assert_eq!(should.citation(), "RFC 9525 §4.1 rule 2");
        assert_eq!(
            should.severity(),
            Severity::Warn,
            "rule 2 is a SHOULD; an Error here is the bug this module was \
             rewritten to remove"
        );
        assert_eq!(should.applies_to(), SubjectKind::Leaf);
    }
}
