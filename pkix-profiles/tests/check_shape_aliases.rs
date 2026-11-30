//! Tests for the per-Basic*Profile shape-check convenience aliases
//! (PKIX-9vnx.9.2): `check_basic_tls_shape`, `check_basic_smime_shape`.
//!
//! Test oracle: each alias is a one-line wrapper over `pkix_lint::check_shape`
//! with the corresponding Profile. The independent oracle here is the lint
//! set itself (RFC 5280 / 6125 / 8398 / 8551 baselines): if an `Error`-severity
//! lint fires on a known-bad cert, the alias must return `Err`; if no
//! `Error`/`Fatal` lints fire on a known-good cert, the alias must return `Ok`.
//!
//! Fixtures are reused from `pkix-path/tests/fixtures/policy-checks/`; their
//! properties are pinned by `openssl x509 -text` verification in
//! `pkix-lint-cabf/tests/cabf_tls_br_tests.rs` (the original consumer).

use der::Decode as _;
use pkix_profiles::{check_basic_smime_shape, check_basic_tls_shape};
use x509_cert::Certificate;

/// 2026-06-01T00:00:00Z — within the validity period of every 2026-01-01-issued
/// fixture. Verified via:
/// `python3 -c "import calendar; print(calendar.timegm((2026,6,1,0,0,0,0,0,0)))"`
const NOW_2026_JUN_01: u64 = 1_780_272_000;

macro_rules! load_cert {
    ($path:literal) => {{
        Certificate::from_der(include_bytes!(concat!(
            "../../pkix-path/tests/fixtures/policy-checks/",
            $path
        )))
        .expect(concat!("fixture ", $path, " is valid DER"))
    }};
}

// ---------------------------------------------------------------------------
// check_basic_tls_shape
// ---------------------------------------------------------------------------

#[test]
fn check_basic_tls_shape_ok_on_proper_leaf() {
    // leaf-p256-365d-san-eku.der: P-256 issued by int-p256, basicConstraints
    // cA=FALSE, DNS SAN, serverAuth EKU, 365 days, notBefore=2026-01-01.
    // Satisfies RFC 5280 + RFC 6125 baseline (proper leaf shape).
    let cert = load_cert!("leaf-p256-365d-san-eku.der");
    let result = check_basic_tls_shape(&cert, NOW_2026_JUN_01);
    if let Err(findings) = &result {
        let actionable: Vec<_> = findings
            .iter()
            .filter(|f| f.result.is_finding())
            .map(|f| format!("{}: {:?}", f.lint_id, f.result))
            .collect();
        panic!(
            "leaf-p256-365d-san-eku.der must pass basic TLS shape check; actionable findings: {actionable:?}"
        );
    }
}

/// A leaf with no EKU at all passes the basic TLS shape check, and that
/// is correct rather than a gap.
///
/// This test asserted the opposite until the citation audit, on the
/// premise that a TLS server certificate owes an `id-kp-serverAuth`
/// purpose. No IETF document says so. RFC 5280 §4.2.1.12 makes the
/// extension optional and governs only the processing of one already
/// present; RFC 8446 §4.4.2.2 defines how a certificate's EKU *matches
/// a request*, not that a server certificate must carry a purpose; RFC
/// 5246 does not mention the extension at all. The requirement belongs
/// to CA/B Forum BR §7.1.2.7.10, so it belongs to the forum profile.
///
/// `BasicTlsProfile` is the RFC-stated constraints and nothing else, so
/// the lint it used to carry is gone and this fixture passes. An
/// operator who wants the EKU enforced wants
/// `pkix_profiles_cabf::WebPkiProfile`, which has always carried
/// `cabf.br.tls.eku.server_auth` with the correct citation.
#[test]
fn check_basic_tls_shape_ok_on_missing_eku() {
    // leaf-p256-365d-no-eku.der: P-256, DNS SAN, NO EKU extension.
    let cert = load_cert!("leaf-p256-365d-no-eku.der");
    let result = check_basic_tls_shape(&cert, NOW_2026_JUN_01);
    if let Err(findings) = &result {
        let actionable: Vec<_> = findings
            .iter()
            .filter(|f| f.result.is_finding())
            .map(|f| format!("{}: {:?}", f.lint_id, f.result))
            .collect();
        panic!(
            "a missing EKU is not an RFC defect, so this must pass the \
             basic TLS shape check; actionable findings: {actionable:?}"
        );
    }
}

/// The counterpart lives in `pkix-profiles-cabf`, which is the crate
/// that holds the rule:
/// `the_profile_refuses_a_leaf_with_no_eku` in
/// `tests/web_pki_profile_lints.rs`. Without it, the test above would
/// read as coverage quietly deleted rather than coverage relocated.
#[test]
fn check_basic_tls_shape_err_on_missing_san() {
    // leaf-p256-365d-no-san.der: P-256, serverAuth EKU, NO SAN extension. Must
    // fire Rfc9525IdentifierRequiredLint Error: RFC 9525 §4.1 rule 1 requires
    // at least one identifier, and with no SAN there is none.
    let cert = load_cert!("leaf-p256-365d-no-san.der");
    let result = check_basic_tls_shape(&cert, NOW_2026_JUN_01);
    assert!(
        result.is_err(),
        "leaf without SAN must fail basic TLS shape check (RFC 9525 §4.1)"
    );
    let findings = result.unwrap_err();
    assert!(
        findings.iter().any(|f| f.lint_id.starts_with("rfc9525.")),
        "expected an rfc9525.* finding among: {:?}",
        findings.iter().map(|f| &f.lint_id).collect::<Vec<_>>()
    );
}

// ---------------------------------------------------------------------------
// check_basic_smime_shape
// ---------------------------------------------------------------------------

#[test]
fn check_basic_smime_shape_ok_on_smime_leaf() {
    // smime-self-signed-365d.der: P-256, emailProtection EKU, 365 days.
    // Satisfies RFC 8551 + RFC 9598 + RFC 5280 baseline.
    let cert = load_cert!("smime-self-signed-365d.der");
    assert!(
        check_basic_smime_shape(&cert, NOW_2026_JUN_01).is_ok(),
        "smime-self-signed-365d.der must pass basic S/MIME shape check"
    );
}

#[test]
fn check_basic_smime_shape_err_on_tls_leaf() {
    // webpki-self-signed-365d.der: has serverAuth EKU, NOT emailProtection.
    // Must fire Rfc8551EkuEmailProtectionLint Error. Rfc8550SmimeSanLint also
    // fires (the cert's SAN is dNSName, not rfc822Name/SmtpUTF8Mailbox) but is
    // only a Warn since PKIX-vmur: RFC 8550 §3 makes the address a SHOULD, so
    // the EKU lint is what makes this an Err.
    let cert = load_cert!("webpki-self-signed-365d.der");
    let result = check_basic_smime_shape(&cert, NOW_2026_JUN_01);
    assert!(
        result.is_err(),
        "TLS-shaped cert must fail basic S/MIME shape check"
    );
    let findings = result.unwrap_err();
    assert!(
        findings
            .iter()
            .any(|f| { f.lint_id.starts_with("rfc8551.") || f.lint_id.starts_with("rfc9598.") }),
        "expected an rfc8551.* or rfc9598.* finding among: {:?}",
        findings.iter().map(|f| &f.lint_id).collect::<Vec<_>>()
    );
}
