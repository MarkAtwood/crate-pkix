//! Integration tests for [`WebPkiProfile`]'s `pkix_lint::LintProfile` impl.
//!
//! These tests were originally part of `pkix-lint-cabf/tests/cabf_tls_br_tests.rs`,
//! gated on the now-deleted `CabfTlsBrProfile` type. The bundling lives on
//! `pkix_profiles_cabf::WebPkiProfile` after the PKIX-9vnx.9.2.2 cycle-break.
//!
//! Test oracle: the canonical list of CA/B Forum TLS BR lints is
//! `pkix_lint_cabf::cabf_tls_br::all_lints` — an independent source from the
//! `WebPkiProfile::lints()` / `WebPkiProfile::lint_runner()` methods under test
//! (the profile's `LintProfile` impl is the code under test; `all_lints` is
//! the source of truth it must agree with).
//!
//! Fixture: `leaf-p256-365d-cn-matches-san.der` is a P-256 cert with
//! serverAuth EKU, one non-critical dNSName SAN, a `commonName` equal to
//! that SAN, 365-day validity period, notBefore = 2026-01-01. Pre-SC-081
//! cap window (398 days) → should produce no error findings.
//!
//! It replaced `webpki-self-signed-365d.der` under PKIX-9kag, which the
//! bundle no longer clears: that fixture's `commonName` is
//! `PKIX-webpki-self` beside a `DNS:test.example.com` SAN, which
//! `cabf.br.tls.cn.matches_san` reports under BR 7.1.4.3. Every leaf in
//! the shared policy-checks tree was written with a `commonName` naming
//! the fixture, from before the bundle had a CN rule, so none of them
//! can serve as its happy path.

use der::Decode as _;
use pkix_lint::{LintProfile, SubjectKind};
use pkix_profiles_cabf::WebPkiProfile;
use x509_cert::Certificate;

/// 2026-01-01T00:00:00Z — pre-SC-081 (cap = 398 days).
///
/// Verified via: `python3 -c "import calendar; print(calendar.timegm((2026,1,1,0,0,0,0,0,0)))"`
const T_2026_JAN_01: u64 = 1_767_225_600;

/// The canonical lint ids the bundle must hold, as of PKIX-9kag.
const EXPECTED_IDS: &[&str] = &[
    "cabf.br.tls.aki.root_fields",
    "cabf.br.tls.alg.sha1_prohibited",
    "cabf.br.tls.bc.ca_flag",
    "cabf.br.tls.cn.matches_san",
    "cabf.br.tls.eku.server_auth",
    "cabf.br.tls.rsa.min_key_size",
    "cabf.br.tls.san.criticality",
    "cabf.br.tls.san.required",
    "cabf.br.tls.validity.max",
];

/// Load `leaf-p256-365d-cn-matches-san.der` from the shared
/// policy-checks fixture tree.
fn load_conforming_leaf() -> Certificate {
    Certificate::from_der(include_bytes!(
        "../../pkix-path/tests/fixtures/policy-checks/leaf-p256-365d-cn-matches-san.der"
    ))
    .expect("leaf-p256-365d-cn-matches-san.der is valid DER")
}

#[test]
fn web_pki_profile_lint_runner_has_the_whole_bundle() {
    let runner = WebPkiProfile.lint_runner();
    let mut ids: Vec<&str> = runner.lints().iter().map(|l| l.id()).collect();
    ids.sort_unstable();
    assert_eq!(
        ids, EXPECTED_IDS,
        "WebPkiProfile's LintProfile bundle must hold exactly these lints"
    );
}

#[test]
fn web_pki_profile_lints_method_has_all_ids() {
    let mut ids: Vec<&str> = WebPkiProfile.lints().iter().map(|l| l.id()).collect();
    ids.sort_unstable();
    assert_eq!(ids, EXPECTED_IDS);
}

#[test]
fn web_pki_profile_lints_matches_canonical_constructor() {
    // Cross-validation against the independent oracle:
    // `pkix_lint_cabf::cabf_tls_br::all_lints` is the canonical constructor.
    // WebPkiProfile's LintProfile impl must return the same lint IDs.
    let from_profile: Vec<&str> = WebPkiProfile.lints().iter().map(|l| l.id()).collect();
    let from_constructor: Vec<String> = pkix_lint_cabf::cabf_tls_br::all_lints()
        .iter()
        .map(|l| l.id().to_string())
        .collect();
    let from_constructor_ref: Vec<&str> = from_constructor.iter().map(String::as_str).collect();
    assert_eq!(
        from_profile, from_constructor_ref,
        "WebPkiProfile::lints() must mirror pkix_lint_cabf::cabf_tls_br::all_lints()"
    );
}

#[test]
fn web_pki_profile_run_chain_webpki_cert_all_pass() {
    // leaf-p256-365d-cn-matches-san.der evaluated pre-SC-081
    // (T_2026_JAN_01) should produce no error findings for cert-scope
    // lints that apply to Leaf. now = 2026-01-01 (cap = 398 days); cert
    // is 365 days → validity passes.
    let cert = load_conforming_leaf();
    let runner = WebPkiProfile.lint_runner();
    let findings = runner.run_cert(&cert, SubjectKind::Leaf, 0, T_2026_JAN_01);

    // Collect only actionable findings (not Pass / NotApplicable).
    let errors: Vec<_> = findings.iter().filter(|f| f.result.is_finding()).collect();
    assert!(
        errors.is_empty(),
        "a conforming leaf at pre-SC-081 time must produce no error \
         findings; got: {errors:?}"
    );
}
