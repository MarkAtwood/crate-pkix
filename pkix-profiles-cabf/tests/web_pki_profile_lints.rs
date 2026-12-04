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

/// The lint ids the bundle must hold, as of PKIX-64rb.
///
/// `rfc5280.cert.extensions.syntax` is not a CA/B Forum lint and is here
/// deliberately: five of the BR lints read an extension's contents and
/// return `NotApplicable` when it does not decode, and that lint is the
/// one that reports the decode. A bundle with the readers and not the
/// reporter would pass a certificate whose extension no parser accepts.
const EXPECTED_IDS: &[&str] = &[
    "cabf.br.tls.aki.root_profile",
    "cabf.br.tls.bc.ca_flag",
    // Relocated here by the citation audit. It was
    // `rfc5280.cert.bc.leaf_not_ca`, whose rustdoc quoted RFC 5280
    // §4.2.1.9 under a headline the quote refuted: that section gives
    // the consequences of *not* asserting `cA`, not a prohibition on a
    // leaf asserting it. BR §7.1.2.7.8 is where `cA` "MUST be FALSE".
    "cabf.br.tls.bc.subscriber_ca_flag",
    // The second row of the same two-row table, added under PKIX-u2py:
    // `cA` MUST be FALSE is the lint above, `pathLenConstraint` MUST NOT
    // be present is this one. Separate ids because they are separate
    // requirements and fail independently -- a Subscriber certificate
    // can satisfy the first row and violate the second.
    "cabf.br.tls.bc.subscriber_path_len",
    "cabf.br.tls.cn.matches_san",
    // BR §7.2, Scope::Crl (PKIX-74lu). The bundle spans scopes now, so
    // the same runner serves run_cert and run_crl; a certificate run
    // skips these and a CRL run skips the rest.
    "cabf.br.tls.crl.entry.reason_code",
    "cabf.br.tls.crl.extensions.criticality",
    "cabf.br.tls.crl.scope.indirect",
    "cabf.br.tls.crl.validity.next_update",
    "cabf.br.tls.crl.version.v2",
    "cabf.br.tls.eku.server_auth",
    "cabf.br.tls.san.criticality",
    "cabf.br.tls.san.required",
    "cabf.br.tls.signature.sha1_prohibited",
    "cabf.br.tls.spki.ec_named_curve",
    "cabf.br.tls.spki.rsa_key_size",
    "cabf.br.tls.validity.max",
    "rfc5280.cert.extensions.syntax",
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
fn web_pki_profile_lints_is_the_cabf_set_plus_the_extension_syntax_lint() {
    // Cross-validation against the independent oracle:
    // `pkix_lint_cabf::cabf_tls_br::all_lints` is the canonical CA/B
    // Forum constructor, and the profile's job is to bundle that set
    // with whatever else the set needs to work.
    let from_profile: Vec<&str> = WebPkiProfile.lints().iter().map(|l| l.id()).collect();
    let from_constructor: Vec<String> = pkix_lint_cabf::cabf_tls_br::all_lints()
        .iter()
        .map(|l| l.id().to_string())
        .collect();
    let mut expected: Vec<&str> = from_constructor.iter().map(String::as_str).collect();
    expected.push("rfc5280.cert.extensions.syntax");
    assert_eq!(
        from_profile, expected,
        "WebPkiProfile::lints() must be all_lints() plus the extension-syntax lint"
    );
    assert!(
        !from_constructor.iter().any(|id| id.starts_with("rfc5280.")),
        "the CA/B Forum constructor must stay CA/B Forum only; bundling \
         across specifications is the profile's job"
    );
}

/// The reason the bundle carries a non-CA/B Forum lint: without it, a
/// malformed `subjectAltName` is reported by nothing at all.
///
/// Oracle: the certificate is `leaf-p256-365d-cn-matches-san.der` with
/// its `subjectAltName` value replaced by four bytes that are not a
/// `SubjectAltName`, so the three BR lints that read it
/// (`san.required`, `san.criticality`, `cn.matches_san`) each have
/// nothing to say, and the extension-syntax lint has everything to say.
#[test]
fn a_malformed_extension_is_reported_by_the_bundle() {
    let der = include_bytes!(
        "../../pkix-path/tests/fixtures/policy-checks/leaf-p256-365d-cn-matches-san.der"
    );
    let cert = Certificate::from_der(der).expect("fixture is valid DER");
    let broken = break_subject_alt_name(&cert);

    let findings =
        WebPkiProfile
            .lint_runner()
            .run_cert(&broken, SubjectKind::Leaf, 0, T_2026_JAN_01);
    let reported: Vec<&str> = findings
        .iter()
        .filter(|f| f.result.is_finding())
        .map(|f| f.lint_id.as_ref())
        .collect();
    assert_eq!(reported, ["rfc5280.cert.extensions.syntax"]);
}

/// Replace `cert`'s `subjectAltName` value with bytes that are not a
/// `SubjectAltName`, re-encoding the certificate around the edit.
///
/// The signature no longer verifies, which no certificate-scope lint
/// checks.
fn break_subject_alt_name(cert: &Certificate) -> Certificate {
    use der::Encode as _;

    // 2.5.29.17, as the DER of an OBJECT IDENTIFIER, so the edit can be
    // made on the encoded certificate without a mutable mirror of
    // x509-cert's private fields.
    let der = cert.to_der().expect("re-encode fixture");
    let oid: der::asn1::ObjectIdentifier = "2.5.29.17".parse().expect("OID");
    let needle = oid.to_der().expect("encode OID");
    let at = find_subsequence(&der, &needle).expect("fixture carries a subjectAltName");

    // Immediately after the extnID comes the OCTET STRING extnValue
    // (the fixture's SAN is non-critical, so there is no BOOLEAN
    // between them). Replace its contents with a same-length run of
    // 0xFF, which is not a valid GeneralNames.
    let value_tag = at + needle.len();
    assert_eq!(der[value_tag], 0x04, "expected an OCTET STRING extnValue");
    let len = usize::from(der[value_tag + 1]);
    assert!(len < 0x80, "fixture's SAN is short-form DER");
    let mut edited = der.clone();
    for byte in &mut edited[value_tag + 2..value_tag + 2 + len] {
        *byte = 0xff;
    }

    Certificate::from_der(&edited).expect("the edit keeps the certificate decodable")
}

/// First index at which `needle` occurs in `haystack`.
fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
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

/// The forum profile refuses a leaf carrying no Extended Key Usage.
///
/// This is the other half of `pkix-profiles`'
/// `check_basic_tls_shape_ok_on_missing_eku`. That test asserts the
/// RFC-only profile now *passes* such a leaf, because no IETF document
/// requires an `id-kp-serverAuth` purpose — RFC 5280 §4.2.1.12 makes
/// the extension optional and governs only the processing of one
/// already present, RFC 8446 defines EKU *matching* rather than a
/// carriage requirement, and RFC 5246 does not mention it. The rule is
/// CA/B Forum BR §7.1.2.7.10's.
///
/// So the pair is the contract: the RFC profile is silent and the forum
/// profile reports. Asserting only the first half would look like the
/// citation audit deleted a check rather than moved it.
#[test]
fn the_profile_refuses_a_leaf_with_no_eku() {
    let cert = Certificate::from_der(include_bytes!(
        "../../pkix-path/tests/fixtures/policy-checks/leaf-p256-365d-no-eku.der"
    ))
    .expect("leaf-p256-365d-no-eku.der is valid DER");

    let findings = WebPkiProfile
        .lint_runner()
        .run_cert(&cert, SubjectKind::Leaf, 0, T_2026_JAN_01);

    assert!(
        findings
            .iter()
            .any(|f| f.lint_id == "cabf.br.tls.eku.server_auth" && f.result.is_finding()),
        "cabf.br.tls.eku.server_auth must report it; got {:?}",
        findings
            .iter()
            .filter(|f| f.result.is_finding())
            .map(|f| &f.lint_id)
            .collect::<Vec<_>>()
    );
}
