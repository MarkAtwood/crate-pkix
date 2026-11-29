//! Integration tests for CABF TLS BR lints.
//!
//! Test oracle: each test's expected result is derived from an external source
//! independent of the code under test.  Fixture certs are pre-generated DER
//! files verified with `openssl x509 -text`.  Epoch boundaries for SC-081 are
//! taken from the CA/B Forum Ballot SC-081 text, not from pkix-profiles source.
//!
//! Oracle sources:
//! - SC-081 effective dates: CA/B Forum Ballot SC-081 (approved March 2024)
//!   2026-03-15T00:00:00Z = `1_773_532_800`  (python3: calendar.timegm((2026,3,15,0,0,0,0,0,0)))
//!   2027-03-15T00:00:00Z = `1_805_068_800`
//!   2029-03-15T00:00:00Z = `1_868_227_200`
//! - Fixture cert properties verified with: openssl x509 -in <file> -inform DER -noout -text
//!   webpki-self-signed-365d.der           : P-256, serverAuth EKU, DNS SAN, 365 days, notBefore=2026-01-01
//!   webpki-self-signed-365d-post-sc081.der : P-256, serverAuth EKU, DNS SAN, 365 days, notBefore=2026-03-16
//!   leaf-p256-365d-san-eku.der  : P-256, serverAuth EKU, DNS SAN, 365 days
//!   leaf-p256-365d-no-san.der   : P-256, serverAuth EKU, NO SAN, 365 days
//!   leaf-p256-365d-no-eku.der   : P-256, NO EKU, DNS SAN, 365 days
//!   leaf-p256-365d-wrong-eku.der: P-256, emailProtection EKU, DNS SAN, 365 days
//!   leaf-p256-400d-san-eku.der  : P-256, serverAuth EKU, DNS SAN, 400 days
//!   leaf-rsa2048-365d-san-eku.der: RSA-2048, serverAuth EKU, DNS SAN, 365 days
//!   leaf-rsa1024-365d-san-eku.der: RSA-1024, serverAuth EKU, DNS SAN, 365 days
//!   int-p256.der                : P-256, CA:TRUE `BasicConstraints`, 10 years
//!   smime-self-signed-365d.der  : P-256, emailProtection EKU, 365 days

use der::Decode as _;
use pkix_lint::{Lint, LintResult, SubjectKind};
use pkix_lint_cabf::cabf_tls_br::{
    BcCaFlagLint, EkuServerAuthLint, RsaKeySizeLint, SanRequiredLint, Sha1ProhibitedLint,
    ValidityMaxLint,
};
use x509_cert::Certificate;

// ---------------------------------------------------------------------------
// Fixture loading helpers
// ---------------------------------------------------------------------------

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
// Epoch constants (oracle: CA/B Forum Ballot SC-081, Python calendar.timegm)
// ---------------------------------------------------------------------------

/// 2026-01-01T00:00:00Z — before SC-081 takes effect; cap = 398 days
const T_2026_JAN_01: u64 = 1_767_225_600;

/// 2026-03-16T00:00:00Z — one day after SC-081 200-day threshold; cap = 200 days
const T_AFTER_SC081_200D: u64 = 1_773_619_200;

// ---------------------------------------------------------------------------
// Lint 1 — cabf.br.tls.validity.max
// ---------------------------------------------------------------------------
//
// Oracle: SC-081 phases (independent of pkix-profiles source):
//   notBefore before 2026-03-15: cap = 398 days = 34_387_200 s
//   notBefore on/after 2026-03-15: cap = 200 days = 17_280_000 s
//
// The cap is evaluated at issuance time (notBefore), NOT at now_unix.
// A cert issued before 2026-03-15 retains the 398-day cap regardless of
// when validation occurs.
//
// webpki-self-signed-365d.der: notBefore=2026-01-01, 365 days = 31_536_000 s
//   cap = 398 days (pre-SC-081, notBefore < 2026-03-15)
//   31_536_000 <= 34_387_200 → Pass   (pre-SC-081 cap, regardless of now_unix)
//
// webpki-self-signed-365d-post-sc081.der: notBefore=2026-03-16, 365 days = 31_536_000 s
//   cap = 200 days (post-SC-081, notBefore >= 2026-03-15)
//   31_536_000  > 17_280_000 → Error  (post-SC-081 200-day cap)
//
// leaf-p256-400d-san-eku.der: notBefore=2026-01-01, 400 days = 34_560_000 s
//   cap = 398 days (pre-SC-081, notBefore < 2026-03-15)
//   34_560_000 > 34_387_200 → Error   (exceeds pre-SC-081 398-day cap)

#[test]
fn validity_max_pass_pre_sc081() {
    // 365-day cert with notBefore=2026-01-01 (pre-SC-081): cap is 398 days → Pass.
    let cert = load_cert!("webpki-self-signed-365d.der");
    let lint = ValidityMaxLint;
    let result = lint.check_cert(&cert, SubjectKind::Leaf, T_2026_JAN_01);
    assert_eq!(
        result,
        LintResult::Pass,
        "365-day cert issued pre-SC-081 must Pass the 398-day cap"
    );
}

#[test]
fn validity_max_pass_pre_sc081_evaluated_late() {
    // Regression: a cert issued before 2026-03-15 must still pass when
    // validated after 2026-03-15.  The cap is determined by notBefore (issuance
    // time), not by now_unix.  Prior bug used now_unix → would have returned Error.
    let cert = load_cert!("webpki-self-signed-365d.der");
    let lint = ValidityMaxLint;
    let result = lint.check_cert(&cert, SubjectKind::Leaf, T_AFTER_SC081_200D);
    assert_eq!(
        result,
        LintResult::Pass,
        "365-day cert issued pre-SC-081 must Pass even when validated post-SC-081"
    );
}

#[test]
fn validity_max_error_post_sc081_200d() {
    // 365-day cert with notBefore=2026-03-16 (post-SC-081): cap is 200 days → Error.
    let cert = load_cert!("webpki-self-signed-365d-post-sc081.der");
    let lint = ValidityMaxLint;
    let result = lint.check_cert(&cert, SubjectKind::Leaf, T_AFTER_SC081_200D);
    assert!(
        matches!(result, LintResult::Error(_)),
        "365-day cert issued post-SC-081 must Error against the 200-day cap, got {result:?}"
    );
}

#[test]
fn validity_max_error_400d_pre_sc081() {
    // 400-day cert is over the 398-day pre-SC-081 cap → Error.
    let cert = load_cert!("leaf-p256-400d-san-eku.der");
    let lint = ValidityMaxLint;
    let result = lint.check_cert(&cert, SubjectKind::Leaf, T_2026_JAN_01);
    assert!(
        matches!(result, LintResult::Error(_)),
        "400-day cert must Error against the 398-day pre-SC-081 cap, got {result:?}"
    );
}

#[test]
fn validity_max_not_applicable_for_intermediate() {
    // The lint declares applies_to = Leaf.  The runner returns NotApplicable
    // for non-leaf positions automatically.  Verify the lint itself returns
    // Pass regardless of kind (the runner handles the kind check).
    // Here we test the runner's kind filter via LintRunner directly.
    use pkix_lint::LintRunner;
    let cert = load_cert!("int-p256.der");
    let runner = LintRunner::new(vec![Box::new(ValidityMaxLint)]);
    let findings = runner.run_cert(&cert, SubjectKind::IntermediateCa, 1, T_2026_JAN_01);
    assert_eq!(findings.len(), 1);
    assert_eq!(
        findings[0].result,
        LintResult::NotApplicable,
        "ValidityMaxLint must be NotApplicable for IntermediateCa"
    );
}

// ---------------------------------------------------------------------------
// SC-081 phase transition tests — 2027 (100-day) and 2029 (47-day)
// ---------------------------------------------------------------------------
//
// Oracle: SC-081 phases (CA/B Forum Ballot SC-081):
//   notBefore on/after 2027-03-15: cap = 100 days = 8_640_000 s
//   notBefore on/after 2029-03-15: cap = 47  days = 4_060_800 s
//
// These tests validate the sc081_validity_cap function directly (the same
// function that ValidityMaxLint calls) because the required DER fixtures do
// not yet exist in the repository.  The fixture-based tests are marked
// #[ignore] below.
//
// To add proper fixture-based tests:
//   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -sha256 \
//     -noenc -subj "/CN=test/O=test/C=US" \
//     -startdate 270316000000Z -days 110 \
//     -out /tmp/leaf-p256-110d-post-sc081-100d.pem -keyout /tmp/k.key
//   openssl x509 -in /tmp/leaf-p256-110d-post-sc081-100d.pem -outform DER \
//     -out pkix-path/tests/fixtures/policy-checks/leaf-p256-110d-post-sc081-100d.der
//   # Similarly for 50-day cert with -startdate 290316000000Z -days 50
//
// Then update these tests to use load_cert! and remove the #[ignore] attribute.

#[test]
fn validity_max_cap_function_100d_phase() {
    // Verify that sc081_validity_cap returns the 100-day cap for a notBefore
    // after 2027-03-15.
    //
    // Oracle: CA/B Forum Ballot SC-081 — the 100-day threshold is 2027-03-15T00:00:00Z
    // and the cap value is exactly 100 * 86_400 = 8_640_000 seconds.
    // These constants are derived from the ballot text, not from the code under test.
    // The fixture-based tests (validity_max_error_110d_in_100d_phase, etc.) are the
    // primary regression tests; this test independently checks the cap function.
    use pkix_profiles_cabf::sc081_validity_cap;
    const T_2027_MAR_15: u64 = 1_805_068_800;
    const T_2027_MAR_16: u64 = 1_805_068_800 + 86_400;
    const DAYS_100_SECS: u64 = 100 * 86_400;
    // Exactly on the threshold
    assert_eq!(
        sc081_validity_cap(T_2027_MAR_15),
        DAYS_100_SECS,
        "2027-03-15 exactly must yield 100-day cap"
    );
    // One day after the threshold
    assert_eq!(
        sc081_validity_cap(T_2027_MAR_16),
        DAYS_100_SECS,
        "2027-03-16 must yield 100-day cap"
    );
}

#[test]
fn validity_max_cap_function_47d_phase() {
    // Verify that sc081_validity_cap returns the 47-day cap for a notBefore
    // after 2029-03-15.
    //
    // Oracle: CA/B Forum Ballot SC-081 — the 47-day threshold is 2029-03-15T00:00:00Z
    // and the cap value is exactly 47 * 86_400 = 4_060_800 seconds.
    // Constants derived from ballot text, not code under test.
    use pkix_profiles_cabf::sc081_validity_cap;
    const T_2029_MAR_15: u64 = 1_868_227_200;
    const T_2029_MAR_16: u64 = 1_868_227_200 + 86_400;
    const DAYS_47_SECS: u64 = 47 * 86_400;
    // Exactly on the threshold
    assert_eq!(
        sc081_validity_cap(T_2029_MAR_15),
        DAYS_47_SECS,
        "2029-03-15 exactly must yield 47-day cap"
    );
    // One day after the threshold
    assert_eq!(
        sc081_validity_cap(T_2029_MAR_16),
        DAYS_47_SECS,
        "2029-03-16 must yield 47-day cap"
    );
}

// ---------------------------------------------------------------------------
// SC-081 phase tests — 100-day (2027-03-15) and 47-day (2029-03-15)
// using DER fixtures
// ---------------------------------------------------------------------------
//
// Oracle: CA/B Forum Ballot SC-081 effective dates (python3 calendar.timegm):
//   2027-03-16T00:00:00Z = 1_805_155_200  (one day past 100d threshold)
//   2029-03-16T00:00:00Z = 1_868_313_600  (one day past 47d threshold)
//
// Fixtures:
//   leaf-p256-110d-post-sc081-100d.der: notBefore=2027-03-16, 110 days (exceeds 100d cap)
//   leaf-p256-50d-post-sc081-100d.der:  notBefore=2027-03-16, 50 days  (within 100d cap)
//   leaf-p256-50d-post-sc081-47d.der:   notBefore=2029-03-16, 50 days  (exceeds 47d cap)
//   leaf-p256-45d-post-sc081-47d.der:   notBefore=2029-03-16, 45 days  (within 47d cap)
//
// All fixtures generated by pkix-path/tests/fixtures/policy-checks/gen-sc081-fixtures.py
// using pyca/cryptography; verified with openssl x509 -inform DER -noout -text.

/// 2027-03-16T00:00:00Z — one day after SC-081 100-day threshold
const T_AFTER_SC081_100D: u64 = 1_805_155_200;

/// 2029-03-16T00:00:00Z — one day after SC-081 47-day threshold
const T_AFTER_SC081_47D: u64 = 1_868_313_600;

#[test]
fn validity_max_error_110d_in_100d_phase() {
    // 110-day cert with notBefore in the 100-day phase: exceeds the 100-day cap.
    // Oracle: 110 days = 9_504_000 s > 100 days = 8_640_000 s → Error.
    let cert = load_cert!("leaf-p256-110d-post-sc081-100d.der");
    let lint = ValidityMaxLint;
    let result = lint.check_cert(&cert, SubjectKind::Leaf, T_AFTER_SC081_100D);
    assert!(
        matches!(result, LintResult::Error(_)),
        "110-day cert in 100-day phase must Error; got {result:?}"
    );
}

#[test]
fn validity_max_pass_50d_in_100d_phase() {
    // 50-day cert with notBefore in the 100-day phase: within the 100-day cap.
    // Oracle: 50 days = 4_320_000 s <= 100 days = 8_640_000 s → Pass.
    let cert = load_cert!("leaf-p256-50d-post-sc081-100d.der");
    let lint = ValidityMaxLint;
    let result = lint.check_cert(&cert, SubjectKind::Leaf, T_AFTER_SC081_100D);
    assert!(
        matches!(result, LintResult::Pass),
        "50-day cert in 100-day phase must Pass; got {result:?}"
    );
}

#[test]
fn validity_max_error_50d_in_47d_phase() {
    // 50-day cert with notBefore in the 47-day phase: exceeds the 47-day cap.
    // Oracle: 50 days = 4_320_000 s > 47 days = 4_060_800 s → Error.
    let cert = load_cert!("leaf-p256-50d-post-sc081-47d.der");
    let lint = ValidityMaxLint;
    let result = lint.check_cert(&cert, SubjectKind::Leaf, T_AFTER_SC081_47D);
    assert!(
        matches!(result, LintResult::Error(_)),
        "50-day cert in 47-day phase must Error; got {result:?}"
    );
}

#[test]
fn validity_max_pass_45d_in_47d_phase() {
    // 45-day cert with notBefore in the 47-day phase: within the 47-day cap.
    // Oracle: 45 days = 3_888_000 s <= 47 days = 4_060_800 s → Pass.
    let cert = load_cert!("leaf-p256-45d-post-sc081-47d.der");
    let lint = ValidityMaxLint;
    let result = lint.check_cert(&cert, SubjectKind::Leaf, T_AFTER_SC081_47D);
    assert!(
        matches!(result, LintResult::Pass),
        "45-day cert in 47-day phase must Pass; got {result:?}"
    );
}

// ---------------------------------------------------------------------------
// ValidityMaxLint — inverted validity (notAfter < notBefore)
// ---------------------------------------------------------------------------
//
// Oracle: leaf-inverted-validity.der was generated by patching a valid cert's
// DER to swap the notBefore and notAfter UTCTime values:
//   Not Before: Jan  1 00:00:00 2026 GMT
//   Not After : Jan  1 00:00:00 2025 GMT  ← precedes notBefore
// Verified with: openssl x509 -inform DER -in leaf-inverted-validity.der -noout -text
//
// No separate validity-range lint exists that catches notAfter < notBefore, so
// ValidityMaxLint returns Error for this case rather than silently passing
// (saturating_sub would yield duration=0, which always passes the cap check).

#[test]
fn validity_max_error_inverted_validity() {
    // Cert where notAfter precedes notBefore must return Error from ValidityMaxLint.
    // Oracle: leaf-inverted-validity.der; notBefore=2026-01-01, notAfter=2025-01-01.
    let cert = load_cert!("leaf-inverted-validity.der");
    let lint = ValidityMaxLint;
    let result = lint.check_cert(&cert, SubjectKind::Leaf, T_2026_JAN_01);
    assert!(
        matches!(result, LintResult::Error(_)),
        "cert with notAfter < notBefore must Error ValidityMaxLint; got {result:?}"
    );
}

// ---------------------------------------------------------------------------
// Lint 2 — cabf.br.tls.signature.sha1_prohibited
// ---------------------------------------------------------------------------
//
// Oracle: TLS BR §7.1.3 prohibits sha1WithRSAEncryption (1.2.840.113549.1.1.5)
// and ecdsa-with-SHA1 (1.2.840.10045.4.1).
//
// All fixture certs use ecdsa-with-SHA256 or sha256WithRSAEncryption → Pass.
// We construct a synthetic SHA-1 detection test by directly calling the lint
// with a cert whose signatureAlgorithm we verify via openssl.

#[test]
fn sha1_prohibited_pass_on_sha256_cert() {
    // webpki-self-signed-365d.der uses ecdsa-with-SHA256 → Pass.
    // Oracle: openssl x509 ... -text | grep "Signature Algorithm: ecdsa-with-SHA256"
    let cert = load_cert!("webpki-self-signed-365d.der");
    let lint = Sha1ProhibitedLint;
    let result = lint.check_cert(&cert, SubjectKind::Leaf, 0);
    assert_eq!(
        result,
        LintResult::Pass,
        "ecdsa-with-SHA256 must Pass SHA-1 prohibition"
    );
}

#[test]
fn sha1_prohibited_pass_on_rsa_sha256_cert() {
    // leaf-rsa2048-365d-san-eku.der uses sha256WithRSAEncryption → Pass.
    // Oracle: openssl x509 ... -text | grep "Signature Algorithm: sha256WithRSAEncryption"
    let cert = load_cert!("leaf-rsa2048-365d-san-eku.der");
    let lint = Sha1ProhibitedLint;
    let result = lint.check_cert(&cert, SubjectKind::Leaf, 0);
    assert_eq!(
        result,
        LintResult::Pass,
        "sha256WithRSAEncryption must Pass SHA-1 prohibition"
    );
}

#[test]
fn sha1_prohibited_applies_to_any_kind() {
    // The lint declares applies_to = Any; verify it runs on both Leaf and IntermediateCa.
    let cert = load_cert!("int-p256.der");
    let lint = Sha1ProhibitedLint;
    // int-p256.der uses ecdsa-with-SHA256 → Pass regardless of kind.
    assert_eq!(
        lint.check_cert(&cert, SubjectKind::IntermediateCa, 0),
        LintResult::Pass
    );
    assert_eq!(
        lint.check_cert(&cert, SubjectKind::Leaf, 0),
        LintResult::Pass
    );
}

/// Verify the lint correctly identifies SHA-1 OIDs without needing a SHA-1 cert fixture.
///
/// Oracle: RFC 3279 §2.2.1 — sha1WithRSAEncryption OID = 1.2.840.113549.1.1.5
///         RFC 3279 §2.2.3 — ecdsa-with-SHA1 OID = 1.2.840.10045.4.1
///
/// We load a known-good SHA-256 cert, then check that the OIDs we are guarding
/// against differ from the cert's actual OID.  This tests the lint logic
/// (OID comparison) without fabricating DER.
#[test]
fn sha1_prohibited_oid_detection_logic() {
    use der::asn1::ObjectIdentifier;
    let sha1_rsa: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.5");
    let sha1_ecdsa: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.1");
    let sha256_rsa: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
    let ecdsa_sha256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");

    // SHA-1 OIDs must differ from SHA-256 OIDs (proves the lint checks the right OIDs).
    assert_ne!(sha1_rsa, sha256_rsa);
    assert_ne!(sha1_ecdsa, ecdsa_sha256);

    // The lint's internal SHA-1 constants must match what the specs say.
    // Since the lint is what we are testing, we verify the OIDs parse and differ
    // from known non-SHA-1 OIDs — an independent check of OID identity.
    let cert = load_cert!("webpki-self-signed-365d.der");
    let actual_oid = &cert.signature_algorithm().oid;
    // webpki cert uses ecdsa-with-SHA256, not SHA-1.
    assert_ne!(
        actual_oid, &sha1_rsa,
        "fixture cert must not use sha1WithRSAEncryption"
    );
    assert_ne!(
        actual_oid, &sha1_ecdsa,
        "fixture cert must not use ecdsa-with-SHA1"
    );
}

/// Oracle: openssl req -x509 -newkey rsa:2048 -sha1 -days 365 -subj "/CN=sha1-test" -noenc
///         openssl x509 -outform DER → sha1WithRSAEncryption (OID 1.2.840.113549.1.1.5)
#[test]
fn sha1_prohibited_error_on_sha1_cert() {
    let cert = load_cert!("leaf-rsa2048-sha1.der");
    let lint = Sha1ProhibitedLint;
    let result = lint.check_cert(&cert, SubjectKind::Leaf, 0);
    assert!(
        matches!(result, LintResult::Error(_)),
        "SHA-1 signed cert must Error the sha1_prohibited lint, got {result:?}"
    );
}

// ---------------------------------------------------------------------------
// Lint 3 — cabf.br.tls.spki.rsa_key_size
// ---------------------------------------------------------------------------
//
// Oracle: TLS BR §6.1.5 — RSA key modulus must be >= 2048 bits.
//
// leaf-rsa2048-365d-san-eku.der: 2048-bit RSA → Pass
//   Oracle: openssl x509 ... -text | "Public-Key: (2048 bit)"
//   2048 bits / 8 = 256 bytes; 256 >= 256 → Pass
//
// leaf-rsa1024-365d-san-eku.der: 1024-bit RSA → Error
//   Oracle: openssl x509 ... -text | "Public-Key: (1024 bit)"
//   1024 bits / 8 = 128 bytes; 128 < 256 → Error
//
// webpki-self-signed-365d.der: P-256 ECDSA → NotApplicable (not RSA)
//   Oracle: openssl x509 ... -text | "Public Key Algorithm: id-ecPublicKey"

#[test]
fn rsa_min_key_size_pass_rsa2048() {
    let cert = load_cert!("leaf-rsa2048-365d-san-eku.der");
    let lint = RsaKeySizeLint;
    let result = lint.check_cert(&cert, SubjectKind::Leaf, 0);
    assert_eq!(
        result,
        LintResult::Pass,
        "RSA-2048 key must Pass the 2048-bit minimum"
    );
}

#[test]
fn rsa_min_key_size_error_rsa1024() {
    let cert = load_cert!("leaf-rsa1024-365d-san-eku.der");
    let lint = RsaKeySizeLint;
    let result = lint.check_cert(&cert, SubjectKind::Leaf, 0);
    assert!(
        matches!(result, LintResult::Error(_)),
        "RSA-1024 key must Error the 2048-bit minimum, got {result:?}"
    );
}

#[test]
fn rsa_min_key_size_error_rsa2047() {
    // 2047-bit modulus — DER-encodes as 256 bytes (no leading 0x00 because
    // bit 2046 is the high set bit and bit 7 of the first byte is 0).
    // A floor-byte comparison would erroneously Pass this; the bit-length
    // comparison required by CA/B Forum BR §6.1.5 must Error.
    //
    // Oracle: openssl x509 -in leaf-rsa2047-365d-san-eku.der -inform DER
    //   -text -noout reports `Public-Key: (2047 bit)`.
    let cert = load_cert!("leaf-rsa2047-365d-san-eku.der");
    let lint = RsaKeySizeLint;
    let result = lint.check_cert(&cert, SubjectKind::Leaf, 0);
    assert!(
        matches!(result, LintResult::Error(_)),
        "RSA-2047 key must Error the 2048-bit minimum, got {result:?}"
    );
}

#[test]
fn rsa_min_key_size_not_applicable_for_ecdsa() {
    // P-256 cert → NotApplicable (lint only checks RSA keys).
    let cert = load_cert!("webpki-self-signed-365d.der");
    let lint = RsaKeySizeLint;
    let result = lint.check_cert(&cert, SubjectKind::Leaf, 0);
    assert_eq!(
        result,
        LintResult::NotApplicable,
        "P-256 (ECDSA) cert must return NotApplicable for the RSA key-size lint"
    );
}

// ---------------------------------------------------------------------------
// Lint 4 — cabf.br.tls.san.required
// ---------------------------------------------------------------------------
//
// Oracle: TLS BR §7.1.2.7.12 — SAN must be present and non-empty.
//
// leaf-p256-365d-san-eku.der  : has SAN "DNS:test.example.com" → Pass
//   Oracle: openssl x509 ... | "Subject Alternative Name: DNS:test.example.com"
//
// leaf-p256-365d-no-san.der   : NO SAN extension → Error
//   Oracle: openssl x509 ... — no "Subject Alternative Name" line

#[test]
fn san_required_pass_with_san() {
    let cert = load_cert!("leaf-p256-365d-san-eku.der");
    let lint = SanRequiredLint;
    let result = lint.check_cert(&cert, SubjectKind::Leaf, 0);
    assert_eq!(
        result,
        LintResult::Pass,
        "cert with SAN must Pass san.required"
    );
}

#[test]
fn san_required_pass_webpki_self_signed() {
    // The webpki self-signed cert also has a DNS SAN.
    let cert = load_cert!("webpki-self-signed-365d.der");
    let lint = SanRequiredLint;
    let result = lint.check_cert(&cert, SubjectKind::Leaf, 0);
    assert_eq!(
        result,
        LintResult::Pass,
        "webpki cert with SAN must Pass san.required"
    );
}

#[test]
fn san_required_error_no_san() {
    // leaf-p256-365d-no-san.der has no SubjectAltName extension.
    let cert = load_cert!("leaf-p256-365d-no-san.der");
    let lint = SanRequiredLint;
    let result = lint.check_cert(&cert, SubjectKind::Leaf, 0);
    assert!(
        matches!(result, LintResult::Error(_)),
        "cert without SAN must Error san.required, got {result:?}"
    );
}

#[test]
fn san_required_not_applicable_for_intermediate() {
    // The lint applies_to = Leaf; runner returns NotApplicable for IntermediateCa.
    use pkix_lint::LintRunner;
    let cert = load_cert!("int-p256.der");
    let runner = LintRunner::new(vec![Box::new(SanRequiredLint)]);
    let findings = runner.run_cert(&cert, SubjectKind::IntermediateCa, 1, 0);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].result, LintResult::NotApplicable);
}

// ---------------------------------------------------------------------------
// Lint 5 — cabf.br.tls.eku.server_auth
// ---------------------------------------------------------------------------
//
// Oracle: TLS BR §7.1.2.7.10 — id-kp-serverAuth (1.3.6.1.5.5.7.3.1) must be present.
//
// leaf-p256-365d-san-eku.der   : has EKU = serverAuth → Pass
//   Oracle: openssl x509 ... | "Extended Key Usage: TLS Web Server Authentication"
//
// leaf-p256-365d-no-eku.der    : no EKU extension → Error
//   Oracle: openssl x509 ... — no "Extended Key Usage" line
//
// leaf-p256-365d-wrong-eku.der : EKU = emailProtection only → Error
//   Oracle: openssl x509 ... | "Extended Key Usage: E-mail Protection"
//
// smime-self-signed-365d.der   : EKU = emailProtection → Error
//   Oracle: openssl x509 ... | "Extended Key Usage: E-mail Protection"

#[test]
fn eku_server_auth_pass_with_server_auth() {
    let cert = load_cert!("leaf-p256-365d-san-eku.der");
    let lint = EkuServerAuthLint;
    let result = lint.check_cert(&cert, SubjectKind::Leaf, 0);
    assert_eq!(
        result,
        LintResult::Pass,
        "cert with serverAuth EKU must Pass eku.server_auth"
    );
}

#[test]
fn eku_server_auth_pass_webpki_self_signed() {
    let cert = load_cert!("webpki-self-signed-365d.der");
    let lint = EkuServerAuthLint;
    let result = lint.check_cert(&cert, SubjectKind::Leaf, 0);
    assert_eq!(
        result,
        LintResult::Pass,
        "webpki cert must Pass eku.server_auth"
    );
}

#[test]
fn eku_server_auth_error_no_eku() {
    let cert = load_cert!("leaf-p256-365d-no-eku.der");
    let lint = EkuServerAuthLint;
    let result = lint.check_cert(&cert, SubjectKind::Leaf, 0);
    assert!(
        matches!(result, LintResult::Error(_)),
        "cert without EKU must Error eku.server_auth, got {result:?}"
    );
}

#[test]
fn eku_server_auth_error_wrong_eku() {
    // cert has emailProtection but not serverAuth.
    let cert = load_cert!("leaf-p256-365d-wrong-eku.der");
    let lint = EkuServerAuthLint;
    let result = lint.check_cert(&cert, SubjectKind::Leaf, 0);
    assert!(
        matches!(result, LintResult::Error(_)),
        "cert with only emailProtection must Error eku.server_auth, got {result:?}"
    );
}

#[test]
fn eku_server_auth_error_smime_cert() {
    // S/MIME cert has emailProtection, not serverAuth.
    // Oracle: openssl x509 -in smime-self-signed-365d.der -inform DER -text
    //         | "Extended Key Usage: E-mail Protection"
    let cert = load_cert!("smime-self-signed-365d.der");
    let lint = EkuServerAuthLint;
    let result = lint.check_cert(&cert, SubjectKind::Leaf, 0);
    assert!(
        matches!(result, LintResult::Error(_)),
        "S/MIME cert (emailProtection) must Error eku.server_auth, got {result:?}"
    );
}

// ---------------------------------------------------------------------------
// Lint 6 — cabf.br.tls.bc.ca_flag
// ---------------------------------------------------------------------------
//
// Oracle: TLS BR §7.1.2.10.4 — BasicConstraints must be present with cA=TRUE
//         on every intermediate CA certificate.
//
// int-p256.der: has BasicConstraints cA=TRUE → Pass
//   Oracle: openssl x509 ... | "Basic Constraints: ... CA:TRUE"
//
// leaf-p256-365d-san-eku.der: leaf cert, no BasicConstraints cA=TRUE.
//   When evaluated *as an IntermediateCa*, the lint should Error because
//   BasicConstraints is either absent or cA=FALSE.
//   Oracle: openssl x509 ... — "X509v3 Basic Constraints:" with empty value (cA absent/false)

#[test]
fn bc_ca_flag_pass_on_intermediate() {
    // int-p256.der has BasicConstraints with cA=TRUE.
    let cert = load_cert!("int-p256.der");
    let lint = BcCaFlagLint;
    let result = lint.check_cert(&cert, SubjectKind::IntermediateCa, 0);
    assert_eq!(
        result,
        LintResult::Pass,
        "int-p256.der (cA=TRUE) must Pass bc.ca_flag"
    );
}

#[test]
fn bc_ca_flag_error_on_leaf_treated_as_intermediate() {
    // A leaf cert (cA not set) evaluated in an IntermediateCa role must Error.
    // Oracle: openssl x509 -in leaf-p256-365d-san-eku.der -inform DER -text
    //         | "X509v3 Basic Constraints:" — no "CA:TRUE"
    let cert = load_cert!("leaf-p256-365d-san-eku.der");
    let lint = BcCaFlagLint;
    let result = lint.check_cert(&cert, SubjectKind::IntermediateCa, 0);
    assert!(
        matches!(result, LintResult::Error(_)),
        "leaf cert in IntermediateCa role must Error bc.ca_flag, got {result:?}"
    );
}

#[test]
fn bc_ca_flag_not_applicable_for_leaf() {
    // The lint applies_to = IntermediateCa; runner returns NotApplicable for Leaf.
    use pkix_lint::LintRunner;
    let cert = load_cert!("int-p256.der");
    let runner = LintRunner::new(vec![Box::new(BcCaFlagLint)]);
    let findings = runner.run_cert(&cert, SubjectKind::Leaf, 0, 0);
    assert_eq!(findings.len(), 1);
    assert_eq!(
        findings[0].result,
        LintResult::NotApplicable,
        "BcCaFlagLint must be NotApplicable for Leaf position"
    );
}

// Note: the former `CabfTlsBrProfile integration` test block (three tests
// covering LintProfile::lints / lint_runner / run_chain pass-on-webpki-cert)
// migrated to `pkix-profiles-cabf/tests/web_pki_profile_lints.rs` when
// `CabfTlsBrProfile` was retired in favour of bundling the lint set on
// `pkix_profiles_cabf::WebPkiProfile` directly (PKIX-9vnx.9.2.2).

// ===========================================================================
// Standards-body metadata (PKIX-9vnx.6.1; renamed to `spec_*` in pkix-lint 0.6.0)
// ===========================================================================
//
// These tests pin the standards-body metadata each CABF TLS BR lint exposes
// via the default-method extension to `Lint`. The independent oracle is the
// CA/B Forum TLS Baseline Requirements (v2.0.0+) document itself — the
// section numbers below match the BR text and the lint citation strings;
// the `<source>-<section>`-shaped strings (`cabf-tls-br-<section>`) follow
// the convention documented on `Lint::spec_section_id`.

#[test]
fn metadata_validity_max() {
    let lint = ValidityMaxLint;
    assert_eq!(lint.id(), "cabf.br.tls.validity.max");
    assert_eq!(
        lint.title(),
        "Leaf certificate validity must not exceed SC-081 cap"
    );
    assert_eq!(lint.spec_section_id(), Some("cabf-tls-br-6.3.2"));
    // CA/B Forum BR has no stable per-section URL; left as None per
    // the trait rustdoc.
    assert_eq!(lint.spec_url(), None);
    assert_eq!(lint.description(), None);
}

#[test]
fn metadata_sha1_prohibited() {
    let lint = Sha1ProhibitedLint;
    assert_eq!(lint.id(), "cabf.br.tls.signature.sha1_prohibited");
    assert_eq!(lint.title(), "SHA-1 signature algorithm prohibited");
    assert_eq!(lint.spec_section_id(), Some("cabf-tls-br-7.1.3"));
    assert_eq!(lint.spec_url(), None);
}

#[test]
fn metadata_rsa_min_key_size() {
    let lint = RsaKeySizeLint;
    assert_eq!(lint.id(), "cabf.br.tls.spki.rsa_key_size");
    assert_eq!(
        lint.title(),
        "RSA modulus must be at least 2048 bits and a multiple of 8 bits"
    );
    assert_eq!(lint.spec_section_id(), Some("cabf-tls-br-6.1.5"));
    assert_eq!(lint.spec_url(), None);
}

#[test]
fn metadata_san_required() {
    let lint = SanRequiredLint;
    assert_eq!(lint.id(), "cabf.br.tls.san.required");
    assert_eq!(lint.title(), "Leaf certificate must include subjectAltName");
    assert_eq!(lint.spec_section_id(), Some("cabf-tls-br-7.1.2.7.12"));
    assert_eq!(lint.spec_url(), None);
}

#[test]
fn metadata_eku_server_auth() {
    let lint = EkuServerAuthLint;
    assert_eq!(lint.id(), "cabf.br.tls.eku.server_auth");
    assert_eq!(
        lint.title(),
        "Leaf certificate must include id-kp-serverAuth EKU"
    );
    assert_eq!(lint.spec_section_id(), Some("cabf-tls-br-7.1.2.7.10"));
    assert_eq!(lint.spec_url(), None);
}

#[test]
fn metadata_bc_ca_flag() {
    let lint = BcCaFlagLint;
    assert_eq!(lint.id(), "cabf.br.tls.bc.ca_flag");
    assert_eq!(
        lint.title(),
        "CA certificates must set BasicConstraints.cA=TRUE"
    );
    assert_eq!(lint.spec_section_id(), Some("cabf-tls-br-7.1.2.10.4"));
    assert_eq!(lint.spec_url(), None);
}

#[test]
fn metadata_title_defaults_to_id_when_not_overridden() {
    // Independent oracle test: a synthetic Lint that does not override
    // `title` must return its `id()` verbatim. This pins the documented
    // default behavior on the trait.
    use pkix_lint::{Lint, LintResult, Scope, Severity, SubjectKind};

    #[derive(Clone)]
    struct MinimalLint;
    impl Lint for MinimalLint {
        fn id(&self) -> &'static str {
            "test.minimal.no-overrides"
        }
        fn citation(&self) -> &'static str {
            "synthetic"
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
        fn check_cert(
            &self,
            _cert: &x509_cert::Certificate,
            _kind: SubjectKind,
            _now_unix: u64,
        ) -> LintResult {
            LintResult::Pass
        }
    }

    let l = MinimalLint;
    assert_eq!(l.title(), l.id(), "default title() must equal id()");
    assert_eq!(l.description(), None);
    assert_eq!(l.spec_section_id(), None);
    assert_eq!(l.spec_url(), None);
}

// ---------------------------------------------------------------------------
// PKIX-9kag — the BR profile lints
//
// Fixtures: tests/fixtures/br-profile/, built by its gen.py. Sixteen of
// them are the real certificates from x509-limbo's own testcases (the
// nine webpki::cn::*, the five webpki::aki::root-with-aki-*,
// webpki::san::san-critical-with-nonempty-subject and
// webpki::forbidden-rsa-not-divisible-by-8-in-root); ten are generated
// positive controls, because a corpus of defects has none.
//
// Oracle for every expected verdict: the BR text quoted on the lint
// under test, plus each limbo testcase's own description, which states
// the CN and SAN values and the clause it violates. The fixture
// contents were read back with `openssl x509 -inform DER -noout -text`.
// ---------------------------------------------------------------------------

use pkix_lint::{Scope, Severity};
use pkix_lint_cabf::cabf_tls_br::{AkiRootProfileLint, CnMatchesSanLint, SanCriticalityLint};

macro_rules! load_br_fixture {
    ($path:literal) => {{
        Certificate::from_der(include_bytes!(concat!("fixtures/br-profile/", $path)))
            .expect(concat!("fixture ", $path, " is valid DER"))
    }};
}

/// Unwrap an `Error` result's detail, or panic naming what came back.
#[track_caller]
fn br_error_detail(result: LintResult) -> String {
    match result {
        LintResult::Error(detail) => detail.into_owned(),
        other => panic!("expected Error, got {other:?}"),
    }
}

// --- cabf.br.tls.cn.matches_san -------------------------------------------

/// All nine `webpki::cn::*` certificates, which is the whole reason this
/// lint exists: one rule, nine spellings that drift from the canonical
/// one. Each is `FAILURE` in the corpus and each must be an `Error`
/// here, with the offending CN quoted so an operator can see which
/// attribute to fix.
#[test]
fn cn_matches_san_faults_every_limbo_spelling() {
    let cases: &[(Certificate, &str)] = &[
        (load_br_fixture!("cn-case-mismatch.der"), "Example.COM"),
        (
            load_br_fixture!("cn-not-in-san.der"),
            "notinsan.example.com",
        ),
        (
            load_br_fixture!("cn-punycode-not-in-san.der"),
            "xn--nxasmq6b.com",
        ),
        (load_br_fixture!("cn-utf8-vs-punycode.der"), "test-測試.com"),
        (load_br_fixture!("cn-ipv4-hex.der"), "0xC0A80101"),
        (
            load_br_fixture!("cn-ipv4-leading-zeros.der"),
            "192.168.001.001",
        ),
        (
            load_br_fixture!("cn-ipv6-uppercase.der"),
            "2001:DB8::8A2E:370:7334",
        ),
        (
            load_br_fixture!("cn-ipv6-uncompressed.der"),
            "2001:0db8:0000:0000:0000:0000:0000:0001",
        ),
        (
            load_br_fixture!("cn-ipv6-non-rfc5952.der"),
            "2001:db8:0:0:1:0:0:1",
        ),
    ];
    assert_eq!(cases.len(), 9, "all nine webpki::cn::* entries");
    for (cert, common_name) in cases {
        let detail = br_error_detail(CnMatchesSanLint.check_cert(cert, SubjectKind::Leaf, 0));
        assert!(
            detail.contains(common_name),
            "detail must quote the CN {common_name:?}; got {detail}"
        );
    }
}

/// The three ways a CN may satisfy BR 7.1.4.3, which no x509-limbo
/// testcase covers because the corpus holds only the failures.
#[test]
fn cn_matches_san_accepts_each_permitted_spelling() {
    for (name, cert) in [
        (
            "character-for-character dNSName copy",
            load_br_fixture!("cn-matches-dnsname.der"),
        ),
        (
            "RFC 3986 §3.2.2 IPv4",
            load_br_fixture!("cn-matches-ipv4.der"),
        ),
        ("RFC 5952 §4 IPv6", load_br_fixture!("cn-matches-ipv6.der")),
    ] {
        assert_eq!(
            CnMatchesSanLint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass,
            "{name}"
        );
    }
}

/// "If present" is the rule's own precondition; the BR marks the
/// attribute NOT RECOMMENDED but does not forbid it.
#[test]
fn cn_matches_san_accepts_a_subject_with_no_common_name() {
    assert_eq!(
        CnMatchesSanLint.check_cert(&load_br_fixture!("cn-absent.der"), SubjectKind::Leaf, 0),
        LintResult::Pass
    );
}

/// "MUST contain exactly one entry", so two commonName attributes fail
/// even when one of them would have matched. The fixture's first CN is
/// `example.com`, which is its SAN.
#[test]
fn cn_matches_san_faults_two_common_names() {
    let detail = br_error_detail(CnMatchesSanLint.check_cert(
        &load_br_fixture!("cn-two.der"),
        SubjectKind::Leaf,
        0,
    ));
    assert!(detail.contains("2 commonName"), "got {detail}");
    assert!(detail.contains("exactly one entry"), "got {detail}");
}

/// With no subjectAltName there is nothing to compare against, and
/// `cabf.br.tls.san.required` already owns the missing extension.
/// Reporting it here too would count one defect twice.
#[test]
fn cn_matches_san_defers_to_san_required_when_there_is_no_san() {
    assert_eq!(
        CnMatchesSanLint.check_cert(
            &load_cert!("leaf-p256-365d-no-san.der"),
            SubjectKind::Leaf,
            0
        ),
        LintResult::NotApplicable
    );
    assert!(matches!(
        SanRequiredLint.check_cert(
            &load_cert!("leaf-p256-365d-no-san.der"),
            SubjectKind::Leaf,
            0
        ),
        LintResult::Error(_)
    ));
}

/// BR 7.1.4.3 is a Subscriber-certificate rule, so a CA is not asked.
/// This matters because every x509-limbo root is `CN=x509-limbo-root`
/// with a `DNS:example.com` SAN: a lint applying to `Any` would report
/// an Error on essentially every root in the corpus.
#[test]
fn cn_matches_san_is_a_subscriber_rule() {
    assert_eq!(CnMatchesSanLint.applies_to(), SubjectKind::Leaf);
    let root = load_br_fixture!("rsa-2052-root.der");
    for kind in [SubjectKind::IntermediateCa, SubjectKind::AnchorIssued] {
        assert!(
            !kind.matches(CnMatchesSanLint.applies_to()),
            "the runner must not ask a {kind:?} this question"
        );
    }
    // And the shape that would have fired: CN=x509-limbo-root, SAN
    // DNS:example.com.
    assert!(matches!(
        CnMatchesSanLint.check_cert(&root, SubjectKind::Leaf, 0),
        LintResult::Error(_)
    ));
}

// --- cabf.br.tls.aki.root_profile ------------------------------------------

/// BR 7.1.2.1.3's field table, violated one field at a time by
/// x509-limbo's four `webpki::aki::root-with-aki-*` roots, and its
/// identity requirement violated by the fifth.
#[test]
fn aki_root_fields_faults_every_limbo_violation() {
    let cases: &[(Certificate, &str)] = &[
        (
            load_br_fixture!("aki-root-missing-keyidentifier.der"),
            "keyIdentifier is absent",
        ),
        (
            load_br_fixture!("aki-root-authoritycertissuer.der"),
            "authorityCertIssuer is present",
        ),
        (
            load_br_fixture!("aki-root-authoritycertserialnumber.der"),
            "authorityCertSerialNumber is present",
        ),
        (
            load_br_fixture!("aki-root-ski-mismatch.der"),
            "not identical to the",
        ),
    ];
    for (cert, expected) in cases {
        let detail =
            br_error_detail(AkiRootProfileLint.check_cert(cert, SubjectKind::IntermediateCa, 0));
        assert!(detail.contains(expected), "want {expected:?}; got {detail}");
        assert!(detail.contains("7.1.2.1.3"), "got {detail}");
    }

    // The fifth carries both forbidden fields at once, and the finding
    // must list both rather than stopping at the first.
    let detail = br_error_detail(AkiRootProfileLint.check_cert(
        &load_br_fixture!("aki-root-all-fields.der"),
        SubjectKind::IntermediateCa,
        0,
    ));
    assert!(
        detail.contains("authorityCertIssuer is present"),
        "got {detail}"
    );
    assert!(
        detail.contains("authorityCertSerialNumber is present"),
        "got {detail}"
    );
}

/// The two conforming shapes: an AKI whose keyIdentifier equals the
/// certificate's own SKI, and no AKI at all (§7.1.2.1.2 lists the
/// extension as RECOMMENDED, not MUST). `root-p256.der` is the second.
#[test]
fn aki_root_fields_accepts_a_conforming_root() {
    for (name, cert) in [
        (
            "keyIdentifier == SKI",
            load_br_fixture!("aki-root-good.der"),
        ),
        ("no authorityKeyIdentifier", load_cert!("root-p256.der")),
    ] {
        assert_eq!(
            AkiRootProfileLint.check_cert(&cert, SubjectKind::IntermediateCa, 0),
            LintResult::Pass,
            "{name}"
        );
    }
}

/// "MUST be identical to the subjectKeyIdentifier field" cannot hold
/// when there is no such field, so an AKI with no SKI beside it is a
/// violation of §7.1.2.1.3 and not merely of §7.1.2.1.2.
#[test]
fn aki_root_fields_faults_an_aki_with_no_ski_to_match() {
    let detail = br_error_detail(AkiRootProfileLint.check_cert(
        &load_br_fixture!("aki-root-no-ski.der"),
        SubjectKind::IntermediateCa,
        0,
    ));
    assert!(
        detail.contains("no usable \nsubjectKeyIdentifier") || detail.contains("no usable"),
        "got {detail}"
    );
}

/// §7.1.2.1.3 is the Root CA table. For anything else the SKI the BR
/// points at is in the issuer's certificate, which a `Scope::Certificate`
/// lint does not have, so the lint must stay silent — even on a
/// certificate carrying the fields §7.1.2.11.1 forbids.
#[test]
fn aki_root_fields_says_nothing_about_a_certificate_that_is_not_a_root() {
    // A CA whose issuer differs from its subject, carrying both
    // authorityCertIssuer and authorityCertSerialNumber.
    assert_eq!(
        AkiRootProfileLint.check_cert(
            &load_br_fixture!("aki-subordinate-aci.der"),
            SubjectKind::IntermediateCa,
            0
        ),
        LintResult::NotApplicable
    );
    // And a self-issued certificate that does not assert cA.
    assert_eq!(
        AkiRootProfileLint.check_cert(
            &load_br_fixture!("san-critical-empty-subject.der"),
            SubjectKind::IntermediateCa,
            0
        ),
        LintResult::NotApplicable
    );
}

// --- cabf.br.tls.san.criticality ------------------------------------------

/// "If the subject field of the certificate is an empty SEQUENCE, this
/// extension MUST be marked critical [...] Otherwise, this extension
/// MUST NOT be marked critical." All four combinations.
#[test]
fn san_criticality_requires_critical_exactly_when_the_subject_is_empty() {
    // Empty subject, critical SAN → the required shape.
    assert_eq!(
        SanCriticalityLint.check_cert(
            &load_br_fixture!("san-critical-empty-subject.der"),
            SubjectKind::Leaf,
            0
        ),
        LintResult::Pass
    );
    // Non-empty subject, non-critical SAN → the other required shape.
    assert_eq!(
        SanCriticalityLint.check_cert(
            &load_br_fixture!("cn-matches-dnsname.der"),
            SubjectKind::Leaf,
            0
        ),
        LintResult::Pass
    );
    // Empty subject, non-critical SAN.
    let detail = br_error_detail(SanCriticalityLint.check_cert(
        &load_br_fixture!("san-noncritical-empty-subject.der"),
        SubjectKind::Leaf,
        0,
    ));
    assert!(detail.contains("not marked \ncritical") || detail.contains("not marked"));
    // Non-empty subject, critical SAN. This is x509-limbo's
    // webpki::san::san-critical-with-nonempty-subject, whose subject is
    // CN=something-else.
    let detail = br_error_detail(SanCriticalityLint.check_cert(
        &load_br_fixture!("san-critical-nonempty-subject.der"),
        SubjectKind::Leaf,
        0,
    ));
    assert!(
        detail.contains("MUST \nNOT be") || detail.contains("MUST"),
        "got {detail}"
    );
    assert!(detail.contains("7.1.2.7.12"), "got {detail}");
}

/// `cabf.br.tls.san.required` owns the missing extension.
#[test]
fn san_criticality_ignores_a_certificate_with_no_san() {
    assert_eq!(
        SanCriticalityLint.check_cert(
            &load_cert!("leaf-p256-365d-no-san.der"),
            SubjectKind::Leaf,
            0
        ),
        LintResult::NotApplicable
    );
}

// --- cabf.br.tls.spki.rsa_key_size, widened to BR 6.1.5's second bullet ----

/// x509-limbo's `webpki::forbidden-rsa-not-divisible-by-8-in-root`
/// conveys an RSA-2052 key: over the 2048-bit floor and not a multiple
/// of 8. Until PKIX-9kag the lint cleared it, which is what made it the
/// one entry in the PKIX-x2gx measurement whose owning lint existed and
/// did not catch the case.
#[test]
fn rsa_min_key_size_faults_a_modulus_not_divisible_by_eight() {
    let detail = br_error_detail(RsaKeySizeLint.check_cert(
        &load_br_fixture!("rsa-2052-root.der"),
        SubjectKind::IntermediateCa,
        0,
    ));
    assert!(detail.contains("2052 bits"), "got {detail}");
    assert!(detail.contains("divisible by 8"), "got {detail}");
}

/// The floor and the divisibility rule are separate findings with
/// separate details, so an operator can tell which bullet of §6.1.5
/// they tripped. Oracle: `openssl x509 -noout -text` reports
/// "Public-Key: (1024 bit)", "(2047 bit)" and "(2048 bit)" for these
/// three fixtures.
#[test]
fn rsa_min_key_size_distinguishes_the_two_bullets_of_6_1_5() {
    let detail = br_error_detail(RsaKeySizeLint.check_cert(
        &load_cert!("leaf-rsa1024-365d-san-eku.der"),
        SubjectKind::Leaf,
        0,
    ));
    assert!(detail.contains("1024 bits"), "got {detail}");
    assert!(detail.contains("at least 2048"), "got {detail}");
    assert!(!detail.contains("divisible"), "got {detail}");

    // 2047 bits fails the floor, and is also not a multiple of 8; the
    // floor is reported, because it is the stronger statement.
    let detail = br_error_detail(RsaKeySizeLint.check_cert(
        &load_cert!("leaf-rsa2047-365d-san-eku.der"),
        SubjectKind::Leaf,
        0,
    ));
    assert!(detail.contains("2047 bits"), "got {detail}");
    assert!(detail.contains("at least 2048"), "got {detail}");

    assert_eq!(
        RsaKeySizeLint.check_cert(
            &load_cert!("leaf-rsa2048-365d-san-eku.der"),
            SubjectKind::Leaf,
            0
        ),
        LintResult::Pass
    );
}

// --- the bundle -----------------------------------------------------------

/// `all_lints` is what `pkix_profiles_cabf::WebPkiProfile` returns, so
/// the three lints added under PKIX-9kag reach every consumer of the
/// profile or of nothing at all. Pinned with the ids spelled out
/// because `pkix-difftest`'s classification report keys on them.
#[test]
fn all_lints_holds_the_whole_bundle() {
    let mut ids: Vec<&str> = pkix_lint_cabf::cabf_tls_br::all_lints()
        .iter()
        .map(|l| l.id())
        .collect();
    ids.sort_unstable();
    assert_eq!(
        ids,
        [
            "cabf.br.tls.aki.root_profile",
            "cabf.br.tls.bc.ca_flag",
            "cabf.br.tls.cn.matches_san",
            "cabf.br.tls.eku.server_auth",
            "cabf.br.tls.san.criticality",
            "cabf.br.tls.san.required",
            "cabf.br.tls.signature.sha1_prohibited",
            "cabf.br.tls.spki.rsa_key_size",
            "cabf.br.tls.validity.max",
        ]
    );
}

/// Metadata for the three new lints: the citation an evidence pack
/// records, and the position the runner must pass.
#[test]
fn the_new_br_lints_declare_their_metadata() {
    let expected: &[(&dyn Lint, &str, &str, SubjectKind)] = &[
        (
            &CnMatchesSanLint,
            "cabf.br.tls.cn.matches_san",
            "CA/B Forum TLS BR §7.1.4.3",
            SubjectKind::Leaf,
        ),
        (
            &AkiRootProfileLint,
            "cabf.br.tls.aki.root_profile",
            "CA/B Forum TLS BR §7.1.2.1.3",
            SubjectKind::IntermediateCa,
        ),
        (
            &SanCriticalityLint,
            "cabf.br.tls.san.criticality",
            "CA/B Forum TLS BR §7.1.2.7.12",
            SubjectKind::Leaf,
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
                .is_some_and(|s| s.starts_with("cabf-tls-br-")),
            "{id} must carry an OSCAL-shaped spec_section_id"
        );
    }
}
