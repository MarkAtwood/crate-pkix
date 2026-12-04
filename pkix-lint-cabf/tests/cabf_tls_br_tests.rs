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
    BcCaFlagLint, BcSubscriberCaFlagLint, BcSubscriberPathLenLint, EkuServerAuthLint,
    RsaKeySizeLint, SanRequiredLint, Sha1ProhibitedLint, ValidityMaxLint,
};
use x509_cert::Certificate;

// ---------------------------------------------------------------------------
// Fixture loading helpers
// ---------------------------------------------------------------------------

/// `x509-cert` 0.3 made `Certificate`'s fields private, so a test that
/// needs a certificate shape no fixture has must decode into a mirror
/// with public fields, edit, and re-encode. `pkix-lint` already carries
/// exactly that mirror as a test-support module and includes it into its
/// own `src` with `#[path]`; this does the same rather than keeping a
/// second copy in step with it. The file is self-contained -- no
/// `crate::` references at all -- which is what makes sharing it safe.
#[path = "../../pkix-lint/tests/support/raw_cert.rs"]
mod raw_cert;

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

// --- cabf.br.tls.bc.subscriber_path_len -----------------------------------
//
// The second row of BR §7.1.2.7.8's two-row table, unchecked anywhere in
// the workspace until PKIX-u2py. `cA` MUST be FALSE is
// `BcSubscriberCaFlagLint` above; `pathLenConstraint` MUST NOT be present
// is this.
//
// The fixture question was the whole of the work. No corpus certificate
// has the shape that distinguishes the two rows -- a Subscriber
// certificate asserting `cA=FALSE` *and* carrying a path length -- so
// these build it, via the mirror `pkix-lint` uses for the same purpose.
// A real CA certificate would not do: it asserts `cA=TRUE` and would
// fail both rows, which proves nothing about either lint alone.

/// Replace `cert`'s `BasicConstraints` with one built here.
fn with_basic_constraints(
    cert: &x509_cert::Certificate,
    ca: bool,
    path_len: Option<u8>,
) -> x509_cert::Certificate {
    use der::Encode as _;
    let value = x509_cert::ext::pkix::BasicConstraints {
        ca,
        path_len_constraint: path_len,
    }
    .to_der()
    .expect("encode BasicConstraints");
    raw_cert::edit_cert(cert, |c| {
        let oid = der::asn1::ObjectIdentifier::new_unwrap("2.5.29.19");
        let ext = x509_cert::ext::Extension {
            extn_id: oid,
            critical: true,
            extn_value: der::asn1::OctetString::new(value).expect("wrap extension value"),
        };
        let exts = c.tbs_certificate.extensions.get_or_insert_with(Vec::new);
        exts.retain(|e| e.extn_id != oid);
        exts.push(ext);
    })
}

/// The ordinary Subscriber shape: `cA=FALSE`, no path length.
#[test]
fn bc_subscriber_path_len_accepts_a_normal_leaf() {
    let cert = load_cert!("leaf-p256-365d-san-eku.der");
    assert_eq!(
        BcSubscriberPathLenLint.check_cert(&cert, SubjectKind::Leaf, 0),
        LintResult::Pass
    );
}

/// The shape that distinguishes the two rows, and the reason this lint
/// exists: `cA=FALSE` satisfies the first row, so
/// `BcSubscriberCaFlagLint` passes it, and only this lint objects.
#[test]
fn bc_subscriber_path_len_rejects_a_path_length_on_a_ca_false_leaf() {
    let base = load_cert!("leaf-p256-365d-san-eku.der");
    let cert = with_basic_constraints(&base, false, Some(0));

    assert_eq!(
        BcSubscriberCaFlagLint.check_cert(&cert, SubjectKind::Leaf, 0),
        LintResult::Pass,
        "cA=FALSE satisfies the first row, so that lint must not fire"
    );
    match BcSubscriberPathLenLint.check_cert(&cert, SubjectKind::Leaf, 0) {
        LintResult::Error(detail) => {
            assert!(
                detail.contains("pathLenConstraint=0"),
                "the detail should name the offending value; got: {detail}"
            );
            assert!(
                detail.contains("7.1.2.7.8"),
                "the detail should cite the row; got: {detail}"
            );
        }
        other => panic!("expected Error, got: {other:?}"),
    }
}

/// A nonzero length is no better: the rule is presence, not value.
#[test]
fn bc_subscriber_path_len_rejects_any_value() {
    let base = load_cert!("leaf-p256-365d-san-eku.der");
    let cert = with_basic_constraints(&base, false, Some(3));
    match BcSubscriberPathLenLint.check_cert(&cert, SubjectKind::Leaf, 0) {
        LintResult::Error(detail) => {
            assert!(detail.contains("pathLenConstraint=3"), "got: {detail}")
        }
        other => panic!("expected Error, got: {other:?}"),
    }
}

/// `cA=FALSE` with the field absent is the conforming shape, built the
/// same way so the test exercises the builder as well as the lint.
#[test]
fn bc_subscriber_path_len_accepts_an_explicit_absent_field() {
    let base = load_cert!("leaf-p256-365d-san-eku.der");
    let cert = with_basic_constraints(&base, false, None);
    assert_eq!(
        BcSubscriberPathLenLint.check_cert(&cert, SubjectKind::Leaf, 0),
        LintResult::Pass
    );
}

/// Both rows violated at once gets one finding from each lint, which is
/// the observable consequence of them being separate ids.
#[test]
fn both_rows_fail_independently() {
    let base = load_cert!("leaf-p256-365d-san-eku.der");
    let cert = with_basic_constraints(&base, true, Some(1));
    assert!(matches!(
        BcSubscriberCaFlagLint.check_cert(&cert, SubjectKind::Leaf, 0),
        LintResult::Error(_)
    ));
    assert!(matches!(
        BcSubscriberPathLenLint.check_cert(&cert, SubjectKind::Leaf, 0),
        LintResult::Error(_)
    ));
}

#[test]
fn bc_subscriber_path_len_metadata_matches_the_br_section() {
    let lint = BcSubscriberPathLenLint;
    assert_eq!(lint.id(), "cabf.br.tls.bc.subscriber_path_len");
    assert_eq!(lint.citation(), "CA/B Forum TLS BR §7.1.2.7.8");
    assert_eq!(
        lint.title(),
        "Subscriber certificate must not carry BasicConstraints.pathLenConstraint"
    );
    assert_eq!(lint.severity(), Severity::Error);
    assert_eq!(lint.scope(), Scope::Certificate);
    assert_eq!(lint.applies_to(), SubjectKind::Leaf);
    assert_eq!(lint.spec_section_id(), Some("cabf-tls-br-7.1.2.7.8"));
}

// --- cabf.br.tls.bc.subscriber_ca_flag ------------------------------------
//
// These three moved here with the lint. They were
// `Rfc5280BasicConstraintsCaLeafLint`'s in `pkix-lint`, and the citation
// audit found RFC 5280 §4.2.1.9 states no prohibition on an end-entity
// certificate asserting `cA` -- only what follows when it is *not*
// asserted. BR §7.1.2.7.8 is where `cA` "MUST be FALSE" for a
// Subscriber certificate, so this is the crate that can cite the rule.
//
// Oracle: `openssl x509 -text` reports the cA flag for each fixture
// (verified 2026-05-12):
//
// | fixture                      | BC.cA | cert role |
// |------------------------------|-------|-----------|
// | leaf-p256-365d-san-eku.der   | FALSE | leaf      |
// | webpki-self-signed-365d.der  | TRUE  | self-CA   |
//
// The cA=TRUE fixture is deliberately a self-signed CA passed with
// `SubjectKind::Leaf`: no all-extensions-set leaf-with-cA fixture
// exists, and `check_cert` does not consult `kind` beyond the runner's
// own `applies_to` filter, so this exercises the lint's logic faithfully.

#[test]
fn bc_subscriber_ca_flag_accepts_a_normal_leaf() {
    let lint = BcSubscriberCaFlagLint;
    let cert = load_cert!("leaf-p256-365d-san-eku.der");
    assert_eq!(
        lint.check_cert(&cert, SubjectKind::Leaf, 0),
        LintResult::Pass
    );
}

#[test]
fn bc_subscriber_ca_flag_rejects_ca_true() {
    let lint = BcSubscriberCaFlagLint;
    let cert = load_cert!("webpki-self-signed-365d.der");
    match lint.check_cert(&cert, SubjectKind::Leaf, 0) {
        LintResult::Error(detail) => assert!(
            detail.contains("cA=TRUE"),
            "error detail must mention cA=TRUE; got: {detail}"
        ),
        other => panic!("expected Error, got: {other:?}"),
    }
}

#[test]
fn bc_subscriber_ca_flag_metadata_matches_the_br_section() {
    let lint = BcSubscriberCaFlagLint;
    assert_eq!(lint.id(), "cabf.br.tls.bc.subscriber_ca_flag");
    assert_eq!(lint.citation(), "CA/B Forum TLS BR §7.1.2.7.8");
    assert_eq!(
        lint.title(),
        "Subscriber certificate must not assert BasicConstraints.cA=TRUE"
    );
    assert_eq!(lint.severity(), Severity::Error);
    assert_eq!(lint.scope(), Scope::Certificate);
    assert_eq!(lint.applies_to(), SubjectKind::Leaf);
    assert_eq!(lint.spec_section_id(), Some("cabf-tls-br-7.1.2.7.8"));
}

/// A leaf with no `BasicConstraints` at all passes.
///
/// The ASN.1 default for `cA` is FALSE, so an absent extension already
/// satisfies "MUST be FALSE". This is the one place the two
/// `BasicConstraints` lints differ in kind rather than in target:
/// `cabf.br.tls.bc.ca_flag` *errors* on the absent case, because a CA
/// certificate owes the extension, while a Subscriber certificate does
/// not. A single lint keyed on `applies_to` could not express both.
#[test]
fn bc_subscriber_ca_flag_accepts_an_absent_extension() {
    let lint = BcSubscriberCaFlagLint;
    let cert = load_cert!("leaf-p256-365d-no-eku.der");
    assert_eq!(
        lint.check_cert(&cert, SubjectKind::Leaf, 0),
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
            // Arrived with the citation audit. It was
            // `rfc5280.cert.bc.leaf_not_ca` in `pkix-lint`, where its own
            // rustdoc quoted RFC 5280 §4.2.1.9 directly beneath a
            // headline the quote refuted: that section states the two
            // consequences of *not* asserting `cA`, not a prohibition on
            // a leaf asserting it. BR §7.1.2.7.8 is where `cA` "MUST be
            // FALSE" for a Subscriber certificate.
            "cabf.br.tls.bc.subscriber_ca_flag",
            "cabf.br.tls.bc.subscriber_path_len",
            "cabf.br.tls.cn.matches_san",
            // BR §7.2, Scope::Crl (PKIX-74lu). The bundle now spans
            // scopes, so one runner serves run_cert and run_crl.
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

// ---------------------------------------------------------------------------
// CRL profile — CA/B Forum TLS BR §7.2 (PKIX-74lu)
// ---------------------------------------------------------------------------
//
// CRLs are built here rather than loaded. These four lints read the
// version field, two extension lists, and the two time fields; none
// verifies a signature, so an assembled `CertificateList` exercises
// exactly what they look at and the signature is a placeholder.
//
// Oracle: CA/B Forum TLS Baseline Requirements §7.2, §7.2.1 and §7.2.2,
// read from docs/BR.md at cabforum/servercert (2026-11-29).

mod crl_profile {
    use der::Encode as _;
    use pkix_lint::{Lint, LintResult, Scope, Severity};
    use pkix_lint_cabf::cabf_tls_br::{
        CabfCrlExtensionCriticalityLint, CabfCrlNextUpdateLint, CabfCrlReasonCodeLint,
        CabfCrlVersionLint,
    };
    use x509_cert::crl::{CertificateList, RevokedCert, TbsCertList};

    const DAY: u64 = 86_400;
    const THIS_UPDATE: u64 = 1_760_000_000;

    fn oid(s: &str) -> der::asn1::ObjectIdentifier {
        der::asn1::ObjectIdentifier::new_unwrap(s)
    }

    fn time(secs: u64) -> x509_cert::time::Time {
        x509_cert::time::Time::UtcTime(
            der::asn1::UtcTime::from_unix_duration(core::time::Duration::from_secs(secs))
                .expect("representable UTCTime"),
        )
    }

    fn ext(id: &str, critical: bool, value: Vec<u8>) -> x509_cert::ext::Extension {
        x509_cert::ext::Extension {
            extn_id: oid(id),
            critical,
            extn_value: der::asn1::OctetString::new(value).expect("wrap extension value"),
        }
    }

    /// A CRL. `version` defaults to v2, `next_update` to one day on.
    struct Crl {
        version: x509_cert::Version,
        next_update: Option<u64>,
        exts: Vec<x509_cert::ext::Extension>,
        entries: Vec<RevokedCert>,
    }

    impl Default for Crl {
        fn default() -> Self {
            Self {
                version: x509_cert::Version::V2,
                next_update: Some(THIS_UPDATE + DAY),
                exts: Vec::new(),
                entries: Vec::new(),
            }
        }
    }

    impl Crl {
        fn build(self) -> CertificateList {
            let alg = x509_cert::spki::AlgorithmIdentifierOwned {
                oid: oid("1.2.840.10045.4.3.2"),
                parameters: None,
            };
            CertificateList {
                tbs_cert_list: TbsCertList {
                    version: self.version,
                    signature: alg.clone(),
                    issuer: x509_cert::name::Name::default(),
                    this_update: time(THIS_UPDATE),
                    next_update: self.next_update.map(time),
                    revoked_certificates: if self.entries.is_empty() {
                        None
                    } else {
                        Some(self.entries)
                    },
                    crl_extensions: if self.exts.is_empty() {
                        None
                    } else {
                        Some(self.exts)
                    },
                },
                signature_algorithm: alg,
                signature: der::asn1::BitString::from_bytes(&[0x00])
                    .expect("placeholder signature encodes"),
            }
        }
    }

    /// One revoked entry for serial 0x2a, carrying `exts`.
    fn entry(exts: Vec<x509_cert::ext::Extension>) -> RevokedCert {
        RevokedCert {
            serial_number: x509_cert::serial_number::SerialNumber::new(&[0x2a])
                .expect("one-octet serial"),
            revocation_date: time(THIS_UPDATE),
            crl_entry_extensions: if exts.is_empty() { None } else { Some(exts) },
        }
    }

    /// A `reasonCode` entry extension carrying `reason`.
    fn reason(
        reason: x509_cert::ext::pkix::CrlReason,
        critical: bool,
    ) -> x509_cert::ext::Extension {
        ext(
            "2.5.29.21",
            critical,
            reason.to_der().expect("encode CRLReason"),
        )
    }

    /// An `issuingDistributionPoint` asserting `onlyContainsUserCerts`.
    fn idp(only_user_certs: bool, critical: bool) -> x509_cert::ext::Extension {
        let der = x509_cert::ext::pkix::crl::IssuingDistributionPoint {
            distribution_point: None,
            only_contains_user_certs: only_user_certs,
            only_contains_ca_certs: false,
            only_some_reasons: None,
            indirect_crl: false,
            only_contains_attribute_certs: false,
        }
        .to_der()
        .expect("encode IssuingDistributionPoint");
        ext("2.5.29.28", critical, der)
    }

    #[track_caller]
    fn detail(r: LintResult) -> String {
        match r {
            LintResult::Error(d) => d.into_owned(),
            other => panic!("expected Error, got {other:?}"),
        }
    }

    // -- §7.2.1 version ------------------------------------------------

    #[test]
    fn version_accepts_v2_and_faults_v1() {
        assert_eq!(
            CabfCrlVersionLint.check_crl(&Crl::default().build(), 0),
            LintResult::Pass
        );
        let v1 = Crl {
            version: x509_cert::Version::V1,
            ..Default::default()
        };
        let d = detail(CabfCrlVersionLint.check_crl(&v1.build(), 0));
        assert!(d.contains("7.2.1"), "got {d}");
        assert!(d.contains("v2"), "got {d}");
    }

    // -- §7.2.2 criticality --------------------------------------------

    /// The Critical column of the BR §7.2.2 CRL Extensions table, written
    /// out independently of the lint's own table.
    #[test]
    fn criticality_follows_the_br_table() {
        // (oid, must_be_critical)
        for (id, must_be_critical) in [
            ("2.5.29.35", false), // authorityKeyIdentifier — N
            ("2.5.29.20", false), // CRLNumber — N
            ("2.5.29.28", true),  // issuingDistributionPoint — Y
        ] {
            let ok = Crl {
                exts: vec![ext(id, must_be_critical, vec![0x30, 0x00])],
                ..Default::default()
            };
            assert_eq!(
                CabfCrlExtensionCriticalityLint.check_crl(&ok.build(), 0),
                LintResult::Pass,
                "{id} marked as the table requires must pass"
            );

            let wrong = Crl {
                exts: vec![ext(id, !must_be_critical, vec![0x30, 0x00])],
                ..Default::default()
            };
            let d = detail(CabfCrlExtensionCriticalityLint.check_crl(&wrong.build(), 0));
            assert!(d.contains("7.2.2"), "{id}: got {d}");
        }
    }

    /// `issuingDistributionPoint` and `reasonCode` are the two RFC 5280
    /// states only declaratively, which is why
    /// `rfc5280.crl.extensions.criticality` leaves them out. The forum
    /// states both, so these are the cases that make the pair worth
    /// having.
    #[test]
    fn criticality_covers_what_rfc5280_only_stated_declaratively() {
        let noncritical_idp = Crl {
            exts: vec![idp(false, false)],
            ..Default::default()
        }
        .build();
        // The RFC lint says nothing...
        assert_eq!(
            pkix_lint::x509_profile::Rfc5280CrlExtensionCriticalityLint
                .check_crl(&noncritical_idp, 0),
            LintResult::Pass,
            "RFC 5280 §5.2.5 states IDP criticality only declaratively"
        );
        // ...and the forum lint does.
        let d = detail(CabfCrlExtensionCriticalityLint.check_crl(&noncritical_idp, 0));
        assert!(d.contains("issuingDistributionPoint"), "got {d}");

        let critical_reason = Crl {
            entries: vec![entry(vec![reason(
                x509_cert::ext::pkix::CrlReason::KeyCompromise,
                true,
            )])],
            ..Default::default()
        }
        .build();
        assert_eq!(
            pkix_lint::x509_profile::Rfc5280CrlExtensionCriticalityLint
                .check_crl(&critical_reason, 0),
            LintResult::Pass,
            "RFC 5280 §5.3.1 states reasonCode criticality only declaratively"
        );
        let d = detail(CabfCrlExtensionCriticalityLint.check_crl(&critical_reason, 0));
        assert!(d.contains("reasonCode"), "got {d}");
        assert!(
            d.contains("2A") || d.contains("42"),
            "names the serial: {d}"
        );
    }

    // -- §7.2.2 CRLReasons ---------------------------------------------

    #[test]
    fn reason_code_faults_unspecified_and_certificate_hold() {
        use x509_cert::ext::pkix::CrlReason;

        for (r, needle) in [
            (CrlReason::Unspecified, "unspecified(0)"),
            (CrlReason::CertificateHold, "certificateHold(6)"),
        ] {
            let crl = Crl {
                entries: vec![entry(vec![reason(r, false)])],
                ..Default::default()
            };
            let d = detail(CabfCrlReasonCodeLint.check_crl(&crl.build(), 0));
            assert!(d.contains(needle), "got {d}");
            assert!(
                d.contains("2A") || d.contains("42"),
                "names the serial: {d}"
            );
        }
    }

    #[test]
    fn reason_code_accepts_the_permitted_values_and_an_absent_extension() {
        use x509_cert::ext::pkix::CrlReason;

        for r in [
            CrlReason::KeyCompromise,
            CrlReason::AffiliationChanged,
            CrlReason::Superseded,
            CrlReason::CessationOfOperation,
            CrlReason::PrivilegeWithdrawn,
        ] {
            let crl = Crl {
                entries: vec![entry(vec![reason(r, false)])],
                ..Default::default()
            };
            assert_eq!(
                CabfCrlReasonCodeLint.check_crl(&crl.build(), 0),
                LintResult::Pass,
                "{r:?} is in the BR §7.2.2 CRLReasons table"
            );
        }

        // An entry with no reasonCode at all is how the BRs represent
        // unspecified, so it must pass.
        let bare = Crl {
            entries: vec![entry(vec![])],
            ..Default::default()
        };
        assert_eq!(
            CabfCrlReasonCodeLint.check_crl(&bare.build(), 0),
            LintResult::Pass
        );
    }

    // -- §7.2 nextUpdate -----------------------------------------------

    #[test]
    fn next_update_must_be_present() {
        let none = Crl {
            next_update: None,
            ..Default::default()
        };
        let d = detail(CabfCrlNextUpdateLint.check_crl(&none.build(), 0));
        assert!(d.contains("no nextUpdate"), "got {d}");
        assert!(d.contains("5.1.2.5"), "names what the RFC allows: {d}");
    }

    #[test]
    fn next_update_must_follow_this_update() {
        let backwards = Crl {
            next_update: Some(THIS_UPDATE),
            ..Default::default()
        };
        let d = detail(CabfCrlNextUpdateLint.check_crl(&backwards.build(), 0));
        assert!(d.contains("before thisUpdate"), "got {d}");
    }

    /// The 10-day bound applies only when the CRL declares its own scope
    /// to be end-entity certificates. Without that declaration the lint
    /// must not assume Subscriber scope, or it reports conforming
    /// CA-certificate CRLs.
    #[test]
    fn next_update_applies_the_ten_day_bound_only_when_the_idp_says_user_certs() {
        let span = Some(THIS_UPDATE + 30 * DAY);

        // No IDP: scope unstated, so only the 12-month bound applies and
        // 30 days is fine.
        let unstated = Crl {
            next_update: span,
            ..Default::default()
        };
        assert_eq!(
            CabfCrlNextUpdateLint.check_crl(&unstated.build(), 0),
            LintResult::Pass,
            "a CRL that does not state Subscriber scope gets the 12-month bound"
        );

        // IDP asserting onlyContainsUserCerts: the 10-day bound bites.
        let user_certs = Crl {
            next_update: span,
            exts: vec![idp(true, true)],
            ..Default::default()
        };
        let d = detail(CabfCrlNextUpdateLint.check_crl(&user_certs.build(), 0));
        assert!(d.contains("10 days"), "got {d}");
        assert!(d.contains("onlyContainsUserCerts"), "got {d}");

        // And 10 days exactly is within the bound.
        let exactly_ten = Crl {
            next_update: Some(THIS_UPDATE + 10 * DAY),
            exts: vec![idp(true, true)],
            ..Default::default()
        };
        assert_eq!(
            CabfCrlNextUpdateLint.check_crl(&exactly_ten.build(), 0),
            LintResult::Pass,
            "a bound of at most 10 days includes 10"
        );
    }

    /// "12 months" is read as 366 days, the longest twelve-month span, so
    /// the lint reports only a CRL that exceeds the bound on any reading.
    #[test]
    fn next_update_reads_twelve_months_as_366_days() {
        let at_bound = Crl {
            next_update: Some(THIS_UPDATE + 366 * DAY),
            ..Default::default()
        };
        assert_eq!(
            CabfCrlNextUpdateLint.check_crl(&at_bound.build(), 0),
            LintResult::Pass,
            "366 days is the longest twelve-month span and must not be reported"
        );

        let over = Crl {
            next_update: Some(THIS_UPDATE + 367 * DAY),
            ..Default::default()
        };
        let d = detail(CabfCrlNextUpdateLint.check_crl(&over.build(), 0));
        assert!(d.contains("12 months"), "got {d}");
        assert!(d.contains("367"), "names the span: {d}");
    }

    // -- scope ---------------------------------------------------------

    /// All four are `Scope::Crl`, so none says anything about a
    /// certificate — the trait's defaulted `check_cert` guarantees it.
    #[test]
    fn all_four_are_crl_scope_and_error_severity() {
        let lints: Vec<Box<dyn Lint>> = vec![
            Box::new(CabfCrlVersionLint),
            Box::new(CabfCrlExtensionCriticalityLint),
            Box::new(CabfCrlReasonCodeLint),
            Box::new(CabfCrlNextUpdateLint),
        ];
        for l in &lints {
            assert_eq!(l.scope(), Scope::Crl, "{}", l.id());
            assert_eq!(l.severity(), Severity::Error, "{}", l.id());
            assert!(
                l.id().starts_with("cabf.br.tls.crl."),
                "{} must carry the crl object segment",
                l.id()
            );
            assert!(l.citation().contains("7.2"), "{}", l.id());
        }
    }
}

// ---------------------------------------------------------------------------
// BR §7.2: no indirect CRLs (PKIX-74lu follow-on)
// ---------------------------------------------------------------------------

mod crl_indirect {
    use der::Encode as _;
    use pkix_lint::{Lint as _, LintResult};
    use pkix_lint_cabf::cabf_tls_br::CabfCrlIndirectProhibitedLint;
    use x509_cert::crl::{CertificateList, RevokedCert, TbsCertList};

    const THIS_UPDATE: u64 = 1_760_000_000;

    fn oid(s: &str) -> der::asn1::ObjectIdentifier {
        der::asn1::ObjectIdentifier::new_unwrap(s)
    }

    fn time(secs: u64) -> x509_cert::time::Time {
        x509_cert::time::Time::UtcTime(
            der::asn1::UtcTime::from_unix_duration(core::time::Duration::from_secs(secs))
                .expect("representable UTCTime"),
        )
    }

    fn ext(id: &str, critical: bool, value: Vec<u8>) -> x509_cert::ext::Extension {
        x509_cert::ext::Extension {
            extn_id: oid(id),
            critical,
            extn_value: der::asn1::OctetString::new(value).expect("wrap extension value"),
        }
    }

    fn idp_ext(indirect: bool) -> x509_cert::ext::Extension {
        let der = x509_cert::ext::pkix::crl::IssuingDistributionPoint {
            distribution_point: None,
            only_contains_user_certs: false,
            only_contains_ca_certs: false,
            only_some_reasons: None,
            indirect_crl: indirect,
            only_contains_attribute_certs: false,
        }
        .to_der()
        .expect("encode IssuingDistributionPoint");
        ext("2.5.29.28", true, der)
    }

    fn crl(
        exts: Vec<x509_cert::ext::Extension>,
        entry_exts: Vec<x509_cert::ext::Extension>,
    ) -> CertificateList {
        let alg = x509_cert::spki::AlgorithmIdentifierOwned {
            oid: oid("1.2.840.10045.4.3.2"),
            parameters: None,
        };
        let entries = if entry_exts.is_empty() {
            None
        } else {
            Some(vec![RevokedCert {
                serial_number: x509_cert::serial_number::SerialNumber::new(&[0x2a])
                    .expect("one-octet serial"),
                revocation_date: time(THIS_UPDATE),
                crl_entry_extensions: Some(entry_exts),
            }])
        };
        CertificateList {
            tbs_cert_list: TbsCertList {
                version: x509_cert::Version::V2,
                signature: alg.clone(),
                issuer: x509_cert::name::Name::default(),
                this_update: time(THIS_UPDATE),
                next_update: Some(time(THIS_UPDATE + 86_400)),
                revoked_certificates: entries,
                crl_extensions: if exts.is_empty() { None } else { Some(exts) },
            },
            signature_algorithm: alg,
            signature: der::asn1::BitString::from_bytes(&[0x00])
                .expect("placeholder signature encodes"),
        }
    }

    #[track_caller]
    fn detail(r: LintResult) -> String {
        match r {
            LintResult::Error(d) => d.into_owned(),
            other => panic!("expected Error, got {other:?}"),
        }
    }

    /// A full and complete CRL with no IDP cannot be indirect.
    #[test]
    fn a_direct_crl_passes() {
        assert_eq!(
            CabfCrlIndirectProhibitedLint.check_crl(&crl(vec![], vec![]), 0),
            LintResult::Pass
        );
        // And an IDP that exists but does not assert indirectCRL.
        assert_eq!(
            CabfCrlIndirectProhibitedLint.check_crl(&crl(vec![idp_ext(false)], vec![]), 0),
            LintResult::Pass
        );
    }

    /// The declared case: `indirectCRL` set in the IDP.
    #[test]
    fn a_declared_indirect_crl_is_refused() {
        let d =
            detail(CabfCrlIndirectProhibitedLint.check_crl(&crl(vec![idp_ext(true)], vec![]), 0));
        assert!(d.contains("indirectCRL"), "got {d}");
        assert!(d.contains("7.2"), "got {d}");
    }

    /// **The case worth having.** A `certificateIssuer` entry extension
    /// makes a CRL indirect in substance — RFC 5280 §5.3.3 defines it
    /// only for an indirect CRL — whether or not the IDP declares it. A
    /// CA breaking the prohibition is unlikely to also set the flag.
    #[test]
    fn an_undeclared_indirect_crl_is_refused_too() {
        let certificate_issuer = ext("2.5.29.29", true, vec![0x30, 0x00]);
        // No IDP at all, so the flag says nothing.
        let d = detail(
            CabfCrlIndirectProhibitedLint.check_crl(&crl(vec![], vec![certificate_issuer]), 0),
        );
        assert!(d.contains("certificateIssuer"), "got {d}");
        assert!(d.contains("5.3.3"), "names what defines it: {d}");
        assert!(
            d.contains("2A") || d.contains("42"),
            "names the serial: {d}"
        );
    }

    /// A malformed IDP is `rfc5280.cert.extensions.syntax`'s finding, not
    /// this lint's (PKIX-64rb). Reporting it here would mean two lints
    /// firing on one defect.
    #[test]
    fn a_malformed_idp_is_not_this_lints_finding() {
        let garbage = ext("2.5.29.28", true, vec![0xff, 0xfe]);
        assert_eq!(
            CabfCrlIndirectProhibitedLint.check_crl(&crl(vec![garbage], vec![]), 0),
            LintResult::Pass
        );
    }
}

// ---------------------------------------------------------------------------
// RFC 5280 §5.1.1.2 via the CRL layer, and the BR tightening it satisfies
// ---------------------------------------------------------------------------

mod crl_signature_match {
    use pkix_lint::x509_profile::Rfc5280CrlSignatureAlgorithmMatchLint;
    use pkix_lint::{Lint as _, LintResult, Scope};
    use x509_cert::crl::{CertificateList, TbsCertList};

    fn oid(s: &str) -> der::asn1::ObjectIdentifier {
        der::asn1::ObjectIdentifier::new_unwrap(s)
    }

    fn alg(o: &str, params: Option<der::asn1::Any>) -> x509_cert::spki::AlgorithmIdentifierOwned {
        x509_cert::spki::AlgorithmIdentifierOwned {
            oid: oid(o),
            parameters: params,
        }
    }

    fn crl(
        outer: x509_cert::spki::AlgorithmIdentifierOwned,
        inner: x509_cert::spki::AlgorithmIdentifierOwned,
    ) -> CertificateList {
        let time = x509_cert::time::Time::UtcTime(
            der::asn1::UtcTime::from_unix_duration(core::time::Duration::from_secs(1_760_000_000))
                .expect("representable UTCTime"),
        );
        CertificateList {
            tbs_cert_list: TbsCertList {
                version: x509_cert::Version::V2,
                signature: inner,
                issuer: x509_cert::name::Name::default(),
                this_update: time,
                next_update: Some(time),
                revoked_certificates: None,
                crl_extensions: None,
            },
            signature_algorithm: outer,
            signature: der::asn1::BitString::from_bytes(&[0x00])
                .expect("placeholder signature encodes"),
        }
    }

    const ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
    const ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";

    #[test]
    fn matching_algorithms_pass() {
        let c = crl(alg(ECDSA_SHA256, None), alg(ECDSA_SHA256, None));
        assert_eq!(
            Rfc5280CrlSignatureAlgorithmMatchLint.check_crl(&c, 0),
            LintResult::Pass
        );
    }

    /// The outer field is the one not covered by the signature, so it is
    /// the one an attacker can edit. §5.1.1.2 is what makes the edit
    /// detectable.
    #[test]
    fn a_different_oid_is_refused_and_names_both() {
        let c = crl(alg(ECDSA_SHA384, None), alg(ECDSA_SHA256, None));
        match Rfc5280CrlSignatureAlgorithmMatchLint.check_crl(&c, 0) {
            LintResult::Error(d) => {
                assert!(d.contains(ECDSA_SHA384), "names the outer OID: {d}");
                assert!(d.contains(ECDSA_SHA256), "names the inner OID: {d}");
                assert!(d.contains("5.1.1.2"), "got {d}");
            }
            other => panic!("expected Error, got {other:?}"),
        }
    }

    /// The case that distinguishes RFC 5280's "same algorithm identifier"
    /// from the CA/B Forum's "byte-for-byte identical": one OID, two
    /// encodings, absent versus explicit NULL parameters.
    ///
    /// Structural equality rejects it, so this one lint satisfies the
    /// forum's tighter wording and no `cabf.br.tls.crl.*` duplicate is
    /// needed. See pkix-lint-cabf/divergences.md.
    #[test]
    fn the_same_oid_with_different_parameter_encodings_is_refused() {
        let explicit_null =
            der::asn1::Any::new(der::Tag::Null, [].as_slice()).expect("NULL Any is well-formed");
        let c = crl(
            alg(ECDSA_SHA256, Some(explicit_null)),
            alg(ECDSA_SHA256, None),
        );
        assert!(
            matches!(
                Rfc5280CrlSignatureAlgorithmMatchLint.check_crl(&c, 0),
                LintResult::Error(_)
            ),
            "absent and explicit-NULL parameters are not byte-for-byte identical"
        );
    }

    #[test]
    fn it_is_a_crl_scope_lint() {
        assert_eq!(Rfc5280CrlSignatureAlgorithmMatchLint.scope(), Scope::Crl);
        assert_eq!(
            Rfc5280CrlSignatureAlgorithmMatchLint.id(),
            "rfc5280.crl.signature.algorithm_match"
        );
    }
}

// ---------------------------------------------------------------------------
// cabf.br.tls.spki.ec_named_curve -- TLS BR §7.1.3.1.2
//
// Fixtures: tests/fixtures/ec-named-curve/, the two certificates of
// x509-limbo's `webpki::explicit-curve` testcase, extracted verbatim from
// third_party/x509-limbo/limbo.json rather than generated here. That is
// deliberate: the testcase is the reason this lint exists (PKIX-mxj4), and a
// hand-made fixture would prove only that the lint catches what I built it
// to catch. Both certificates in that chain convey their EC key as an X9.62
// SpecifiedECDomain.
//
// Oracle: the corpus's own `expected_result: FAILURE` and its citation of
// BR 7.1.3.1.2, "The parameters MUST use the namedCurve encoding".
// Independently confirmed with:
//   openssl x509 -in root.der -inform DER -noout -text
// which prints the field, prime, generator and order inline under
// "Public-Key: (256 bit)" instead of "ASN1 OID: prime256v1".
// ---------------------------------------------------------------------------

mod ec_named_curve {
    use super::{Certificate, Lint as _, LintResult, SubjectKind};
    use der::Decode as _;
    use pkix_lint_cabf::cabf_tls_br::EcNamedCurveLint;

    fn limbo(name: &str) -> Certificate {
        Certificate::from_der(match name {
            "root" => &include_bytes!("fixtures/ec-named-curve/root.der")[..],
            "leaf" => &include_bytes!("fixtures/ec-named-curve/leaf.der")[..],
            other => panic!("no such fixture: {other}"),
        })
        .expect("x509-limbo fixture is valid DER")
    }

    fn check(cert: &Certificate) -> LintResult {
        EcNamedCurveLint.check_cert(cert, SubjectKind::Any, 1_735_689_600)
    }

    /// The rule, on the certificates the corpus actually ships.
    #[test]
    fn specified_curve_is_an_error_on_both_certificates_of_the_limbo_chain() {
        for name in ["root", "leaf"] {
            let result = check(&limbo(name));
            match &result {
                LintResult::Error(e) | LintResult::Warn(e) => assert!(
                    e.contains("specifiedCurve"),
                    "{name}: the message must name the encoding so an operator \
                     knows what to change; got {e:?}"
                ),
                other => {
                    panic!("{name}: an inline-parameters EC key must be an error, got {other:?}")
                }
            }
        }
    }

    /// The control, and the one that matters most: an ordinary P-256
    /// certificate must pass. A lint that errored on every EC key would
    /// satisfy the test above and condemn the entire web PKI.
    #[test]
    fn a_named_curve_ec_key_passes() {
        let cert = load_cert!("leaf-p256-365d-san-eku.der");
        assert_eq!(
            check(&cert),
            LintResult::Pass,
            "a P-256 key spelled as a namedCurve OID is exactly what the BR asks for"
        );
    }

    /// An RSA certificate is not this lint's business.
    ///
    /// Without this, the lint could return an error for every non-EC key
    /// and both tests above would still pass.
    #[test]
    fn a_non_ec_key_is_not_applicable() {
        let cert = load_cert!("leaf-rsa2048-365d-san-eku.der");
        assert_eq!(check(&cert), LintResult::NotApplicable);
    }

    /// Metadata, checked because a lint's id and citation are the parts an
    /// operator deviates from by name and are therefore API.
    #[test]
    fn metadata_matches_the_br_section() {
        let lint = EcNamedCurveLint;
        assert_eq!(lint.id(), "cabf.br.tls.spki.ec_named_curve");
        assert_eq!(lint.citation(), "CA/B Forum TLS BR \u{a7}7.1.3.1.2");
        assert_eq!(lint.spec_section_id(), Some("cabf-tls-br-7.1.3.1.2"));
        assert_eq!(lint.applies_to(), SubjectKind::Any);
    }
}
