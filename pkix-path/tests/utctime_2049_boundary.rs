//! Integration tests for the top of the UTCTime range, against a real
//! certificate that sits on it.
//!
//! RFC 5280 §4.1.2.5 splits certificate validity encoding at the year 2050:
//! a date through 2049 MUST be `UTCTime`, 2050 and later MUST be
//! `GeneralizedTime`. §4.1.2.5.1 then fixes how the two-digit year is read —
//! `YY` from 00 to 49 means 20YY, 50 to 99 means 19YY — rather than leaving
//! it to a sliding window relative to the current date, which is what the
//! POSIX `strptime` convention and several language runtimes do.
//!
//! So `491231235959Z` is the very last instant expressible as a `UTCTime`
//! under that profile. One second later is 2050-01-01T00:00:00Z, which the
//! same section says must be a `GeneralizedTime`. It is also the top of the
//! range this workspace supports: 1970 to 2049 inclusive.
//!
//! # The fixture
//!
//! `fixtures/intel-sgx-root-ca.der` is the Intel SGX Root CA, published by
//! Intel for relying parties at
//! `https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.pem`
//! and fetched 2026-11-28. SHA-256 of the DER:
//! `44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3`.
//!
//! Its `notAfter` is `UTCTime` `491231235959Z`. That is not a contrivance —
//! Intel chose the furthest expiry a `UTCTime` can carry, which lands this
//! production trust anchor exactly on the boundary. Synthesising a
//! certificate here would prove the same arithmetic; a real one also proves
//! that the case occurs, which is the part a synthetic fixture cannot say.
//!
//! The certificate is self-signed, so it can stand as both the leaf and the
//! anchor of a one-certificate path. That is what lets these tests drive
//! `validate_path` rather than only reading `TrustAnchor::validity_unix`,
//! and so exercise the clock comparison itself rather than this file's own
//! understanding of it.
//!
//! # Oracles
//!
//! * The DER bytes, asserted directly, so the premise cannot rot silently.
//! * `date -u -d '2049-12-31 23:59:59' +%s` → 2524607999, and
//!   `date -u -d '2018-05-21 10:45:10' +%s` → 1526899510. Both computed
//!   outside this workspace rather than by the code under test.

#![cfg(feature = "p256")]

use der::Decode as _;
use pkix_path::{AnchorDefect, DefaultVerifier, Error, TrustAnchor, ValidationPolicy};
use x509_cert::Certificate;

const SGX_ROOT_DER: &[u8] = include_bytes!("fixtures/intel-sgx-root-ca.der");

/// The other side of the boundary. `C=ch, O=admin, CN=SwissGovernment-E-Root01`,
/// published by the Swiss federal administration, `notAfter`
/// 2050-01-09T11:22:17Z encoded as `GeneralizedTime` `20500109112217Z`.
/// SHA-256 of the DER:
/// `757b328afcf1ca4d567f876a5b0d1da13003764defcf967314f0b1de7c7b93fa`.
const SWISS_ROOT_DER: &[u8] = include_bytes!("fixtures/swiss-gov-e-root01.der");

/// 2050-01-09T11:22:17Z, 11 months past the `UTCTime` ceiling.
/// Oracle: `date -u -d '2050-01-09 11:22:17' +%s`.
const SWISS_NOT_AFTER: u64 = 2_525_340_137;

/// 2020-01-09T11:12:26Z. Oracle: `date -u -d '2020-01-09 11:12:26' +%s`.
const SWISS_NOT_BEFORE: u64 = 1_578_568_346;

/// The same instant as [`NOT_AFTER`], encoded on the wrong side of the MUST.
///
/// `C=US, ST=CA, L=Santa Clara, O=Intel Corporation,
/// CN=Intel SGX Attestation Report Signing CA`, from the vendored
/// `third_party/trust-stores/attest-tee/`. SHA-256 of the DER:
/// `7b42e41ec43b91db834a065de4f98a13c44d695570e839cfa8921e584e40735d`.
///
/// Its `notAfter` is 2049-12-31T23:59:59Z — the identical second the Intel
/// SGX Root CA above encodes as `UTCTime 491231235959Z` — written instead
/// as `GeneralizedTime 20491231235959Z`. RFC 5280 §4.1.2.5 says a date
/// through 2049 MUST be `UTCTime`, so this is the same company, the same
/// field and the same instant, one certificate on each side of a MUST.
const SGX_ATTESTATION_DER: &[u8] = include_bytes!("fixtures/intel-sgx-attestation-root.der");

/// 2016-11-14T15:37:31Z, the attestation root's `notBefore`.
/// Oracle: `date -u -d '2016-11-14 15:37:31' +%s`.
const ATTESTATION_NOT_BEFORE: u64 = 1_479_137_851;

/// 2018-05-21T10:45:10Z, the fixture's `notBefore`.
const NOT_BEFORE: u64 = 1_526_899_510;

/// 2049-12-31T23:59:59Z, the fixture's `notAfter` and the last instant a
/// `UTCTime` can express under RFC 5280 §4.1.2.5.
const NOT_AFTER: u64 = 2_524_607_999;

/// 2050-01-01T00:00:00Z: one second past `NOT_AFTER`, and the first instant
/// that §4.1.2.5 requires to be encoded as a `GeneralizedTime`.
const FIRST_GENERALIZEDTIME_INSTANT: u64 = 2_524_608_000;

/// 2030-01-01T00:00:00Z. Comfortably inside the window on the correct
/// reading of `49`, and comfortably outside it on the wrong one.
const NOW_2030: u64 = 1_893_456_000;

fn cert() -> Certificate {
    Certificate::from_der(SGX_ROOT_DER).expect("the fixture should be a valid certificate")
}

fn anchor() -> TrustAnchor {
    TrustAnchor::from_cert(cert()).expect("the Intel SGX Root CA should be a usable trust anchor")
}

fn validate_at(now: u64) -> Result<usize, Error> {
    let policy = ValidationPolicy::new(now);
    pkix_path::validate_path(&[cert()], &[anchor()], &policy, &DefaultVerifier)
        .map(|validated| validated.anchor_index)
}

/// The fixture really does encode both validity fields as `UTCTime`, and
/// `notAfter` really is the two-digit year 49.
///
/// Every other test here is about that encoding, so a fixture replaced by
/// one that expires in 2035, or re-encoded as `GeneralizedTime`, would leave
/// them all passing while testing nothing. Asserted against the DER bytes
/// rather than against a parsed value, because what is under test is how the
/// bytes are read.
///
/// `17` is the `UTCTime` tag and `0d` its 13-byte length. A `GeneralizedTime`
/// would be `18 0f` with a four-digit year.
#[test]
fn the_fixture_encodes_both_validity_fields_as_utctime_with_notafter_in_year_49() {
    let not_before = b"\x17\x0d180521104510Z";
    let not_after = b"\x17\x0d491231235959Z";

    assert!(
        SGX_ROOT_DER
            .windows(not_before.len())
            .any(|w| w == not_before),
        "the fixture's notBefore is no longer UTCTime 180521104510Z"
    );
    assert!(
        SGX_ROOT_DER
            .windows(not_after.len())
            .any(|w| w == not_after),
        "the fixture's notAfter is no longer UTCTime 491231235959Z; \
         this file's whole premise is that it sits on the 2049 boundary"
    );
}

/// Both two-digit years decode to the 21st century, and `notAfter` decodes
/// to the exact second.
///
/// Oracle: `date -u -d '2049-12-31 23:59:59' +%s` and
/// `date -u -d '2018-05-21 10:45:10' +%s`, computed outside this workspace.
///
/// Would catch an off-by-one in the leap-year arithmetic (2048 is a leap
/// year, so a day-count that mishandles it lands a day out), and a decoder
/// that truncated rather than including the final second.
#[test]
fn notafter_decodes_to_the_last_second_utctime_can_express() {
    assert_eq!(
        anchor().validity_unix,
        (NOT_BEFORE, NOT_AFTER),
        "the Intel SGX Root CA is valid 2018-05-21T10:45:10Z .. 2049-12-31T23:59:59Z"
    );
}

/// The two-digit year 49 means 2049, not 1949.
///
/// This is the one that matters. RFC 5280 §4.1.2.5.1 fixes the mapping at
/// 00-49 → 20YY; a decoder using a sliding window relative to the present —
/// the POSIX `strptime` convention, and the default in several runtimes —
/// can read `49` as 1949 instead. That places `notAfter` at
/// 1949-12-31T23:59:59Z, which is 23 years *before* the Unix epoch and
/// before `notBefore`, so this production Intel trust anchor would be
/// reported as long expired, or fail to decode into a `u64` at all.
///
/// Asserted through `validate_path` rather than by reading the decoded
/// value, so the clock comparison is what is being exercised.
#[test]
fn the_two_digit_year_49_means_2049_so_the_anchor_is_live_in_2030() {
    assert_eq!(
        validate_at(NOW_2030),
        Ok(0),
        "a sliding-window reading of `49` would put notAfter in 1949 and \
         make this anchor expired"
    );
}

/// `notAfter` is inclusive: the certificate is still valid during its final
/// second.
///
/// Oracle: RFC 5280 §6.1.3(a)(2) requires the validation time to be *within*
/// the validity period, and §4.1.2.5 describes `notAfter` as the date after
/// which the certificate is no longer valid — so the named second itself is
/// inside. Would catch a `<` written where `<=` belongs, which is invisible
/// at any other clock.
#[test]
fn the_final_second_of_the_validity_period_is_still_inside_it() {
    assert_eq!(
        validate_at(NOT_AFTER),
        Ok(0),
        "notAfter names the last valid second, not the first invalid one"
    );
}

/// One second later — the first instant RFC 5280 requires to be encoded as a
/// `GeneralizedTime` — the anchor is expired, and says so.
///
/// Would catch an unsigned overflow or saturation at the top of the
/// supported range, which could make the comparison wrap and report a 2050
/// clock as inside a window that closed in 2049. The error is pinned to
/// `Expired` rather than merely being an error, so a failure that degraded
/// to `NoTrustedPath` — losing the diagnosis that the root is out of date —
/// fails here too.
#[test]
fn one_second_past_the_utctime_ceiling_is_reported_as_expired() {
    assert_eq!(
        validate_at(FIRST_GENERALIZEDTIME_INSTANT),
        Err(Error::TrustAnchorRejected {
            defect: AnchorDefect::Expired,
        }),
        "2050-01-01T00:00:00Z is past this anchor's notAfter"
    );
}

/// Before `notBefore`, the same anchor is reported as not yet valid rather
/// than as expired.
///
/// Included here because the 2049 ceiling and the 2018 floor are decoded by
/// the same two-digit-year rule: `18` must mean 2018 for this to hold. A
/// decoder that read `18` as 1918 would place `notBefore` before the epoch
/// and this test would see the anchor as already valid.
#[test]
fn before_the_two_digit_year_18_notbefore_the_anchor_is_not_yet_valid() {
    assert_eq!(
        validate_at(NOT_BEFORE - 1),
        Err(Error::TrustAnchorRejected {
            defect: AnchorDefect::NotYetValid,
        }),
        "one second before notBefore the anchor has not opened"
    );
}

/// The far side of the boundary: a `GeneralizedTime` `notAfter` beyond 2049
/// decodes to the right second, not merely without error.
///
/// Without this, every test above could pass on an implementation that
/// cannot read a post-2049 certificate at all, and the "boundary" in this
/// file's name would describe a ceiling rather than a transition. The
/// dangerous failure is not a parse error -- that gets noticed -- but a
/// decode that silently lands in the wrong year, which a validity
/// comparison then happily acts on.
///
/// This is not a hypothetical range. Of the certificates vendored under
/// `third_party/trust-stores/`, 101 already carry a `notAfter` in 2050 or
/// later, encoded as `GeneralizedTime`: the Matter device-attestation roots
/// alone account for 71, and some African national roots run to 2058 and
/// 2059. The transition is in production now, not in 2050, because roots
/// are issued with twenty- and thirty-year lifetimes.
///
/// Asserts the decoded value only, not a validated path: this certificate
/// is RSA-4096 and the rest of this file is gated on `p256` for the path
/// checks against the self-signed Intel root. `TrustAnchor::from_cert` does
/// no signature verification, so the decode is reachable regardless.
#[test]
fn a_generalizedtime_notafter_past_2049_decodes_to_the_right_second() {
    let cert = Certificate::from_der(SWISS_ROOT_DER)
        .expect("the Swiss government root fixture should be a valid certificate");
    let anchor =
        TrustAnchor::from_cert(cert).expect("SwissGovernment-E-Root01 should be a usable anchor");

    assert_eq!(
        anchor.validity_unix,
        (SWISS_NOT_BEFORE, SWISS_NOT_AFTER),
        "a GeneralizedTime notAfter of 20500109112217Z is 2050-01-09T11:22:17Z"
    );
    assert!(
        anchor.validity_unix.1 > NOT_AFTER,
        "this fixture exists to sit above the UTCTime ceiling; if it does \
         not, it is no longer testing the far side of the boundary"
    );
}

/// The two fixtures really do use different time encodings.
///
/// The pair is the point of this file, and a refresh that replaced either
/// with a certificate encoded like the other would leave both of them
/// passing while the transition went untested.
#[test]
fn the_two_fixtures_bracket_the_boundary_with_different_encodings() {
    let utctime = b"\x17\x0d491231235959Z";
    let generalized = b"\x18\x0f20500109112217Z";

    assert!(
        SGX_ROOT_DER.windows(utctime.len()).any(|w| w == utctime),
        "the Intel fixture should carry a UTCTime notAfter"
    );
    assert!(
        SWISS_ROOT_DER
            .windows(generalized.len())
            .any(|w| w == generalized),
        "the Swiss fixture should carry a GeneralizedTime notAfter"
    );
}

/// A `GeneralizedTime` holding a date through 2049 — which §4.1.2.5 forbids
/// — decodes to the same instant as the conformant `UTCTime` for it.
///
/// This is the pair the file is named for, and it is one vendor's doing:
/// Intel's SGX root writes 2049-12-31T23:59:59Z as `UTCTime
/// 491231235959Z` and Intel's SGX attestation root writes the same second
/// as `GeneralizedTime 20491231235959Z`. The second encoding violates the
/// MUST; both must still mean the same moment, and a validator that
/// accepts only `UTCTime` below 2050 cannot use Intel's attestation root
/// at all.
///
/// Would catch a decoder that routes on the year to pick a time type
/// rather than on the tag actually present, and one that silently drops a
/// `GeneralizedTime` it considers misplaced. Asserted as equality between
/// the two decoded values rather than against a literal, so the claim is
/// that the encodings agree — which is the part that matters.
#[test]
fn a_misplaced_generalizedtime_at_2049_decodes_to_the_same_instant_as_the_utctime() {
    let utctime_root = anchor();
    let generalized = TrustAnchor::from_cert(
        Certificate::from_der(SGX_ATTESTATION_DER)
            .expect("the attestation root fixture should be a valid certificate"),
    )
    .expect("Intel SGX Attestation Report Signing CA should be a usable anchor");

    assert_eq!(
        generalized.validity_unix,
        (ATTESTATION_NOT_BEFORE, NOT_AFTER),
        "the attestation root runs 2016-11-14T15:37:31Z .. 2049-12-31T23:59:59Z"
    );
    assert_eq!(
        generalized.validity_unix.1, utctime_root.validity_unix.1,
        "the two Intel roots name the same notAfter second and must decode \
         to the same value despite differing in time encoding"
    );
}

/// The two Intel fixtures really do differ in encoding, not merely in
/// content.
///
/// The premise guard for the test above: if a refresh replaced either with
/// a certificate using the other's time type, that test would compare two
/// identically-encoded values and pass while proving nothing.
#[test]
fn the_two_intel_roots_encode_one_instant_with_two_different_time_types() {
    let utctime = b"\x17\x0d491231235959Z";
    let generalized = b"\x18\x0f20491231235959Z";

    assert!(
        SGX_ROOT_DER.windows(utctime.len()).any(|w| w == utctime),
        "the SGX root should carry notAfter as UTCTime 491231235959Z"
    );
    assert!(
        SGX_ATTESTATION_DER
            .windows(generalized.len())
            .any(|w| w == generalized),
        "the attestation root should carry notAfter as GeneralizedTime \
         20491231235959Z, the non-conformant spelling of the same instant"
    );
}
