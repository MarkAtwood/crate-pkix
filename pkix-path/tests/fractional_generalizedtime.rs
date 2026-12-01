//! Fractional seconds in a `GeneralizedTime`: where they are rejected, and
//! where they go unnoticed.
//!
//! RFC 5280 §4.1.2.5.2: "GeneralizedTime values MUST NOT include fractional
//! seconds." The corpus contains a counterexample. `guc2025.crt`, a
//! Головной удостоверяющий центр root in
//! `third_party/trust-stores/ru-national/`, encodes its
//! `privateKeyUsagePeriod` `notBefore` as `20251217100600.876Z`. The `.876`
//! is a millisecond value a clock produced and nothing truncated;
//! `guc2026.crt`, issued seven weeks later, has no fraction, which is what
//! a one-off encoder bug since corrected looks like.
//!
//! Two facts together make up the situation, and only together:
//!
//! 1. The rejection lives in the **decoder**, not at a call site. `der`
//!    refuses the value for `GeneralizedTime` itself and for
//!    `x509_cert::time::Time`, so any `GeneralizedTime` this workspace
//!    parses — in a `Validity`, an extension, a CRL, a timestamp token —
//!    is checked, without each call site having to remember.
//! 2. This particular fraction is in `privateKeyUsagePeriod`, an extension
//!    RFC 5280 dropped from the profile and this workspace does not parse.
//!    So the certificate loads: the offending bytes are never handed to the
//!    decoder at all.
//!
//! Fact 1 is the guarantee. Fact 2 is the reason it is not currently being
//! exercised by this certificate, and the reason "we reject fractional
//! seconds" is a claim about values we decode rather than about
//! certificates we accept. Neither was tested, and the combination is easy
//! to get wrong in a later change: hardening only `Validity` would leave
//! fact 1 false while every existing test still passed.
//!
//! # The fixture
//!
//! `fixtures/ru-root-fractional-pkup.der`, 1523 bytes, SHA-256 prefix
//! `bdb075c0f81614c4`. `C=RU, O=Минцифры России`, valid 2025-12-17 to
//! 2043-12-17 — the certificate's own `Validity` is clean, which is what
//! lets it load.

#![cfg(feature = "p256")]

use der::Decode as _;
use pkix_path::TrustAnchor;
use x509_cert::Certificate;

const FRACTIONAL_PKUP_DER: &[u8] = include_bytes!("fixtures/ru-root-fractional-pkup.der");

/// The offending value as it appears in the certificate.
const FRACTIONAL_SECONDS: &[u8] = b"20251217100600.876Z";

/// `2025-12-17T10:06:00Z`. Oracle: `date -u -d 'Dec 17 10:06:00 2025' +%s`.
const NOT_BEFORE: u64 = 1_765_965_960;

/// `2043-12-17T10:06:00Z`. Oracle: `date -u -d 'Dec 17 10:06:00 2043' +%s`.
const NOT_AFTER: u64 = 2_333_959_560;

/// A `GeneralizedTime` TLV carrying fractional seconds.
fn fractional_tlv() -> Vec<u8> {
    let mut v = vec![0x18, FRACTIONAL_SECONDS.len() as u8];
    v.extend_from_slice(FRACTIONAL_SECONDS);
    v
}

/// The same instant without the fraction, which must decode.
fn conformant_tlv() -> Vec<u8> {
    let value = b"20251217100600Z";
    let mut v = vec![0x18, value.len() as u8];
    v.extend_from_slice(value);
    v
}

/// The decoder rejects fractional seconds, and accepts the same instant
/// without them.
///
/// Fact 1, and the one that matters: because the check is in the decoder,
/// it holds for every `GeneralizedTime` this workspace reads regardless of
/// where it was found. The conformant half is asserted alongside so a
/// decoder that rejected *all* `GeneralizedTime` could not pass.
#[test]
fn the_decoder_rejects_fractional_seconds_and_accepts_the_same_instant_without_them() {
    assert!(
        der::asn1::GeneralizedTime::from_der(&conformant_tlv()).is_ok(),
        "20251217100600Z is a conformant GeneralizedTime"
    );
    assert!(
        der::asn1::GeneralizedTime::from_der(&fractional_tlv()).is_err(),
        "§4.1.2.5.2 forbids fractional seconds, so the decoder must refuse them"
    );
}

/// The rejection also holds through the `Time` wrapper certificates use.
///
/// Pinned separately from the raw type because this is the path a
/// `Validity` field actually takes. A loosening that kept
/// `GeneralizedTime` strict while `Time` grew a tolerant branch would pass
/// the test above and fail here.
#[test]
fn the_certificate_time_wrapper_rejects_them_too() {
    assert!(
        x509_cert::time::Time::from_der(&fractional_tlv()).is_err(),
        "a Validity field must not accept fractional seconds either"
    );
}

/// The fixture really does carry the fraction, and in an extension rather
/// than in its `Validity`.
///
/// The premise guard for fact 2. If the fraction were in the `Validity` the
/// certificate would not parse at all and the next test would be asserting
/// something else entirely.
#[test]
fn the_fixture_carries_the_fraction_outside_its_validity() {
    assert!(
        FRACTIONAL_PKUP_DER
            .windows(FRACTIONAL_SECONDS.len())
            .any(|w| w == FRACTIONAL_SECONDS),
        "the fixture should contain the fractional GeneralizedTime"
    );

    let cert = Certificate::from_der(FRACTIONAL_PKUP_DER)
        .expect("the certificate's own Validity is clean, so it parses");
    let validity = cert.tbs_certificate().validity();
    assert_eq!(
        (
            validity.not_before.to_unix_duration().as_secs(),
            validity.not_after.to_unix_duration().as_secs()
        ),
        (NOT_BEFORE, NOT_AFTER),
        "the Validity fields are conformant and decode to their own instants"
    );
}

/// A certificate whose only fractional time is in an unparsed extension
/// loads, and becomes a usable trust anchor.
///
/// Fact 2, stated as the consequence it is rather than left implicit:
/// "this workspace rejects fractional seconds" is true of values it
/// decodes and not of certificates it accepts. An implementation that
/// hardened only `Validity` would behave identically here, which is why
/// the decoder-level tests above are the ones that carry the guarantee.
///
/// Would also catch a future change that started parsing
/// `privateKeyUsagePeriod` without anyone noticing it makes this
/// certificate unloadable — a real risk, since the extension is on 495 of
/// the 609 certificates in `icao-csca` as well.
#[test]
fn a_fraction_in_an_unparsed_extension_does_not_prevent_loading() {
    let cert = Certificate::from_der(FRACTIONAL_PKUP_DER).expect("parses");
    let anchor = TrustAnchor::from_cert(cert)
        .expect("a GOST root with a clean Validity meets the anchor profile");

    assert_eq!(
        anchor.validity_unix,
        (NOT_BEFORE, NOT_AFTER),
        "the anchor carries the certificate's own validity"
    );
}
