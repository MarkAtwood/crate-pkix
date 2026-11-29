//! Recovering the bytes an issuer signed, by keeping them rather than by
//! rebuilding them.
//!
//! A signature is over bytes. [`pkix_path::tbs_certificate_der`] recovers
//! them from a parsed certificate with a hand-written encoder, and that
//! works only while the encoder is byte-faithful for every field of every
//! certificate the decoder accepted. The assumption has already failed
//! once: x509-cert's `Rfc5280` profile rewrites a pre-2050
//! `GeneralizedTime` as a `UTCTime` when it serializes, so the function
//! carries a special case to keep each time as it was parsed. Any other
//! field whose encoding is not round-trip-stable would need another one,
//! and nothing says where the next one is.
//!
//! [`pkix_path::tbs_der_slice`] does not have the problem, because it does
//! not rebuild anything: `Certificate` is a `SEQUENCE` whose first element
//! is the `TBSCertificate`, so the signed bytes are a subslice of the
//! certificate's own DER. [`pkix_path::CertificateWithDer`] carries that
//! slice alongside the parse so [`pkix_path::validate_path`] can use it.
//!
//! # The oracle
//!
//! `tests/fixtures/gentime/` is the right corpus for this because it is
//! the one place where re-encoding demonstrably diverges, and because its
//! generator writes the signed bytes out as `<stem>-tbs.bin` and verifies
//! the signature over them before writing either file. So the tests below
//! compare against bytes produced outside this workspace and already
//! checked by a signature, not against another of this crate's encoders.
//!
//! * `utctime-control` — conformant. Re-encoding reproduces it.
//! * `gentime-both`, `gentime-not-before` — pre-2050 dates as
//!   `GeneralizedTime`. Re-encoding does not reproduce them.

#![cfg(all(feature = "p256", feature = "std"))]

use pkix_path::{
    tbs_certificate_der, tbs_der_slice, validate_path, CertificateWithDer, DefaultVerifier,
    TrustAnchor, ValidationPolicy,
};
use x509_cert::der::{Decode as _, Encode as _};
use x509_cert::Certificate;

/// 2030-01-01T00:00:00Z, inside every fixture's validity window.
const NOW: u64 = 1_893_456_000;
const DIR: &str = "tests/fixtures/gentime";

const EVERY_FIXTURE: &[&str] = &["utctime-control", "gentime-both", "gentime-not-before"];

/// The two whose dates are `GeneralizedTime` before 2050.
const NONCONFORMANT: &[&str] = &["gentime-both", "gentime-not-before"];

fn read(name: &str) -> Vec<u8> {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(DIR)
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {name}: {e}"))
}

fn der(stem: &str) -> Vec<u8> {
    read(&format!("{stem}.der"))
}

/// The bytes the generator signed.
fn signed(stem: &str) -> Vec<u8> {
    read(&format!("{stem}-tbs.bin"))
}

/// `tbs_der_slice` returns the bytes that were signed, for every fixture.
///
/// Including both non-conformant ones, where it needs no special case to
/// do so. That is the whole claim: the custom encoder gets this right by
/// knowing about one field, and the slice gets it right by not having an
/// opinion.
#[test]
fn the_slice_is_the_signed_bytes() {
    for stem in EVERY_FIXTURE {
        let d = der(stem);
        assert_eq!(
            tbs_der_slice(&d).unwrap_or_else(|e| panic!("{stem}: {e}")),
            signed(stem).as_slice(),
            "{stem}"
        );
    }
}

/// It really is a slice of the input, not a copy of it.
///
/// Asserted on addresses because the content equality above would also
/// hold for a function that rebuilt the bytes correctly, and "does not
/// rebuild anything" is the property that makes this immune to the
/// encoder. A copy would also allocate, on a path that runs once per
/// certificate per validation.
#[test]
fn the_slice_points_into_the_certificates_own_der() {
    for stem in EVERY_FIXTURE {
        let d = der(stem);
        let tbs = tbs_der_slice(&d).expect("slice");
        let base = d.as_ptr() as usize;
        let start = tbs.as_ptr() as usize;
        assert!(
            start >= base && start + tbs.len() <= base + d.len(),
            "{stem}: the returned slice should lie inside the input buffer"
        );
        // The TBSCertificate is the first element of the outer SEQUENCE, so
        // it begins a few bytes in and ends before the signature.
        assert!(
            start > base,
            "{stem}: it should start after the outer header"
        );
        assert!(
            start + tbs.len() < base + d.len(),
            "{stem}: it should end before the signatureAlgorithm and signature"
        );
    }
}

/// The naive route is wrong on exactly the fixtures it is documented to be
/// wrong on, and the slice is right on all of them.
///
/// The premise guard for this whole file. If a later x509-cert stopped
/// normalising times on serialize, `to_der` would agree everywhere and
/// this corpus would no longer demonstrate anything -- in which case the
/// file should be pointed at whatever the next round-trip-unstable field
/// turns out to be, rather than quietly passing.
#[test]
fn re_encoding_diverges_where_the_slice_does_not() {
    for stem in EVERY_FIXTURE {
        let d = der(stem);
        let cert = Certificate::from_der(&d).expect("parse");
        let naive = cert.tbs_certificate().to_der().expect("re-encode");
        let conformant = *stem == "utctime-control";

        assert_eq!(
            naive == signed(stem),
            conformant,
            "{stem}: a plain re-encode {} reproduce the signed bytes",
            if conformant { "should" } else { "should not" }
        );
        assert_eq!(
            tbs_der_slice(&d).expect("slice"),
            signed(stem).as_slice(),
            "{stem}: the slice should reproduce them either way"
        );
    }
    assert!(
        !NONCONFORMANT.is_empty(),
        "the corpus must still contain a case where re-encoding diverges, \
         or this file is asserting nothing"
    );
}

/// The hand-written encoder and the slice agree today.
///
/// Pinned so that if they ever stop agreeing, that is a finding rather
/// than a silent change of behaviour for whichever callers still hold only
/// a parsed certificate. `tbs_certificate_der` remains the fallback inside
/// `validate_path` for exactly those callers.
#[test]
fn the_custom_encoder_and_the_slice_agree() {
    for stem in EVERY_FIXTURE {
        let d = der(stem);
        let cert = Certificate::from_der(&d).expect("parse");
        assert_eq!(
            tbs_certificate_der(&cert).expect("encode").as_slice(),
            tbs_der_slice(&d).expect("slice"),
            "{stem}"
        );
    }
}

/// `CertificateWithDer` exposes the same parse and the same signed bytes.
#[test]
fn the_wrapper_carries_both_halves() {
    for stem in EVERY_FIXTURE {
        let d = der(stem);
        let held =
            CertificateWithDer::from_der(d.as_slice()).unwrap_or_else(|e| panic!("{stem}: {e}"));
        assert_eq!(
            held.certificate(),
            &Certificate::from_der(&d).expect("parse"),
            "{stem}: the wrapper's parse should be the plain parse"
        );
        assert_eq!(held.tbs_der(), signed(stem).as_slice(), "{stem}");
        assert_eq!(held.der(), d.as_slice(), "{stem}");
    }
}

/// It refuses anything that is not exactly one certificate.
///
/// The constructor is the only way to build the type, which is what stops
/// one certificate's parse being paired with another's bytes. That
/// guarantee is worth nothing if the constructor is lax about what it
/// accepts, so the three ways to be not-a-certificate are pinned:
/// garbage, a truncation, and a valid certificate with something after it.
#[test]
fn the_wrapper_refuses_anything_but_one_certificate() {
    let good = der("utctime-control");

    assert!(
        CertificateWithDer::from_der(&b"not der at all"[..]).is_err(),
        "garbage is not a certificate"
    );
    assert!(
        CertificateWithDer::from_der(&good[..good.len() / 2]).is_err(),
        "half a certificate is not a certificate"
    );

    let mut trailing = good.clone();
    trailing.push(0x00);
    assert!(
        CertificateWithDer::from_der(trailing.as_slice()).is_err(),
        "a certificate with a trailing byte is not a certificate: accepting \
         it would leave the wrapper holding bytes its parse does not cover"
    );

    assert!(
        CertificateWithDer::from_der(good.as_slice()).is_ok(),
        "the control must still be accepted, or this test proves nothing"
    );
}

/// Path validation reaches the same verdict either way.
///
/// Each fixture is self-signed, so it stands as both the chain and its own
/// anchor. The two calls differ only in whether the element carries its
/// bytes; the certificate, the anchor, the policy and the verifier are the
/// same values.
#[test]
fn both_path_element_types_validate_the_same_chain() {
    for stem in EVERY_FIXTURE {
        let d = der(stem);
        let cert = Certificate::from_der(&d).expect("parse");
        let anchors = [TrustAnchor::from_cert_ref(&cert).expect("fixture CA is an anchor")];
        let policy = ValidationPolicy::new(NOW);

        let by_cert = validate_path(
            core::slice::from_ref(&cert),
            &anchors,
            &policy,
            &DefaultVerifier,
        );
        let held = CertificateWithDer::from_der(d.as_slice()).expect("wrap");
        let by_held = validate_path(
            core::slice::from_ref(&held),
            &anchors,
            &policy,
            &DefaultVerifier,
        );

        assert!(
            by_cert.is_ok(),
            "{stem}: parsed-only should validate: {by_cert:?}"
        );
        assert!(
            by_held.is_ok(),
            "{stem}: retained should validate: {by_held:?}"
        );
        assert_eq!(
            format!("{by_cert:?}"),
            format!("{by_held:?}"),
            "{stem}: the two element types must reach the same ValidatedPath"
        );
    }
}

/// `validate_path` uses `signed_tbs` as the signed message, and does not
/// re-derive it.
///
/// The negative half, and the reason `signed_tbs` is documented as a
/// promise rather than a hint. `CertificateWithDer::from_der` makes it
/// impossible to pair one certificate's parse with another's bytes, which
/// is the whole reason the constructor owns the parse; this test reaches
/// past that by implementing the trait directly, which is the one way a
/// caller could get it wrong, and shows what happens.
///
/// Both directions, because only the pair is informative: wrong bytes must
/// fail, and the same harness handing over the right bytes must pass. One
/// without the other would be satisfied by a `validate_path` that ignored
/// the trait entirely.
#[test]
fn the_signed_bytes_are_used_as_given() {
    use pkix_path::{Error, PathCertificate};

    struct Stated<'a>(&'a Certificate, &'a [u8]);

    impl PathCertificate for Stated<'_> {
        fn certificate(&self) -> &Certificate {
            self.0
        }
        fn signed_tbs(&self) -> Option<&[u8]> {
            Some(self.1)
        }
    }

    let d = der("utctime-control");
    let cert = Certificate::from_der(&d).expect("parse");
    let anchors = [TrustAnchor::from_cert_ref(&cert).expect("anchor")];
    let policy = ValidationPolicy::new(NOW);
    let truth = signed("utctime-control");

    let honest = Stated(&cert, &truth);
    validate_path(
        core::slice::from_ref(&honest),
        &anchors,
        &policy,
        &DefaultVerifier,
    )
    .expect("the signed bytes must validate");

    // One byte of the signed message changed. Everything else -- the
    // certificate, the anchor, the signature, the key -- is identical.
    let mut altered = truth.clone();
    let last = altered.len() - 1;
    altered[last] ^= 0x01;
    let lying = Stated(&cert, &altered);
    let result = validate_path(
        core::slice::from_ref(&lying),
        &anchors,
        &policy,
        &DefaultVerifier,
    );
    assert_eq!(
        result.err(),
        Some(Error::SignatureInvalid { index: 0 }),
        "a message that is not what was signed must fail the signature check,          which is only true if validate_path used the bytes it was handed"
    );
}
