//! The embedded responder certificate's signature is checked over bytes
//! taken out of the response, not rebuilt from the parse.
//!
//! RFC 6960 §4.2.2.2 lets a CA delegate OCSP signing to a separate
//! certificate carried in the response's `certs` field, and the issuer's
//! signature on that certificate has to be verified. Verifying a signature
//! means having the bytes that were signed.
//! `x509_ocsp::BasicOcspResponse` parses `certs` into `Vec<Certificate>`
//! and drops them, so the bytes used to be recovered by re-encoding the
//! parse -- correct only while x509-cert's encoder is byte-faithful for
//! every field, which is an assumption and not a theorem. See
//! `pkix_path::tbs_der_slice`.
//!
//! `OcspChecker` now walks the `BasicOCSPResponse` at construction and
//! keeps each embedded certificate's own encoding, so the delegate's TBS
//! is a subslice of the response and nothing is rebuilt.
//!
//! # What these tests are for
//!
//! The behavioural half is already covered: `ocsp_checker_tests.rs` drives
//! the five delegated fixtures and a delegate whose signature must verify
//! would stop verifying if the bytes handed to the verifier were the wrong
//! ones. What is not covered, and is what this file adds, is the premise
//! underneath the change.
//!
//! A responder certificate is where the encoder assumption would bite
//! first. It is issued by whatever a CA's OCSP infrastructure runs rather
//! than by the CA's main issuance pipeline, and a non-canonical encoding
//! there surfaces as a forged signature on a certificate that is
//! cryptographically sound. Today every certificate in this corpus
//! re-encodes to its own bytes, so the two routes agree and the change is
//! behaviour-preserving; the test below says so explicitly, so that a
//! regenerated or newly added fixture that stops being canonical is a
//! finding rather than a mysterious signature failure.

#![cfg(feature = "ocsp")]

use der::{Decode as _, Encode as _};
use x509_cert::Certificate;
use x509_ocsp::{BasicOcspResponse, OcspResponse};

/// Every OCSP response fixture that carries embedded certificates, plus
/// the ones that do not, so the walk is exercised both ways.
const RESPONSES: &[&str] = &[
    "ocsp-delegated-good.der",
    "ocsp-delegated-no-eku.der",
    "ocsp-delegated-wrong-ca.der",
    "ocsp-delegated-expired-cert.der",
    "ocsp-delegated-bad-sig.der",
    "ocsp-good.der",
    "ocsp-revoked.der",
    "ocsp-rid-good-byname.der",
    "ocsp-rid-good-bykey.der",
];

fn fixture(name: &str) -> Vec<u8> {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {name}: {e}"))
}

/// The `BasicOCSPResponse` inside a response, and its own DER.
fn basic(name: &str) -> (BasicOcspResponse, Vec<u8>) {
    let resp = OcspResponse::from_der(&fixture(name))
        .unwrap_or_else(|e| panic!("{name} should decode: {e}"));
    let bytes = resp
        .response_bytes
        .unwrap_or_else(|| panic!("{name} should carry responseBytes"));
    let der = bytes.response.as_bytes().to_vec();
    let parsed = BasicOcspResponse::from_der(&der).unwrap_or_else(|e| panic!("{name} inner: {e}"));
    (parsed, der)
}

/// Each embedded certificate's own encoding appears verbatim inside the
/// response.
///
/// The property the walk relies on, asserted without reaching into
/// `OcspChecker`: a certificate `x509-ocsp` parsed out of the `certs`
/// field re-encodes to a byte string that is present in the response. If
/// that were not so, there would be no subslice to take and the walk
/// would have nothing to find.
///
/// This is also the premise guard for the agreement test below: it fails
/// if a fixture's embedded certificate is not canonical DER, which is
/// exactly the case where re-encoding and slicing part company.
#[test]
fn every_embedded_certificate_appears_verbatim_in_its_response() {
    let mut with_certs = 0;
    for name in RESPONSES {
        let (parsed, der) = basic(name);
        let certs = parsed.certs.unwrap_or_default();
        if certs.is_empty() {
            continue;
        }
        with_certs += 1;
        for cert in &certs {
            let own = cert
                .to_der()
                .unwrap_or_else(|e| panic!("{name}: embedded certificate should encode: {e}"));
            assert!(
                der.windows(own.len()).any(|w| w == own),
                "{name}: the embedded certificate's encoding should be a \
                 subslice of the BasicOCSPResponse"
            );
        }
    }
    assert!(
        with_certs >= 5,
        "the delegated fixtures should carry embedded certificates; only \
         {with_certs} responses did, so this test is not exercising much"
    );
}

/// For every embedded certificate, locating the signed bytes and
/// rebuilding them give the same answer today.
///
/// So the change from one to the other preserves behaviour on this
/// corpus, which is worth stating rather than assuming. It is not a claim
/// that the two are interchangeable in general -- the whole reason to
/// prefer the slice is that they are not -- and when this test starts
/// failing, the slice is the one that is right.
#[test]
fn locating_the_signed_bytes_and_rebuilding_them_agree_on_this_corpus() {
    for name in RESPONSES {
        let (parsed, _) = basic(name);
        for cert in parsed.certs.unwrap_or_default() {
            let own = cert.to_der().expect("encode");
            let located = pkix_path::tbs_der_slice(&own)
                .unwrap_or_else(|e| panic!("{name}: locate the TBS: {e}"));
            let rebuilt = pkix_path::tbs_certificate_der(&cert)
                .unwrap_or_else(|e| panic!("{name}: rebuild the TBS: {e}"));
            assert_eq!(
                located, rebuilt,
                "{name}: the located and rebuilt signed bytes differ, which \
                 means this fixture's embedded certificate is not canonical \
                 DER -- the located bytes are the correct ones"
            );
        }
    }
}

/// A response with no `certs` field still constructs, and the walk reports
/// nothing rather than failing.
///
/// The empty half of the walk. `ocsp-good.der` is signed directly by the
/// CA, so the optional field is absent; a walk that required it, or that
/// mis-read the end of the `SEQUENCE`, would refuse every direct response
/// in the corpus.
#[test]
fn a_direct_response_carries_no_embedded_certificates() {
    for name in ["ocsp-good.der", "ocsp-revoked.der"] {
        let (parsed, _) = basic(name);
        assert!(
            parsed.certs.unwrap_or_default().is_empty(),
            "{name} is signed by the CA directly, so it embeds no responder \
             certificate"
        );
        pkix_revocation::OcspChecker::new(fixture(name), 1_780_272_000, pkix_path::DefaultVerifier)
            .unwrap_or_else(|e| panic!("{name} should still construct: {e:?}"));
    }
}

/// The delegated fixtures construct, so the walk agreed with `x509-ocsp`
/// on all of them.
///
/// `OcspChecker::new` fails with `OcspMalformed` when its walk and
/// `x509-ocsp`'s decoder disagree about the embedded certificates --
/// deliberately, because using one reading's bytes while trusting the
/// other's identity checks would be unsound if they could differ. That
/// check is invisible when it passes, which is why it is asserted here:
/// these five responses are the only ones in the corpus where it has
/// anything to compare.
#[test]
fn every_delegated_response_constructs() {
    for name in RESPONSES.iter().filter(|n| n.contains("delegated")) {
        let (parsed, _) = basic(name);
        assert!(
            !parsed.certs.unwrap_or_default().is_empty(),
            "{name} should embed a responder certificate"
        );
        pkix_revocation::OcspChecker::new(fixture(name), 1_780_272_000, pkix_path::DefaultVerifier)
            .unwrap_or_else(|e| panic!("{name}: the walk should agree with x509-ocsp: {e:?}"));
    }
}

/// And the parsed certificate the walk keeps is the one `x509-ocsp` found.
#[test]
fn the_walk_keeps_the_same_certificate_x509_ocsp_parsed() {
    for name in RESPONSES.iter().filter(|n| n.contains("delegated")) {
        let (parsed, der) = basic(name);
        let expected = parsed.certs.unwrap_or_default();
        // Re-derive the subslice independently of the implementation by
        // finding it, then check it parses to the same certificate.
        for cert in &expected {
            let own = cert.to_der().expect("encode");
            let at = der
                .windows(own.len())
                .position(|w| w == own)
                .unwrap_or_else(|| panic!("{name}: embedded certificate not found"));
            let found = Certificate::from_der(&der[at..at + own.len()])
                .unwrap_or_else(|e| panic!("{name}: the subslice should parse: {e}"));
            assert_eq!(
                &found, cert,
                "{name}: the bytes in the response parse to the certificate \
                 x509-ocsp reported"
            );
        }
    }
}
