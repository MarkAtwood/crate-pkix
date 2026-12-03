//! Shared harness pieces for the fuzz targets.
//!
//! # Why the verifier accepts everything
//!
//! A fuzzer will never stumble on a valid signature, so a target that
//! gates on real cryptography spends its whole budget being rejected at
//! the signature check and never reaches the code the DoS guards in
//! `pkix-path` were written for -- the pairwise duplicate scan and the
//! per-RDN AVA cap. (Not the chain-length bound: it trips above
//! `max_chain_certs`, which no mutation of a seeded certificate will
//! reach, and `cert_parse` says so rather than implying otherwise.)
//! [`AcceptAll`] returns
//! `Ok(())` without looking at anything, which is wrong for validation
//! and right for coverage.
//!
//! It means these targets cannot find a signature-verification bug.
//! They are not meant to: that is what the conformance corpora and the
//! differential oracles are for. These look for panics, unbounded
//! loops and superlinear growth.
//!
//! # Why the time is pinned
//!
//! Every target evaluates at [`NOW`] rather than the wall clock. A
//! target whose behaviour depends on the time of day produces crashes
//! that do not reproduce, which is worse than no target at all.

use std::sync::OnceLock;

use der::Decode as _;
use pkix_path::{
    AlgorithmIdentifierRef, SignatureVerifier, SubjectPublicKeyInfoRef, VerificationError,
};
use x509_cert::Certificate;

/// The moment every target validates against: 2025-01-01T00:00:00Z.
///
/// Inside the validity window of the PKITS corpus, whose certificates
/// run from 2010 to 2030, so a seeded input is not rejected for being
/// expired before it reaches anything interesting.
pub const NOW: u64 = 1_735_689_600;

/// A [`SignatureVerifier`] that verifies nothing.
///
/// See the module documentation for why this is the right choice here
/// and would be a critical defect anywhere else.
#[derive(Clone, Copy, Debug, Default)]
pub struct AcceptAll;

impl SignatureVerifier for AcceptAll {
    fn verify_signature(
        &self,
        _algorithm: AlgorithmIdentifierRef<'_>,
        _issuer_spki: SubjectPublicKeyInfoRef<'_>,
        _message: &[u8],
        _signature: &[u8],
    ) -> Result<(), VerificationError> {
        Ok(())
    }
}

/// A real certificate and its real issuer, from PKITS.
///
/// Targets that check a fuzzed revocation response need something to
/// check it *against*. Supplying a fixed, valid pair keeps the fuzzer's
/// budget on the response rather than on inventing two certificates
/// that agree with each other.
///
/// # Panics
///
/// If the vendored PKITS fixtures stop decoding, which would make every
/// iteration fail identically -- a silently useless target.
#[must_use]
pub fn pkits_pair() -> (&'static Certificate, &'static Certificate) {
    static PAIR: OnceLock<(Certificate, Certificate)> = OnceLock::new();
    let (cert, issuer) = PAIR.get_or_init(|| {
        let cert = Certificate::from_der(include_bytes!(concat!(
            "../../pkix-path/tests/pkits/certs/",
            "ValidCertificatePathTest1EE.crt"
        )))
        .expect("the vendored PKITS end-entity should decode");
        let issuer = Certificate::from_der(include_bytes!(
            "../../pkix-path/tests/pkits/certs/GoodCACert.crt"
        ))
        .expect("the vendored PKITS CA should decode");
        (cert, issuer)
    });
    (cert, issuer)
}

/// Splits one fuzz input into two, so a target that needs a pair of
/// values gets them from a single mutated buffer.
///
/// The split point is the first byte, scaled over the remainder, which
/// gives the mutator a cheap knob for moving the boundary.
#[must_use]
pub fn split_two(data: &[u8]) -> (&[u8], &[u8]) {
    match data.split_first() {
        None => (&[], &[]),
        Some((knob, rest)) => {
            let at = (usize::from(*knob) * rest.len()) / 256;
            rest.split_at(at)
        }
    }
}
