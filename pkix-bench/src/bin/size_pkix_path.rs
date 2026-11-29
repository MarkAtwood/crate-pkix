//! A minimal binary that validates one chain with `pkix-path`, for
//! measuring what the verifier adds to a program's size.
//!
//! Built twice, from the same source, by selecting the algorithm set at
//! the Cargo level:
//!
//! * `--no-default-features --features pkix-min` — RSA and ECDSA P-256.
//! * `--no-default-features --features pkix-full` — every RustCrypto
//!   backend the crate ships, which is what a plain dependency on
//!   `pkix-path` activates.
//!
//! `DefaultVerifier` dispatches on the certificate's algorithm OID, so
//! every backend compiled in is referenced from that dispatch and is
//! linked whether or not this chain uses it. That is the property the
//! two builds rely on: the difference between them is the backends, not
//! what this chain happens to exercise.
//!
//! The verdict becomes the exit code so nothing here is dead code.

use der::Decode as _;
use pkix_path::{DefaultVerifier, TrustAnchor, ValidationPolicy};
use x509_cert::Certificate;

const LEAF: &[u8] = include_bytes!("../../fixtures/rsa2048-d3/00-leaf.der");
const INTERMEDIATE: &[u8] = include_bytes!("../../fixtures/rsa2048-d3/01-intermediate.der");
const ANCHOR: &[u8] = include_bytes!("../../fixtures/rsa2048-d3/anchor.der");

/// The corpus's `validation_time` for this chain.
const NOW: u64 = 1_787_686_321;

fn main() {
    let chain = [
        Certificate::from_der(LEAF).expect("fixture leaf should parse"),
        Certificate::from_der(INTERMEDIATE).expect("fixture intermediate should parse"),
    ];
    let anchor =
        TrustAnchor::from_cert(Certificate::from_der(ANCHOR).expect("fixture anchor should parse"))
            .expect("fixture anchor should meet the CA profile");

    let policy = ValidationPolicy::new(NOW);
    let verdict = pkix_path::validate_path(&chain, &[anchor], &policy, &DefaultVerifier);
    println!("pkix-path {:?}", verdict.is_ok());
    std::process::exit(i32::from(verdict.is_err()));
}
