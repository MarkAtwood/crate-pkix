//! A minimal binary that validates one chain with `rustls-webpki`, the
//! counterpart to `size-pkix-path`.
//!
//! Built twice, from the same source, by selecting the algorithm set at
//! the Cargo level:
//!
//! * `--no-default-features --features webpki-min` — the four
//!   `webpki::ring` statics covering RSA PKCS#1 and ECDSA P-256 with
//!   SHA-256 and SHA-384, matching what `pkix-min` carries.
//! * `--no-default-features --features webpki-full` —
//!   `ALL_VERIFICATION_ALGS`.
//!
//! webpki links an algorithm because the program names its static, so
//! which slice this references is exactly what decides the difference
//! between the two builds — the same property `size-pkix-path` relies on,
//! reached by a different mechanism.
//!
//! The verdict becomes the exit code so nothing here is dead code.

use pki_types::{CertificateDer, UnixTime};
use std::time::Duration;
use webpki::{anchor_from_trusted_cert, EndEntityCert, KeyUsage};

const LEAF: &[u8] = include_bytes!("../../fixtures/rsa2048-d3/00-leaf.der");
const INTERMEDIATE: &[u8] = include_bytes!("../../fixtures/rsa2048-d3/01-intermediate.der");
const ANCHOR: &[u8] = include_bytes!("../../fixtures/rsa2048-d3/anchor.der");

/// The corpus's `validation_time` for this chain.
const NOW: u64 = 1_787_686_321;

#[cfg(feature = "webpki-full")]
static ALGS: &[&dyn pki_types::SignatureVerificationAlgorithm] = webpki::ALL_VERIFICATION_ALGS;

#[cfg(not(feature = "webpki-full"))]
static ALGS: &[&dyn pki_types::SignatureVerificationAlgorithm] = pkix_bench::wp::MIN_ALGS;

fn main() {
    let leaf_der = CertificateDer::from(LEAF);
    let anchor_der = CertificateDer::from(ANCHOR);
    let intermediates = [CertificateDer::from(INTERMEDIATE)];

    let anchors = [anchor_from_trusted_cert(&anchor_der).expect("fixture anchor should decode")];
    let leaf = EndEntityCert::try_from(&leaf_der).expect("fixture leaf should parse");
    let verdict = leaf.verify_for_usage(
        ALGS,
        &anchors,
        &intermediates,
        UnixTime::since_unix_epoch(Duration::from_secs(NOW)),
        KeyUsage::server_auth(),
        None,
        None,
    );
    println!("webpki {:?}", verdict.is_ok());
    std::process::exit(i32::from(verdict.is_err()));
}
