//! Do two independent signature implementations agree about the same
//! signature?
//!
//! Until `PKIX-hbzo.4` that question could not be asked. `pkix-difftest`
//! varied which of `pkix-path`'s crypto features were enabled, and
//! `PKIX-hbzo.2` deleted the baseline claiming to be a second
//! configuration, because every configuration was RustCrypto and
//! enabling a different curve does not vary who does the arithmetic.
//!
//! This runs every certificate signature in two corpora through
//! `pkix-path`'s [`DefaultVerifier`] (RustCrypto) and through
//! [`RingVerifier`] (ring: BoringSSL-derived, hand-written assembly, no
//! shared code), and reports the four possible outcomes separately.
//!
//! # The outcome that is a bug, and the three that are not
//!
//! - **AGREE-VALID / AGREE-INVALID** — both accept, or both reject. What
//!   should happen.
//! - **RING-CANNOT** — ring has no verifier for the algorithm or curve.
//!   Expected and common: no P-521, Brainpool, GOST, SM2, Ed448, Ed521,
//!   ML-DSA, SHA-1 or RIPEMD-160. Counted apart on purpose, because
//!   folding it into disagreements would bury the real thing under
//!   hundreds of capability gaps.
//! - **DISAGREE** — one says the signature verifies and the other says
//!   it does not. At most one of them is right. This is the finding the
//!   dimension exists for, and the test fails on it.
//!
//! A `DISAGREE` is not automatically a `pkix-path` bug -- ring could be
//! the wrong one -- but it is always a bug in somebody, and it is never
//! something to fold into an existing bucket.

use std::collections::HashMap;
use std::path::Path;

use der::referenced::OwnedToRef as _;
use der::{Decode as _, Encode as _};
use pkix_difftest::ring_verifier::RingVerifier;
use pkix_path::{DefaultVerifier, SignatureVerifier, VerificationErrorKind};
use x509_cert::Certificate;

#[derive(Default, Debug)]
struct Tally {
    agree_valid: usize,
    agree_invalid: usize,
    ring_cannot: usize,
    disagree: Vec<String>,
    /// Signature-algorithm OID -> how many comparisons it cost, for the
    /// pairs where one side declined. This is the capability gap made
    /// legible: without it "1,838 one-cannot" is a number nobody can
    /// act on, and the question of whether a whole-harness run under
    /// ring would mean anything cannot be answered.
    cannot_by_alg: HashMap<String, usize>,
}

/// Every certificate under `dir`, recursively: DER single certificates
/// and multi-certificate PEM bundles alike.
fn load_certs(dir: &Path) -> Vec<(String, Certificate)> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(load_certs(&path));
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        // DER first: a PEM file is not valid DER, so the order is
        // unambiguous and neither needs the extension to be trusted.
        if let Ok(cert) = Certificate::from_der(&bytes) {
            out.push((name, cert));
        } else if let Ok(chain) = Certificate::load_pem_chain(&bytes) {
            for (i, cert) in chain.into_iter().enumerate() {
                out.push((format!("{name}[{i}]"), cert));
            }
        }
    }
    out
}

/// Compare the two verifiers over every certificate whose issuer is
/// present in the same corpus.
fn compare(certs: &[(String, Certificate)], tally: &mut Tally) {
    // Subject DN -> that subject's SPKI, so an issuer can be found. A DN
    // can name several different certificates, which is why every
    // candidate key is tried and a signature counts as verified if ANY
    // of them accepts it -- the same thing path building does.
    let mut by_subject: HashMap<Vec<u8>, Vec<&Certificate>> = HashMap::new();
    for (_, cert) in certs {
        if let Ok(dn) = cert.tbs_certificate().subject().to_der() {
            by_subject.entry(dn).or_default().push(cert);
        }
    }

    for (name, cert) in certs {
        let tbs = cert.tbs_certificate();
        let Ok(issuer_dn) = tbs.issuer().to_der() else {
            continue;
        };
        let Some(candidates) = by_subject.get(&issuer_dn) else {
            continue;
        };
        let Ok(message) = tbs.to_der() else { continue };
        let Some(sig) = cert.signature().as_bytes() else {
            continue;
        };
        let algorithm = cert.signature_algorithm().owned_to_ref();

        for issuer in candidates {
            let spki = issuer
                .tbs_certificate()
                .subject_public_key_info()
                .owned_to_ref();

            let rust = DefaultVerifier.verify_signature(algorithm, spki.clone(), &message, sig);
            let ring = RingVerifier.verify_signature(algorithm, spki, &message, sig);

            let ring_cannot = matches!(
                ring.as_ref().err().map(pkix_path::VerificationError::kind),
                Some(
                    VerificationErrorKind::UnsupportedAlgorithm
                        | VerificationErrorKind::UnsupportedKey
                        | VerificationErrorKind::MalformedKey
                )
            );
            let rust_cannot = matches!(
                rust.as_ref().err().map(pkix_path::VerificationError::kind),
                Some(
                    VerificationErrorKind::UnsupportedAlgorithm
                        | VerificationErrorKind::UnsupportedKey
                        | VerificationErrorKind::MalformedKey
                )
            );

            // Only compare where BOTH implementations claim to be able to
            // answer. Either side saying "not mine" is a capability gap.
            if ring_cannot || rust_cannot {
                tally.ring_cannot += 1;
                // Which side declined, and with which kind. Without this
                // a row like "42 sha256WithRSA" cannot be told apart
                // from a bug in this verifier's algorithm mapping.
                let side = match (rust_cannot, ring_cannot) {
                    (true, true) => "both".to_string(),
                    (true, false) => format!(
                        "RustCrypto={:?}",
                        rust.as_ref().err().map(pkix_path::VerificationError::kind)
                    ),
                    (false, true) => format!(
                        "ring={:?}",
                        ring.as_ref().err().map(pkix_path::VerificationError::kind)
                    ),
                    (false, false) => unreachable!("guarded by the branch condition"),
                };
                *tally
                    .cannot_by_alg
                    .entry(format!("{} {side}", cert.signature_algorithm().oid))
                    .or_default() += 1;
                continue;
            }

            match (rust.is_ok(), ring.is_ok()) {
                (true, true) => tally.agree_valid += 1,
                (false, false) => tally.agree_invalid += 1,
                (r, g) => tally.disagree.push(format!(
                    "{name}: sigalg {} -- RustCrypto says {}, ring says {}",
                    cert.signature_algorithm().oid,
                    if r { "VALID" } else { "invalid" },
                    if g { "VALID" } else { "invalid" },
                )),
            }
        }
    }
}

/// Spell out the OIDs in the gap report, so a reader does not have to
/// look them up to see whether the gap is exotic or mainstream.
fn name_of(oid: &str) -> &'static str {
    match oid {
        "1.2.840.113549.1.1.5" => "sha1WithRSA (ring: none)",
        "1.3.14.3.2.29" => "sha1WithRSA-OIW (ring: none)",
        "1.2.840.10045.4.1" => "ecdsa-with-SHA1 (ring: none)",
        "1.2.840.113549.1.1.4" => "md5WithRSA (ring: none)",
        "1.2.840.113549.1.1.2" => "md2WithRSA (ring: none)",
        "1.2.840.113549.1.1.10" => "RSASSA-PSS (ring: only salt == digest length)",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512 (ring: none)",
        "1.3.101.113" => "Ed448 (ring: none)",
        "1.2.643.7.1.1.3.2" | "1.2.643.7.1.1.3.3" => "GOST R 34.10-2012 (ring: none)",
        "1.2.156.10197.1.501" => "SM2-with-SM3 (ring: none)",
        "1.3.36.3.3.1.2" => "ripemd160WithRSA (ring: none)",
        _ => "",
    }
}

#[test]
fn rustcrypto_and_ring_agree_on_every_signature_both_can_read() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut tally = Tally::default();

    let pkits = load_certs(&root.join("pkix-path/tests/pkits/certs"));
    assert!(
        pkits.len() > 300,
        "PKITS corpus should be ~405 certificates, found {}",
        pkits.len()
    );
    compare(&pkits, &mut tally);

    // 3,527 real-world certificates across 56 bundles, which is where
    // the algorithm spread lives: the trust stores carry RSA 2048/4096
    // and ECDSA P-256/P-384 roots, while PKITS is 1024-bit RSA almost
    // throughout. Roots are self-signed, so each one's issuer is itself
    // and the subject lookup finds it.
    let stores = load_certs(&root.join("third_party/trust-stores"));
    assert!(
        stores.len() > 1000,
        "trust-store corpus should be thousands of certificates, found {}",
        stores.len()
    );
    compare(&stores, &mut tally);

    eprintln!(
        "two implementations over {} PKITS + {} trust-store certificates:\n  \
         agree-valid   {}\n  agree-invalid {}\n  \
         one-cannot    {}\n  DISAGREE      {}",
        pkits.len(),
        stores.len(),
        tally.agree_valid,
        tally.agree_invalid,
        tally.ring_cannot,
        tally.disagree.len()
    );

    let mut gaps: Vec<_> = tally.cannot_by_alg.iter().collect();
    gaps.sort_by(|a, b| b.1.cmp(a.1));
    eprintln!("  algorithms one side declined, by comparison count:");
    for (oid, n) in gaps {
        eprintln!("    {n:>6}  {oid}  {}", name_of(oid));
    }

    assert!(
        tally.agree_valid > 100,
        "the comparison compared almost nothing: agree_valid={}, one-cannot={}. \
         A test that exercises no signatures passes for the wrong reason.",
        tally.agree_valid,
        tally.ring_cannot
    );

    assert!(
        tally.disagree.is_empty(),
        "two independent implementations disagree about {} signature(s); \
         at most one of them is right:\n{}",
        tally.disagree.len(),
        tally.disagree.join("\n")
    );
}
