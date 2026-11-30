//! Which self-signed certificates in the vendored stores does this build
//! fail to verify, and does OpenSSL disagree?
//!
//! Counting our own successes proves nothing on its own. This prints a
//! verdict per certificate so it can be correlated against an
//! independent oracle; the companion assertion below is the part that
//! fails CI.

use der::{Decode as _, Encode as _};
use pkix_path::{DefaultVerifier, SignatureVerifier as _, VerificationErrorKind};
use std::path::PathBuf;
use x509_cert::Certificate;

fn stores_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../third_party/trust-stores")
}

/// Each certificate with the DER it was parsed from.
///
/// The bytes matter. `TBSCertificate::to_der()` re-encodes, and a
/// certificate whose DER does not round-trip byte-for-byte then fails
/// its own signature check for a reason that has nothing to do with the
/// signature. Germany's `3R-CA 1:PN` through `7R-CA 1:PN` are exactly
/// that: multi-valued RDNs carrying hex-escaped attribute values, which
/// `x509-cert` does not reproduce identically.
///
/// `pkix_path::tbs_der_slice` takes the signed bytes out of the original
/// DER instead, which is what `validate_path` does whenever the caller
/// still holds them. An earlier version of this file re-encoded and
/// reported five German roots as failures that verify perfectly well.
fn store_certs(store: &str) -> Vec<(Certificate, Vec<u8>)> {
    let dir = stores_dir().join(store);
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return out;
    };
    let mut pems: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "pem"))
        .collect();
    pems.sort();
    for path in pems {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let mut rest = text.as_str();
        while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
            rest = &rest[start..];
            let Some(e) = rest.find("-----END CERTIFICATE-----") else {
                break;
            };
            let end = e + "-----END CERTIFICATE-----".len();
            if let Ok((_, doc)) = der::Document::from_pem(&rest[..end])
                && let Ok(c) = Certificate::from_der(doc.as_bytes())
            {
                out.push((c, doc.as_bytes().to_vec()));
            }
            rest = &rest[end..];
        }
    }
    out
}

fn self_issued(cert: &Certificate) -> bool {
    cert.tbs_certificate().subject() == cert.tbs_certificate().issuer()
}

fn outcome(cert: &Certificate, der_bytes: &[u8]) -> Result<(), VerificationErrorKind> {
    // The ORIGINAL signed bytes, never a re-encoding.
    let Ok(tbs) = pkix_path::tbs_der_slice(der_bytes) else {
        return Err(VerificationErrorKind::MalformedKey);
    };
    let Ok(spki_der) = cert.tbs_certificate().subject_public_key_info().to_der() else {
        return Err(VerificationErrorKind::MalformedKey);
    };
    let Ok(spki) = spki::SubjectPublicKeyInfoRef::from_der(&spki_der) else {
        return Err(VerificationErrorKind::MalformedKey);
    };
    let Some(sig) = cert.signature().as_bytes() else {
        return Err(VerificationErrorKind::MalformedKey);
    };
    DefaultVerifier
        .verify_signature(cert.signature_algorithm().into(), spki, tbs, sig)
        .map_err(|e| e.kind())
}

/// Print a verdict for every self-issued certificate in every store.
///
/// `cargo test -p pkix-path --all-features --test every_root_verifies \
///   -- --nocapture` and correlate the `UNSUPPORTED` lines with OpenSSL.
#[test]
fn report_self_issued_outcomes() {
    let Ok(entries) = std::fs::read_dir(stores_dir()) else {
        eprintln!("no vendored stores");
        return;
    };
    let mut stores: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| !n.starts_with("__"))
        .collect();
    stores.sort();

    let mut totals = (0usize, 0usize, 0usize, 0usize, 0usize);
    for store in &stores {
        let certs = store_certs(store);
        let mut ok = 0;
        let mut unsup_key = 0;
        let mut unsup_alg = 0;
        let mut malformed = 0;
        let mut invalid = 0;
        for (i, (cert, der_bytes)) in certs.iter().enumerate() {
            if !self_issued(cert) {
                continue;
            }
            match outcome(cert, der_bytes) {
                Ok(()) => ok += 1,
                Err(VerificationErrorKind::UnsupportedKey) => {
                    unsup_key += 1;
                    eprintln!(
                        "UNSUPPORTED-KEY {store}[{i}] {}",
                        cert.tbs_certificate().subject()
                    );
                }
                Err(VerificationErrorKind::UnsupportedAlgorithm) => {
                    unsup_alg += 1;
                    eprintln!(
                        "UNSUPPORTED-ALG {store}[{i}] {}",
                        cert.tbs_certificate().subject()
                    );
                }
                Err(VerificationErrorKind::MalformedKey) => malformed += 1,
                Err(_) => invalid += 1,
            }
        }
        if ok + unsup_key + unsup_alg + malformed + invalid > 0 {
            eprintln!(
                "{store:20} self-issued: ok={ok} unsup_key={unsup_key} \
                 unsup_alg={unsup_alg} malformed={malformed} invalid={invalid}"
            );
        }
        totals.0 += ok;
        totals.1 += unsup_key;
        totals.2 += unsup_alg;
        totals.3 += malformed;
        totals.4 += invalid;
    }
    eprintln!(
        "\nTOTAL self-issued: ok={} unsup_key={} unsup_alg={} malformed={} invalid={}",
        totals.0, totals.1, totals.2, totals.3, totals.4
    );
}

/// The nine German qualified-signature roots verify, bar two whose DER
/// is actually wrong.
///
/// `third_party/trust-stores/eu-eidas/` carries nine self-issued roots
/// signed `ripemd160WithRSA` (1.3.36.3.3.1.2, the Teletrust arc): the
/// German CAs `3R-CA 1:PN` through `11R-CA 1:PN`, from the
/// Regulierungsbehoerde fuer Telekommunikation und Post and later the
/// Bundesnetzagentur. OpenSSL verifies all nine. Before
/// `RsaPkcs1v15Ripemd160Verifier` this crate verified none, for no
/// better reason than that nothing modern emits the digest.
///
/// Seven now verify. The two that do not are the one case in this whole
/// census where the **certificate** is wrong rather than this build
/// being fussy, and the distinction is worth a test of its own:
///
/// `3R-CA` and `4R-CA` encode their RSA public exponent 0xC0000001 as
/// `02 04 C0 00 00 01` -- INTEGER, length four, no leading zero. The top
/// bit is set, so that is a **negative** DER INTEGER, and an RSA
/// exponent cannot be negative. The canonical form is
/// `02 05 00 C0 00 00 01`, which is exactly what `5R-CA`, `6R-Ca` and
/// `7R-CA` carry for the same value. So this is not a house style; it is
/// two certificates out of nine from the same issuer getting it wrong
/// while the others get it right.
///
/// OpenSSL reads the negative integer as positive and moves on. The
/// `der` crate refuses it, and this test pins that refusal rather than
/// papering over it: every other refusal this workspace removed today
/// was about an encoding we disliked or a primitive we had not
/// implemented, and this one is about a value that does not mean what it
/// says.
#[cfg(feature = "rsa-ripemd160")]
#[test]
fn the_german_qualified_signature_roots_verify() {
    let ripemd = der::asn1::ObjectIdentifier::new_unwrap("1.3.36.3.3.1.2");
    let mut verified = 0;
    let mut malformed_key = 0;
    for (cert, der_bytes) in store_certs("eu-eidas") {
        if cert.signature_algorithm().oid != ripemd || !self_issued(&cert) {
            continue;
        }
        match outcome(&cert, &der_bytes) {
            Ok(()) => verified += 1,
            Err(VerificationErrorKind::MalformedKey) => malformed_key += 1,
            Err(other) => panic!(
                "{} should verify or be a malformed key, not {other:?}",
                cert.tbs_certificate().subject()
            ),
        }
    }
    assert_eq!(
        verified, 7,
        "7 of the 9 ripemd160WithRSA roots should verify; before this \
         verifier existed none could",
    );
    assert_eq!(
        malformed_key, 2,
        "2 should report a malformed key: 3R-CA and 4R-CA encode the RSA \
         exponent 0xC0000001 as a NEGATIVE DER INTEGER, `02 04 C0 00 00 \
         01`, where their siblings carry the canonical `02 05 00 C0 00 \
         00 01`",
    );
}
