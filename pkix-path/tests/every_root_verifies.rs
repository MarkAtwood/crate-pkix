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

/// All nine German qualified-signature roots verify.
///
/// `third_party/trust-stores/eu-eidas/` carries nine self-issued roots
/// signed `ripemd160WithRSA` (1.3.36.3.3.1.2, the Teletrust arc): the
/// German CAs `3R-CA 1:PN` through `11R-CA 1:PN`, from the
/// Regulierungsbehoerde fuer Telekommunikation und Post and later the
/// Bundesnetzagentur. Before `RsaPkcs1v15Ripemd160Verifier` this crate
/// verified none of them, for no better reason than that nothing modern
/// emits the digest.
///
/// Seven verified as soon as the digest existed. The last two needed
/// `rsa-noncanonical-key` as well, because `3R-CA` and `4R-CA` encode
/// their RSA public exponent 0xC0000001 as `02 04 C0 00 00 01` --
/// INTEGER, length four, no leading zero, so as written it denotes a
/// negative number. Their siblings `5R-CA`, `6R-Ca` and `7R-CA` carry
/// the identical value correctly as `02 05 00 C0 00 00 01`, so it was an
/// encoder bug in the first two certificates of the series, fixed by
/// March 2000.
///
/// With the feature off the two are refused as malformed keys, which is
/// also correct: the encoding really is wrong. The feature decides
/// whether this build reads what was meant or only what was written.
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
    #[cfg(feature = "rsa-noncanonical-key")]
    {
        assert_eq!(
            verified, 9,
            "all 9 ripemd160WithRSA roots should verify once a non-minimal \
             RSA INTEGER is readable",
        );
        assert_eq!(malformed_key, 0, "none should remain a malformed key");
    }
    #[cfg(not(feature = "rsa-noncanonical-key"))]
    {
        assert_eq!(
            verified, 7,
            "7 of the 9 verify on the digest alone; 3R-CA and 4R-CA need \
             `rsa-noncanonical-key` for their negatively-encoded exponent",
        );
        assert_eq!(
            malformed_key, 2,
            "3R-CA and 4R-CA encode the exponent 0xC0000001 as a NEGATIVE \
             DER INTEGER, `02 04 C0 00 00 01`",
        );
    }
}

/// What the lenient parse forgave, reported rather than swallowed.
///
/// `rsa_public_key_lenient` returns the deviation beside the key so a
/// caller can learn what was tolerated. This pins both directions
/// against the four real certificates that need it, because a lenient
/// parser that cannot say what it forgave is indistinguishable from one
/// that is simply wrong.
///
/// Austria pads and Germany truncates, which is why both variants
/// exist: `a-sign Premium CA` and `a-sign uni` encode the exponent 3 as
/// `02 04 00 00 00 03`, three octets more than DER allows, while
/// `3R-CA` and `4R-CA` omit the one octet their exponent requires.
#[cfg(all(feature = "rsa-noncanonical-key", feature = "rsa-ripemd160"))]
#[test]
fn the_lenient_parse_reports_what_it_forgave() {
    use pkix_path::RsaKeyDeviation;

    let mut non_minimal = 0;
    let mut negative = 0;
    let mut clean = 0;
    for (cert, _) in store_certs("eu-eidas") {
        if !self_issued(&cert) {
            continue;
        }
        let Ok(spki_der) = cert.tbs_certificate().subject_public_key_info().to_der() else {
            continue;
        };
        let Ok(spki) = spki::SubjectPublicKeyInfoRef::from_der(&spki_der) else {
            continue;
        };
        match pkix_path::rsa_public_key_lenient(&spki) {
            Ok((_, Some(RsaKeyDeviation::NonMinimalInteger))) => non_minimal += 1,
            Ok((_, Some(RsaKeyDeviation::NegativeInteger))) => negative += 1,
            Ok((_, None)) => clean += 1,
            Err(_) => {}
        }
    }
    assert_eq!(
        non_minimal, 2,
        "a-sign Premium CA and a-sign uni pad the exponent 3 to `02 04 00 \
         00 00 03`",
    );
    assert_eq!(
        negative, 2,
        "3R-CA and 4R-CA omit the leading zero their 0xC0000001 exponent \
         needs",
    );
    assert!(
        clean > 400,
        "the overwhelming majority of this store's RSA keys are canonical \
         and must report no deviation at all; got {clean}",
    );
}

/// For every self-issued certificate that fails, is there another
/// certificate in the same store whose key verifies it?
///
/// A self-issued certificate that does not verify against its own key is
/// usually a **link certificate**: same DN, new key, signed by the
/// previous generation. Saying so about 155 certificates is a claim, not
/// an observation, so this resolves each one against every other key in
/// its store and reports which ones nothing can explain.
#[test]
fn resolve_the_failures_against_every_other_key() {
    let Ok(entries) = std::fs::read_dir(stores_dir()) else {
        return;
    };
    let mut stores: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| !n.starts_with("__"))
        .collect();
    stores.sort();

    let mut linked = 0usize;
    let mut orphan = 0usize;
    for store in &stores {
        let certs = store_certs(store);
        let spkis: Vec<Vec<u8>> = certs
            .iter()
            .map(|(c, _)| {
                c.tbs_certificate()
                    .subject_public_key_info()
                    .to_der()
                    .unwrap_or_default()
            })
            .collect();
        for (i, (cert, der_bytes)) in certs.iter().enumerate() {
            if !self_issued(cert) || outcome(cert, der_bytes).is_ok() {
                continue;
            }
            let Ok(tbs) = pkix_path::tbs_der_slice(der_bytes) else {
                continue;
            };
            let Some(sig) = cert.signature().as_bytes() else {
                continue;
            };
            let mut found = None;
            for (j, spki_der) in spkis.iter().enumerate() {
                if j == i || spki_der.is_empty() {
                    continue;
                }
                let Ok(spki) = spki::SubjectPublicKeyInfoRef::from_der(spki_der) else {
                    continue;
                };
                if DefaultVerifier
                    .verify_signature(cert.signature_algorithm().into(), spki, tbs, sig)
                    .is_ok()
                {
                    found = Some(j);
                    break;
                }
            }
            match found {
                Some(_) => linked += 1,
                None => {
                    orphan += 1;
                    // Keyed on SHA-256 over the DER, not on an index:
                    // this file skips blocks that do not parse, so its
                    // indices do not match a naive re-read of the same
                    // PEM. Correlating an index across two tools is how
                    // one nearly reports a bug about the wrong
                    // certificate.
                    let print = {
                        use sha2::{Digest as _, Sha256};
                        Sha256::digest(der_bytes)
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect::<String>()
                    };
                    eprintln!(
                        "ORPHAN {store} {print} {} / {}",
                        cert.signature_algorithm().oid,
                        cert.tbs_certificate().subject()
                    );
                }
            }
        }
    }
    eprintln!("\nLINKED (another key in the store verifies it): {linked}");
    eprintln!("ORPHAN (nothing in the store explains it):     {orphan}");
}

/// Diagnostic: the exact error for the certificates OpenSSL verifies and
/// this build does not.
#[test]
#[ignore = "diagnostic, run explicitly"]
fn probe_openssl_disagreements() {
    const PRINTS: &[(&str, &str)] = &[
        ("c34c5df53080078ffe45", "CCA India 2015 SPL"),
        ("1a16d64a2a8e82088935", "a-sign Premium CA"),
        ("6132c80eaf5e66e91f4a", "a-sign uni"),
        ("159d3653d94c1d3840af", "Infineon FIDO CA"),
    ];
    let Ok(entries) = std::fs::read_dir(stores_dir()) else {
        return;
    };
    let mut stores: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| !n.starts_with("__"))
        .collect();
    stores.sort();
    for store in &stores {
        for (cert, der_bytes) in store_certs(store) {
            use sha2::{Digest as _, Sha256};
            let fp: String = Sha256::digest(&der_bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let Some((_, name)) = PRINTS.iter().find(|(p, _)| fp.starts_with(p)) else {
                continue;
            };
            let unused = cert.signature().as_bytes().is_none();
            let full = {
                let tbs = pkix_path::tbs_der_slice(&der_bytes).expect("slice");
                let spki_der = cert
                    .tbs_certificate()
                    .subject_public_key_info()
                    .to_der()
                    .expect("re-encode");
                let spki = spki::SubjectPublicKeyInfoRef::from_der(&spki_der).expect("decode");
                let sig = cert.signature().as_bytes().unwrap_or_default();
                DefaultVerifier
                    .verify_signature(cert.signature_algorithm().into(), spki, tbs, sig)
                    .err()
                    .map(|e| format!("{e:?}"))
                    .unwrap_or_else(|| "Ok".into())
            };
            eprintln!("DISAGREE {name:22} {store:19} unused={unused} -> {full}");
        }
    }
}
