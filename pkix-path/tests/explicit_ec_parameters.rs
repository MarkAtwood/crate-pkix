//! A certificate whose EC key carries explicit domain parameters must
//! verify when the curve is one this crate implements.
//!
//! # The gap this covers
//!
//! RFC 5480 §2.1.1 offers two forms for an EC key's `parameters` field:
//! a `namedCurve` OID, and `specifiedCurve`, an X9.62 `SpecifiedECDomain`
//! carrying the field, coefficients, generator and order inline. RFC 3279
//! §2.3.5 permitted both, and ICAO Doc 9303 Part 12 §4.1.6.3 *requires*
//! the second for the machine-readable travel document PKI:
//!
//! > Explicit EC domain parameters MUST be used.
//!
//! `verifiers::ec_named_curve` read the field with
//! `decode_as::<ObjectIdentifier>()`, so a `SpecifiedECDomain` SEQUENCE
//! failed to decode, the curve came back `None`, and the verifier
//! reported `UnsupportedKey` -- for keys on P-256, P-384 and P-521,
//! whose arithmetic it fully implements. The curve was supported and
//! unreachable.
//!
//! Measured over `third_party/trust-stores/icao-csca/`: of 176 EC
//! certificates, 172 carry explicit parameters, and 79 of those are on a
//! curve named below. Those 79 were unverifiable for want of a curve
//! lookup rather than for want of a curve.
//!
//! # Why these two certificates
//!
//! Both are national CSCA roots from the vendored ICAO corpus, chosen
//! because each is self-signed *and* its self-signature verifies under
//! OpenSSL, which makes the certificate its own complete test vector:
//! the key that must be read and the signature that must be checked are
//! in one file, with an independent oracle agreeing it is valid.
//!
//! They are located by subject DN rather than by position, so
//! regenerating the corpus cannot silently point this test at a
//! different certificate. If a DN stops resolving the test says so
//! rather than skipping.

use der::{Decode as _, Encode as _};
use pkix_path::{DefaultVerifier, SignatureVerifier as _};
use sha2::{Digest as _, Sha256};
use std::path::PathBuf;
use x509_cert::Certificate;

/// P-521 with explicit parameters, `ecdsa-with-SHA256`: Lithuania's CSCA,
/// `CN=CSCA,O=ADIC under MOI,C=LT`.
const LITHUANIA: (&str, &str) = (
    "06c6b8ac119c4fb2f25091ab5eef54c162ac6bd8ae1de4fea4abc89709baca7f",
    "Lithuania (ADIC under MOI) CSCA, P-521",
);
/// P-256 with explicit parameters, `ecdsa-with-SHA256`: Benin's CSCA,
/// `CN=CSCA-Benin,...,C=BJ`.
/// Benin publishes three certificates under this DN. This is the root;
/// `0d87d473...` is a link certificate, signed by the previous
/// generation's key rather than its own, and pinning that one by
/// mistake produced an `InvalidSignature` that was the verifier being
/// correct about a certificate this test had no business calling
/// self-signed.
const BENIN: (&str, &str) = (
    "176f184d3a25c4c5e4a766dd983cfa1b2797f87fbbb00e8e29dfcaad7ca26dab",
    "Benin (ANIP) CSCA, P-256",
);

fn corpus() -> Vec<Certificate> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../third_party/trust-stores/icao-csca/icao-csca-cas.pem");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("vendored ICAO corpus missing at {}: {e}", path.display()));
    // Block by block, the same way `vendored_paths.rs` reads this corpus:
    // a block that `x509-cert`'s profile refuses is skipped rather than
    // fatal, so one malformed certificate cannot hide the rest.
    let mut out = Vec::new();
    let mut rest = text.as_str();
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        rest = &rest[start..];
        let end = rest
            .find("-----END CERTIFICATE-----")
            .expect("a BEGIN boundary should be followed by an END boundary")
            + "-----END CERTIFICATE-----".len();
        let (_, doc) = der::Document::from_pem(&rest[..end])
            .unwrap_or_else(|e| panic!("corpus block {}: {e}", out.len()));
        if let Ok(cert) = Certificate::from_der(doc.as_bytes()) {
            out.push(cert);
        }
        rest = &rest[end..];
    }
    out
}

/// By SHA-256 over the DER, not by subject DN.
///
/// A DN does not identify a certificate in this corpus. Lithuania
/// publishes three under `CN=CSCA,O=ADIC under MOI,C=LT` -- the P-521
/// one this test wants plus two signed `ecdsa-with-SHA1` -- so a DN
/// lookup silently picked a SHA-1 sibling, which `DefaultVerifier`
/// correctly refuses for the digest rather than the curve. The test then
/// "failed" for a reason it was not measuring.
///
/// Same hazard as the German store, where BSI dropped a `serialNumber`
/// RDN in 2019 and three generations began sharing one DN. The
/// fingerprint is the only identifier that distinguishes them.
fn by_fingerprint(certs: &[Certificate], (print, what): (&str, &str)) -> Certificate {
    certs
        .iter()
        .find(|c| {
            let der = c.to_der().expect("a parsed certificate must re-encode");
            hex(&Sha256::digest(der)) == print
        })
        .unwrap_or_else(|| {
            panic!(
                "no certificate in the vendored ICAO corpus has SHA-256 {print} \
                 ({what}); if the corpus was regenerated, re-derive the \
                 fingerprint rather than relaxing this lookup to a DN"
            )
        })
        .clone()
}

fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Verify `cert`'s own signature with its own key, which is what being a
/// self-signed root means.
fn verify_self_signature(cert: &Certificate) -> Result<(), String> {
    let tbs = cert
        .tbs_certificate()
        .to_der()
        .map_err(|e| format!("re-encoding TBSCertificate: {e}"))?;
    let spki_der = cert
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|e| format!("re-encoding SPKI: {e}"))?;
    let spki = spki::SubjectPublicKeyInfoRef::from_der(&spki_der)
        .map_err(|e| format!("decoding SPKI: {e}"))?;
    let sig = cert
        .signature()
        .as_bytes()
        .ok_or_else(|| "signature BitString is not whole bytes".to_string())?;
    DefaultVerifier
        .verify_signature(cert.signature_algorithm().into(), spki, &tbs, sig)
        .map_err(|e| format!("{e}"))
}

/// P-521 carried as explicit parameters still verifies.
#[test]
fn explicit_p521_parameters_verify() {
    let certs = corpus();
    let cert = by_fingerprint(&certs, LITHUANIA);
    verify_self_signature(&cert).unwrap_or_else(|e| {
        panic!(
            "{} is a self-signed P-521 root whose signature OpenSSL \
             accepts; this crate implements P-521, so refusing it means the \
             curve could not be identified from explicit parameters: {e}",
            LITHUANIA.1,
        )
    });
}

/// P-256 carried as explicit parameters still verifies.
#[test]
fn explicit_p256_parameters_verify() {
    let certs = corpus();
    let cert = by_fingerprint(&certs, BENIN);
    verify_self_signature(&cert).unwrap_or_else(|e| {
        panic!(
            "{} is a self-signed P-256 root whose signature OpenSSL \
             accepts; this crate implements P-256, so refusing it means the \
             curve could not be identified from explicit parameters: {e}",
            BENIN.1,
        )
    });
}

/// How much of the ICAO corpus this recovers, measured rather than
/// asserted from the curve census.
///
/// Every certificate in the corpus that is self-signed under
/// `DefaultVerifier` is counted. The number is pinned so that losing
/// explicit-parameter support again shows up as a drop here rather than
/// as two named certificates failing.
///
/// This is a floor, not a census: a certificate is counted only when it
/// is self-signed *and* on a curve with a supported digest, so link
/// certificates, SHA-1 signatures, brainpool curves and the RSA
/// majority are all excluded by construction.
#[test]
fn the_corpus_self_signature_count_does_not_regress() {
    let certs = corpus();
    let verified = certs
        .iter()
        .filter(|c| verify_self_signature(c).is_ok())
        .count();

    // Measured 2026-11-30, by disabling the fallback in
    // `ec_named_curve` and re-running: 281 before, 319 after. The fix
    // recovers 38 certificates here.
    //
    // That is fewer than the 79 corpus certificates that carry explicit
    // parameters on a supported curve, and the gap is this test's own
    // construction rather than a shortfall. A link certificate is not
    // self-signed, a SHA-1 signature is refused for its digest, and a
    // document signer is signed by its CSCA -- none of the three can be
    // counted by a self-signature check, and all three now verify
    // against their actual issuers in a way this test cannot see. 38 is
    // the floor of the effect, not its size.
    //
    // The floor leaves room for the corpus to grow or shrink; it is set
    // to catch explicit-parameter recognition being lost, which drops
    // the count straight back to 281.
    assert!(
        verified >= 300,
        "only {verified} of {} corpus certificates verify their own \
         signature; 319 did when explicit-parameter recognition landed, \
         and 281 did without it, so this looks like that recognition \
         regressing",
        certs.len(),
    );
    eprintln!(
        "self-verifying: {verified} of {} corpus certificates",
        certs.len()
    );
}

/// The SHA-1 verifier reads explicit parameters too.
///
/// `EcdsaP256Sha1Verifier` is a separate code path from
/// `DefaultVerifier`, with its own curve check and its own key
/// construction, and it had the same defect. Worse, after
/// `ec_named_curve` learned to read explicit parameters the two halves
/// disagreed: the curve check passed and key construction then failed,
/// reporting a malformed key for a key that is not malformed.
///
/// This is Russia's CSCA: P-256, explicit parameters,
/// `ecdsa-with-SHA1`, self-signed, and with a conformant
/// `signatureAlgorithm` carrying no `parameters` field.
///
/// That last clause is why it is Russia rather than Lithuania. The
/// obvious candidate -- Lithuania's P-256 generation, `06db7bf3...` --
/// also deviates from RFC 5758 §3.2 by carrying a `parameters` field on
/// an ECDSA signature algorithm, which this crate refuses outright. A
/// test using it would have been measuring two deviations at once and
/// failing on the one it was not about. 17 certificates across the ICAO
/// and German corpora do this, 4 of Germany's 23 among them; whether
/// refusing them is right is a separate question from this one.
#[test]
fn explicit_parameters_verify_under_the_sha1_verifier() {
    let certs = corpus();
    let cert = by_fingerprint(
        &certs,
        (
            "2e5f4e964e199c0904e12dacc09f80f0ff51955f942cba9f85ddcdb3dd7e383e",
            "Russia (FSUE STC Atlas) CSCA, P-256, ecdsa-with-SHA1",
        ),
    );
    let tbs = cert.tbs_certificate().to_der().expect("re-encodes");
    let spki_der = cert
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .expect("re-encodes");
    let spki = spki::SubjectPublicKeyInfoRef::from_der(&spki_der).expect("decodes");
    let sig = cert.signature().as_bytes().expect("whole bytes");
    pkix_path::EcdsaP256Sha1Verifier
        .verify_signature(cert.signature_algorithm().into(), spki, &tbs, sig)
        .expect(
            "a self-signed P-256 root signed ecdsa-with-SHA1 over explicit              parameters must verify under the opt-in SHA-1 verifier",
        );
}
