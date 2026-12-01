//! The US Federal PKI's own cross-certificate bundles, as published.
//!
//! Fixtures: `third_party/fpki-bundles/` (generator: `gen.py` there).
//! Vendored rather than fetched, and pinned by SHA-256 over the DER,
//! because `repo.fpki.gov` serves live data over plain HTTP.
//!
//! The synthetic bridge fixtures elsewhere in this crate approximate a
//! topology; this file asserts the approximation matches what the
//! government actually serves. Two same-name shapes live in these two
//! bundles and they are **not the same problem**:
//!
//! - **Cross-certification.** `caCertsIssuedTofcpcag2.p7c` holds two
//!   certificates with subject `CN = Federal Common Policy CA G2`
//!   carrying the *same* public key, issued by Federal Bridge CA G4 and
//!   G5 respectively. A builder picks by which issuer it can reach.
//! - **Key rollover.** `caCertsIssuedByfcpcag2.p7c` holds three with
//!   subject `OU = Entrust Managed Services Root CA` carrying *three
//!   different* public keys. A builder picks by which key verifies the
//!   child.
//!
//! A fixture conflating them would exercise neither. See PKIX-xj81.

use std::collections::BTreeMap;
use std::path::PathBuf;

use x509_cert::Certificate;
use x509_cert::der::{Decode as _, Document, Encode as _};

/// Every vendored certificate, in fingerprint order as the generator
/// wrote them. Deliberately NOT keyed by subject name: that ambiguity
/// is what this corpus exists to demonstrate.
///
/// `Document::from_pem` is the same route `pkix-truststore`'s root
/// program tests take, so the bytes are unwrapped without a re-encode.
fn corpus() -> Vec<Certificate> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../third_party/fpki-bundles/fpki-bundles.pem");
    let pem =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));

    let mut out = Vec::new();
    let mut rest = pem.as_str();
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        let after = &rest[start..];
        let end = after
            .find("-----END CERTIFICATE-----")
            .expect("terminated PEM block")
            + "-----END CERTIFICATE-----".len();
        let (_, doc) = Document::from_pem(&after[..end]).expect("PEM block must decode");
        out.push(Certificate::from_der(doc.as_bytes()).expect("vendored certificate parses"));
        rest = &after[end..];
    }
    out
}

fn subject_of(c: &Certificate) -> String {
    c.tbs_certificate().subject().to_string()
}

fn spki_der(c: &Certificate) -> Vec<u8> {
    c.tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .expect("SPKI re-encodes")
}

#[test]
fn the_corpus_is_the_size_its_generator_pinned() {
    let certs = corpus();
    assert_eq!(
        certs.len(),
        16,
        "2 from the issuedTo bundle and 14 from issuedBy; a change here is \
         news about the Federal PKI, not a test to adjust"
    );
}

/// Cross-certification: one key, one name, two issuers.
#[test]
fn fcpca_g2_appears_twice_with_one_key_and_two_issuers() {
    let certs = corpus();
    let g2: Vec<_> = certs
        .iter()
        .filter(|c| subject_of(c).contains("Federal Common Policy CA G2"))
        .collect();
    assert_eq!(g2.len(), 2, "the issuedTo bundle's cross-certificate pair");

    // Same subject, same key -- so a builder cannot tell them apart by
    // either, which is the whole difficulty.
    assert_eq!(subject_of(g2[0]), subject_of(g2[1]));
    assert_eq!(
        spki_der(g2[0]),
        spki_der(g2[1]),
        "cross-certification certifies the SAME key; if these differ the \
         corpus has become a rollover case and this test is mislabelled"
    );

    // Different issuers is the only thing that distinguishes them.
    let mut issuers: Vec<String> = g2
        .iter()
        .map(|c| c.tbs_certificate().issuer().to_string())
        .collect();
    issuers.sort();
    assert_eq!(issuers.len(), 2);
    assert_ne!(
        issuers[0], issuers[1],
        "two bridges, two cross-certificates"
    );
    assert!(
        issuers.iter().any(|i| i.contains("Federal Bridge CA G4")),
        "expected the G4-issued cross-certificate; got {issuers:?}"
    );
    assert!(
        issuers.iter().any(|i| i.contains("Federal Bridge CA G5")),
        "expected the G5-issued cross-certificate; got {issuers:?}"
    );
}

/// Key rollover: one name, three keys. The other same-name shape, and a
/// builder resolves it differently.
#[test]
fn entrust_managed_services_appears_three_times_with_three_keys() {
    let certs = corpus();
    let entrust: Vec<_> = certs
        .iter()
        .filter(|c| subject_of(c).contains("Entrust Managed Services Root CA"))
        .collect();
    assert_eq!(entrust.len(), 3, "the issuedBy bundle's rollover triple");

    let mut keys: Vec<Vec<u8>> = entrust.iter().map(|c| spki_der(c)).collect();
    keys.sort();
    keys.dedup();
    assert_eq!(
        keys.len(),
        3,
        "three distinct keys under one name is what makes this rollover \
         rather than cross-certification"
    );
}

/// The property that makes the whole corpus worth vendoring: subject
/// name is not a key here, so any code selecting a certificate by name
/// alone has more than one answer available.
#[test]
fn subject_names_do_not_uniquely_identify_certificates() {
    let certs = corpus();
    let mut by_subject: BTreeMap<String, usize> = BTreeMap::new();
    for c in certs.iter() {
        *by_subject.entry(subject_of(c)).or_default() += 1;
    }
    let ambiguous: Vec<_> = by_subject.iter().filter(|&(_, n)| *n > 1).collect();
    assert!(
        !ambiguous.is_empty(),
        "a corpus with no name collisions would not exercise what this one \
         is for"
    );
    assert_eq!(
        certs.len() - by_subject.len(),
        3,
        "16 certificates under 13 distinct subjects: one duplicate from the \
         cross-certificate pair and two from the rollover triple"
    );
}
