//! Which PKITS CRLs `rustls-webpki` will parse, and why it declines the rest.
//!
//! A load-bearing measurement for the comparison table (PKIX-ady7.2), not
//! a correctness test of either library.
//!
//! The comparison runs PKITS through both verifiers, and PKITS is
//! revocation-heavy: 249 of its vectors ship at least one CRL. When
//! `webpki`'s CRL parser refuses one, the harness drops it — the same
//! "no determination" treatment the other oracles give an unusable CRL
//! — and `webpki` then passes a chain `pkix-path` fails as revoked.
//!
//! Reported as a count rather than left implicit, because without it the
//! table would read as "webpki accepted 33 chains with revoked
//! certificates", which is false and unfair. What it actually did was
//! decline four CRL features, three of which RFC 5280 defines and one of
//! which (`UnsupportedCriticalExtension`) is it refusing to guess.
//! Declining delta CRLs is named in PKIX-ady7's own framing as the
//! example of a design decision not to be scored as a gap.
//!
//! The assertions pin the numbers the table quotes, so a webpki upgrade
//! that changes them fails here instead of silently making the table
//! wrong.
//!
//! Run with output:
//!
//! ```sh
//! cargo test -p pkix-difftest --features webpki-oracle \
//!   --test webpki_crl_support -- --nocapture
//! ```

#![cfg(feature = "webpki-oracle")]

use std::collections::BTreeMap;

use pkix_difftest::corpus::Corpus;
use pkix_difftest::corpus::pkits::PkitsCorpus;
use webpki::OwnedCertRevocationList;

#[test]
fn how_many_pkits_crls_webpki_parses() {
    let corpus = PkitsCorpus::load(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../pkix-path/tests/pkits"
    ))
    .expect("PKITS corpus present");

    let mut chains_with_crls = 0usize;
    let mut chains_fully_parsed = 0usize;
    let mut blobs = 0usize;
    let mut parsed = 0usize;
    let mut declined: BTreeMap<String, usize> = BTreeMap::new();

    for item in corpus.iter() {
        let chain = item.expect("PKITS vector loads").chain;
        if chain.crls.is_empty() {
            continue;
        }
        chains_with_crls += 1;
        let mut all = true;
        for der in &chain.crls {
            blobs += 1;
            match OwnedCertRevocationList::from_der(der) {
                Ok(_) => parsed += 1,
                Err(e) => {
                    all = false;
                    *declined.entry(format!("{e:?}")).or_default() += 1;
                }
            }
        }
        if all {
            chains_fully_parsed += 1;
        }
    }

    println!("PKITS vectors shipping at least one CRL: {chains_with_crls}");
    println!("  every CRL parsed by webpki:            {chains_fully_parsed}");
    println!(
        "  at least one CRL declined:             {}",
        chains_with_crls - chains_fully_parsed
    );
    println!(
        "CRL blobs: {blobs}; webpki parsed {parsed}, declined {}",
        blobs - parsed
    );
    for (reason, n) in &declined {
        println!("  {n:4}  {reason}");
    }

    // The figures the comparison table quotes.
    assert_eq!(chains_with_crls, 249, "PKITS vectors shipping a CRL");
    assert_eq!(
        chains_fully_parsed, 206,
        "vectors whose every CRL webpki parses"
    );
    assert_eq!(blobs, 626, "total CRL blobs across the corpus");
    assert_eq!(parsed, 576, "CRL blobs webpki parses");

    // Every decline is a named unsupported feature, not a parse bug. If a
    // webpki upgrade turns one of these into a generic error, the table's
    // claim that the declines are deliberate stops being supportable.
    let expected: BTreeMap<String, usize> = [
        ("BadDer", 1),
        ("MalformedExtensions", 1),
        ("UnsupportedCriticalExtension", 3),
        ("UnsupportedCrlIssuingDistributionPoint", 8),
        ("UnsupportedDeltaCrl", 10),
        ("UnsupportedIndirectCrl", 13),
        ("UnsupportedRevocationReasonsPartitioning", 14),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect();
    assert_eq!(declined, expected, "the reasons webpki declines PKITS CRLs");
}
