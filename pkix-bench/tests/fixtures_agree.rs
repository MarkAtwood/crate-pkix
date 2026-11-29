//! The chain table in `src/lib.rs` says the same thing as the fixtures.
//!
//! `CHAINS` hard-codes each chain's validation time so the benchmark needs
//! no date library and reads no files. That is a copy of what
//! `scripts/extract-fixtures.py` wrote into each `meta.json`, and a copy
//! is a thing that goes stale: re-running the extractor after the corpus
//! updates a captured chain would move the fixtures and leave the table
//! behind, and the benchmark would then validate at the wrong instant --
//! most likely reporting the error path's timings as if they were the
//! success path's.

use pkix_bench::CHAINS;
use std::path::PathBuf;

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

fn meta(name: &str) -> serde_json::Value {
    let path = fixtures_dir().join(name).join("meta.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path:?}: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {path:?}: {e}"))
}

/// Every chain's validation time and certificate count match its
/// `meta.json`.
#[test]
fn the_table_matches_the_extracted_metadata() {
    for c in CHAINS {
        let m = meta(c.name);
        assert_eq!(
            m["validation_time_unix"].as_u64(),
            Some(c.now_unix),
            "{}: the table's validation time should be the one the extractor wrote",
            c.name
        );
        assert_eq!(
            m["certificates"].as_u64(),
            Some(c.len() as u64),
            "{}: the table's certificate count should match the fixture directory",
            c.name
        );
    }
}

/// Every fixture directory is in the table.
///
/// The other direction, so a newly extracted chain cannot sit in the tree
/// unbenchmarked.
#[test]
fn every_fixture_directory_is_in_the_table() {
    let mut found: Vec<String> = std::fs::read_dir(fixtures_dir())
        .expect("the fixtures directory should exist")
        .map(|e| {
            e.expect("readable entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|n| fixtures_dir().join(n).join("meta.json").is_file())
        .collect();
    found.sort();

    let mut listed: Vec<String> = CHAINS.iter().map(|c| c.name.to_owned()).collect();
    listed.sort();

    assert_eq!(
        found, listed,
        "the fixtures on disk and the chains in CHAINS should be the same set"
    );
}

/// The DER embedded in the table is the DER on disk.
///
/// `include_bytes!` resolves at compile time against paths built by a
/// macro, so a typo in a file name would be caught by the compiler but a
/// chain pointed at the wrong directory's intermediate would not.
#[test]
fn the_embedded_der_is_the_der_on_disk() {
    for c in CHAINS {
        let d = fixtures_dir().join(c.name);
        let read = |f: &str| std::fs::read(d.join(f)).unwrap_or_else(|e| panic!("read {f}: {e}"));
        assert_eq!(read("00-leaf.der"), c.leaf, "{}: leaf", c.name);
        assert_eq!(read("anchor.der"), c.anchor, "{}: anchor", c.name);
        for (i, embedded) in c.intermediates.iter().enumerate() {
            let f = format!("{:02}-intermediate.der", i + 1);
            assert_eq!(read(&f), *embedded, "{}: {f}", c.name);
        }
    }
}

/// Both verifiers accept every chain.
///
/// The premise the whole benchmark rests on. A chain that fails measures
/// the error path, which exits early and is both faster and meaningless;
/// the drivers panic on failure for that reason, but a panic inside a
/// criterion closure is a confusing place to learn it, so the condition is
/// asserted here where the message can say which chain and why.
#[test]
fn both_verifiers_accept_every_chain() {
    use pkix_path::DefaultVerifier;
    use webpki::{KeyUsage, ALL_VERIFICATION_ALGS};

    for c in CHAINS {
        let p = pkix_bench::pkix::prepare(c);
        pkix_path::validate_path(&p.chain, &p.anchors, &p.policy, &DefaultVerifier)
            .unwrap_or_else(|e| panic!("{}: pkix-path should accept this chain: {e:?}", c.name));

        pkix_bench::wp::end_to_end(c, ALL_VERIFICATION_ALGS, KeyUsage::server_auth());
    }
}

/// The no-crypto shims accept the same chains, so the `no-crypto` group
/// measures the same five successful validations as the others.
///
/// Would catch a missing (key algorithm, signature algorithm) pair in
/// `ACCEPT_ANY_ALGS`: webpki reports that as
/// `UnsupportedSignatureAlgorithm` and would be timing an early rejection
/// rather than a validation.
#[test]
fn the_no_crypto_shims_accept_every_chain() {
    use webpki::KeyUsage;

    for c in CHAINS {
        pkix_bench::pkix::end_to_end(c, &pkix_bench::nocrypto::AcceptAny);
        pkix_bench::wp::end_to_end(
            c,
            pkix_bench::nocrypto::ACCEPT_ANY_ALGS,
            KeyUsage::server_auth(),
        );
    }
}
