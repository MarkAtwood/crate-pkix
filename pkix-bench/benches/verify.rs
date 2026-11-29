//! Throughput for `pkix_path::validate_path` beside
//! `webpki::EndEntityCert::verify_for_usage`.
//!
//! Four groups, because one number would hide the thing worth knowing:
//!
//! * `end-to-end` — DER in, verdict out, each verifier with its own
//!   crypto. What a caller pays per handshake, and the comparable pair.
//! * `pre-parsed` — as much parsing hoisted out as each API allows. Two
//!   separate facts, not a ratio: see `pkix_bench::NOTE_HOISTING`.
//! * `no-crypto` — the same validation with signature verification
//!   replaced by a no-op on both sides. The only group in which a
//!   difference is attributable to path validation rather than to
//!   RustCrypto against `ring`.
//! * `eku-cost` — one chain through webpki twice, with
//!   `KeyUsage::server_auth()` and with a validator that accepts
//!   anything. Prices the one check webpki performs that
//!   `validate_path` does not, instead of waving at it.
//!
//! Run with `cargo bench -p pkix-bench`.

use criterion::{black_box, criterion_group, criterion_main, BatchSize, Criterion};
use pkix_bench::{nocrypto, pkix, wp, CHAINS};
use pkix_path::DefaultVerifier;
use webpki::{anchor_from_trusted_cert, EndEntityCert, KeyUsage, ALL_VERIFICATION_ALGS};

fn end_to_end(c: &mut Criterion) {
    let mut g = c.benchmark_group("end-to-end");
    for chain in CHAINS {
        g.bench_function(format!("pkix-path/{}", chain.name), |b| {
            b.iter(|| pkix::end_to_end(chain, &DefaultVerifier));
        });
        g.bench_function(format!("webpki/{}", chain.name), |b| {
            b.iter(|| wp::end_to_end(chain, ALL_VERIFICATION_ALGS, KeyUsage::server_auth()));
        });
    }
    g.finish();
}

fn pre_parsed(c: &mut Criterion) {
    let mut g = c.benchmark_group("pre-parsed");
    for chain in CHAINS {
        g.bench_function(format!("pkix-path/{}", chain.name), |b| {
            // `prepare` is outside the timed closure, so the chain and the
            // anchor are parsed once for the whole measurement.
            b.iter_batched_ref(
                || pkix::prepare(chain),
                |p| pkix::validate_only(chain, p, &DefaultVerifier),
                BatchSize::SmallInput,
            );
        });
        g.bench_function(format!("webpki/{}", chain.name), |b| {
            let p = wp::prepare(chain);
            let anchor = anchor_from_trusted_cert(&p.anchor).expect("fixture anchor decodes");
            let leaf = EndEntityCert::try_from(&p.leaf).expect("fixture leaf parses");
            b.iter(|| {
                wp::validate_only(
                    chain,
                    &leaf,
                    &anchor,
                    &p,
                    ALL_VERIFICATION_ALGS,
                    KeyUsage::server_auth(),
                )
            });
        });
    }
    g.finish();
}

fn no_crypto(c: &mut Criterion) {
    let mut g = c.benchmark_group("no-crypto");
    for chain in CHAINS {
        g.bench_function(format!("pkix-path/{}", chain.name), |b| {
            b.iter(|| pkix::end_to_end(chain, &nocrypto::AcceptAny));
        });
        g.bench_function(format!("webpki/{}", chain.name), |b| {
            b.iter(|| wp::end_to_end(chain, nocrypto::ACCEPT_ANY_ALGS, KeyUsage::server_auth()));
        });
    }
    g.finish();
}

/// The same no-crypto validation with parsing hoisted out as far as each
/// API allows.
///
/// `no-crypto` alone does not isolate path validation, which is what it
/// was added to do: both sides still parse. The two parsers are nothing
/// like each other -- `x509_cert::Certificate` is a fully owned tree of
/// allocations, while webpki holds `untrusted::Input` slices over the
/// caller's DER and decodes lazily -- so a figure that includes parsing
/// says as much about the two certificate representations as about the
/// two verifiers. Subtracting this group from `no-crypto` gives each
/// side's parse cost; this group alone is the closest thing to the
/// validation logic by itself.
///
/// Still not a clean ratio: webpki re-parses its intermediates inside
/// every `verify_for_usage` call and offers no way to hand it parsed
/// ones, so its figure here keeps a per-intermediate parse that
/// `pkix-path`'s does not. See `pkix_bench::NOTE_HOISTING`.
fn no_crypto_pre_parsed(c: &mut Criterion) {
    let mut g = c.benchmark_group("no-crypto-pre-parsed");
    for chain in CHAINS {
        g.bench_function(format!("pkix-path/{}", chain.name), |b| {
            b.iter_batched_ref(
                || pkix::prepare(chain),
                |p| pkix::validate_only(chain, p, &nocrypto::AcceptAny),
                BatchSize::SmallInput,
            );
        });
        g.bench_function(format!("webpki/{}", chain.name), |b| {
            let p = wp::prepare(chain);
            let anchor = anchor_from_trusted_cert(&p.anchor).expect("fixture anchor decodes");
            let leaf = EndEntityCert::try_from(&p.leaf).expect("fixture leaf parses");
            b.iter(|| {
                wp::validate_only(
                    chain,
                    &leaf,
                    &anchor,
                    &p,
                    nocrypto::ACCEPT_ANY_ALGS,
                    KeyUsage::server_auth(),
                )
            });
        });
    }
    g.finish();
}

/// Just the parse, on the `pkix-path` side.
///
/// `pkix::prepare` is `Certificate::from_der` per certificate plus one
/// `TrustAnchor::from_cert`, which is the profile check. Measured on its
/// own because if this is most of `no-crypto` then the gap is the
/// certificate representation and not the validator, and the two have
/// completely different remedies.
fn parse_only(c: &mut Criterion) {
    let mut g = c.benchmark_group("parse-only");
    for chain in CHAINS {
        g.bench_function(format!("pkix-path/{}", chain.name), |b| {
            b.iter(|| pkix::prepare(chain));
        });
        g.bench_function(format!("webpki/{}", chain.name), |b| {
            b.iter(|| {
                let p = wp::prepare(chain);
                let anchor = anchor_from_trusted_cert(&p.anchor).expect("anchor decodes");
                let leaf = EndEntityCert::try_from(&p.leaf).expect("leaf parses");
                // Borrowed from `p`, so they cannot be returned out of the
                // closure; `black_box` is what keeps the parse from being
                // optimised away without moving anything.
                black_box((&leaf, &anchor));
            });
        });
    }
    g.finish();
}

fn eku_cost(c: &mut Criterion) {
    // One chain is enough: the EKU extension is scanned once, on the leaf,
    // whatever the chain's depth.
    let chain = CHAINS
        .iter()
        .find(|c| c.name == "rsa2048-d3")
        .expect("rsa2048-d3 should be in the chain table");

    let mut g = c.benchmark_group("eku-cost");
    g.bench_function("webpki/server_auth", |b| {
        b.iter(|| wp::end_to_end(chain, nocrypto::ACCEPT_ANY_ALGS, KeyUsage::server_auth()));
    });
    g.bench_function("webpki/any-eku", |b| {
        b.iter(|| wp::end_to_end(chain, nocrypto::ACCEPT_ANY_ALGS, wp::AnyEku));
    });
    g.finish();
}

criterion_group!(
    benches,
    end_to_end,
    pre_parsed,
    no_crypto,
    no_crypto_pre_parsed,
    parse_only,
    eku_cost
);
criterion_main!(benches);
