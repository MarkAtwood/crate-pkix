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

use criterion::{Criterion, criterion_group, criterion_main};
use pkix_bench::{CHAINS, nocrypto, pkix, wp};
use pkix_path::DefaultVerifier;
use std::hint::black_box;
use webpki::{ALL_VERIFICATION_ALGS, EndEntityCert, KeyUsage, anchor_from_trusted_cert};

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
            //
            // Plain `iter` rather than `iter_batched_ref`: batching
            // allocates a whole batch of `Prepared` values before timing
            // starts, which moves the allocator and the cache under the
            // measurement and made this group disagree with `tbs-retention`
            // by a factor of two on the same work. `validate_path` takes
            // its inputs by shared reference and mutates nothing, so there
            // is no reason to rebuild them per iteration.
            let p = pkix::prepare(chain);
            b.iter(|| pkix::validate_only(chain, &p, &DefaultVerifier));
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
            let p = pkix::prepare(chain);
            b.iter(|| pkix::validate_only(chain, &p, &nocrypto::AcceptAny));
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
/// Retaining each certificate's DER against rebuilding the signed message.
///
/// `validate_path` takes the signed bytes as a subslice when the path
/// element carries them, and re-encodes the TBSCertificate when it does
/// not. Re-encoding was 59% of path validation when this was measured, so
/// the gap between these two rows is the single largest thing a caller can
/// do about path validation cost -- and the re-encode is also the path that
/// depends on x509-cert's encoder being byte-faithful for every field,
/// which is an assumption rather than a fact.
///
/// Crypto is stubbed out on both rows: with a real verifier the difference
/// disappears behind the arithmetic, which is exactly why it went unnoticed.
fn tbs_retention(c: &mut Criterion) {
    let mut g = c.benchmark_group("tbs-retention");
    for chain in CHAINS {
        g.bench_function(format!("retained/{}", chain.name), |b| {
            let p = pkix::prepare(chain);
            b.iter(|| pkix::validate_only(chain, &p, &nocrypto::AcceptAny));
        });
        g.bench_function(format!("re-encoded/{}", chain.name), |b| {
            let p = pkix::prepare(chain);
            let parsed = pkix::prepare_parsed_only(chain);
            b.iter(|| pkix::validate_only_parsed(chain, &parsed, &p, &nocrypto::AcceptAny));
        });
    }
    g.finish();
}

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
    tbs_retention,
    parse_only,
    eku_cost
);
criterion_main!(benches);
