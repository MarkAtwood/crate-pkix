//! A loop around one thing, for a profiler to look at.
//!
//! `cargo bench` says how long `pkix-path`'s path validation takes;
//! it cannot say where the time goes. This binary does nothing but
//! call the chosen stage on the chosen chain, so a profiler's output is
//! about that stage and not about criterion.
//!
//! ```text
//! valgrind --tool=callgrind --callgrind-out-file=cg.out \
//!     target/release/profile-validate validate rsa-d4 200
//! callgrind_annotate cg.out
//! ```
//!
//! Stages:
//!
//! * `validate` — `validate_path` over an already-parsed chain with a
//!   no-op signature verifier. The path validation logic by itself.
//! * `parse` — `Certificate::from_der` per certificate plus
//!   `TrustAnchor::from_cert`. The other half of the no-crypto figure,
//!   and the one that is about `x509-cert` rather than about this
//!   workspace.
//! * `both` — the two together, which is what `no-crypto` measures.

use pkix_bench::{nocrypto, pkix, CHAINS};
use std::hint::black_box;

fn main() {
    let mut args = std::env::args().skip(1);
    let stage = args.next().unwrap_or_else(|| usage());
    let name = args.next().unwrap_or_else(|| usage());
    let iters: u32 = args
        .next()
        .unwrap_or_else(|| "100".into())
        .parse()
        .unwrap_or_else(|_| usage());

    let chain = CHAINS
        .iter()
        .find(|c| c.name == name)
        .unwrap_or_else(|| usage());

    match stage.as_str() {
        "validate" => {
            // Parsed once, outside the loop, so the profile is validation.
            let p = pkix::prepare(chain);
            for _ in 0..iters {
                pkix::validate_only(chain, &p, &nocrypto::AcceptAny);
            }
        }
        "parse" => {
            for _ in 0..iters {
                black_box(pkix::prepare(chain));
            }
        }
        "both" => {
            for _ in 0..iters {
                pkix::end_to_end(chain, &nocrypto::AcceptAny);
            }
        }
        _ => usage(),
    }
    println!("{stage} {name} x{iters}");
}

fn usage() -> ! {
    eprintln!("usage: profile-validate <validate|parse|both> <chain> [iters]");
    eprintln!("chains:");
    for c in CHAINS {
        eprintln!("  {:14} {} certs", c.name, c.len());
    }
    std::process::exit(2);
}
