# pkix-bench

Throughput and binary size for `pkix-path` beside `rustls-webpki`, on the
chains both are built to validate. Not published; it exists so the
workspace can stop quoting round numbers about itself.

The claim this replaces was "20× bigger, 2× slower", which was inherited
from conversation and never measured. Neither half survived: the size
figure was wrong by a factor of ten to seventeen, and the speed figure
was optimistic rather than pessimistic.

## How to re-run

```
pkix-bench/scripts/measure-size.sh     # binary size, both profiles
cargo bench -p pkix-bench              # throughput, four groups
python3 -I pkix-bench/scripts/extract-fixtures.py   # re-derive the chains
```

Everything below was produced by those commands on 2026-11-28, on
`x86_64-unknown-linux-gnu` with `rustc 1.100.0 (0ef1bc386 2026-11-09)`,
against `rustls-webpki 0.103.17` with the `ring` backend and `pkix-path
0.6.0`. Absolute times are machine-specific; the ratios are the part
worth carrying.

## Binary size

Five programs, each validating one real chain and exiting with the
verdict, built from the same scaffolding so the difference is the
verifier. `baseline` links no verifier at all; its size is the Rust
runtime every row pays for, so the column that answers "what does the
verifier cost" is the delta.

`pkix-min` is RSA and ECDSA P-256. `pkix-full` is every RustCrypto
backend the crate ships, which is what a plain `pkix-path = "0.6"`
activates, since `rustcrypto` is its default feature. `webpki-min` is the
four `webpki::ring` statics covering the same two algorithms;
`webpki-full` is `ALL_VERIFICATION_ALGS`.

| target | `release` | over baseline | `size` | over baseline |
|---|---:|---:|---:|---:|
| baseline | 448,920 | — | 285,896 | — |
| `pkix-min` | 1,238,608 | +789,688 | 652,432 | +366,536 |
| `pkix-full` | 1,420,648 | +971,728 | 746,784 | +460,888 |
| `webpki-min` | 841,256 | +392,336 | 592,576 | +306,680 |
| `webpki-full` | 942,336 | +493,416 | 624,160 | +338,264 |

**`pkix-path` costs 1.2× to 2.0× what `rustls-webpki` costs, not 20×.**

| | minimal algorithms | all algorithms |
|---|---:|---:|
| `release` | 2.01× | 1.97× |
| `size` (`opt-level="z"`, fat LTO, one CGU, `panic="abort"`, stripped) | 1.20× | 1.36× |

The profile matters more than the algorithm set, which is the part worth
noticing: under `release` the gap is 2×, and turning on the things a
program that cares about bytes would turn on collapses it to 1.2×. That
is what RustCrypto's generic code looks like — a lot of monomorphised
arithmetic that `opt-level="z"` folds back together and `ring`, being C
and assembly, never generated.

## Throughput

Five real captured TLS chains from the `online::` suite of the vendored
x509-limbo corpus, each a corpus `SUCCESS` case carrying its own
`validation_time`, so no row is timing an early rejection and no row
depends on when the benchmark ran. Criterion, 100 samples; the figures
are the point estimate.

| chain | certs | verification path | `pkix-path` | `webpki` | ratio |
|---|---:|---|---:|---:|---:|
| `rsa2048-d3` | 3 | RSA-2048, SHA-256 | 120.1 µs | 34.6 µs | 3.47× |
| `rsa-mixed-d3` | 3 | RSA-2048 + RSA-4096, SHA-256/384 | 268.3 µs | 80.6 µs | 3.33× |
| `rsa-d4` | 4 | RSA-4096 ×2 + RSA-2048 | 517.8 µs | 153.7 µs | 3.37× |
| `p256-d2` | 2 | ECDSA P-256, SHA-256 | 157.5 µs | 46.7 µs | 3.37× |
| `p256-p384-d3` | 3 | ECDSA P-256 + P-384 | 576.7 µs | 508.1 µs | 1.14× |

**3.4× slower, not 2×** — except on the P-384 chain, where the two are
within 14% of each other because `ring`'s P-384 is also slow. The ECDSA
rows are the ones to read carefully: P-256 is a 3.4× gap and P-384 is
almost none, from the same pair of libraries on adjacent curves. A single
"how much slower" number does not survive contact with that.

### Where the time goes

Signature verification is removed from both sides — `pkix-path` takes a
`SignatureVerifier`, webpki takes `&dyn SignatureVerificationAlgorithm`,
so both accept one that does nothing — leaving parsing, name chaining,
validity, constraints, key usage and the policy tree. Subtracting gives
the arithmetic.

| chain | path validation | | | signature arithmetic | | |
|---|---:|---:|---:|---:|---:|---:|
| | `pkix-path` | `webpki` | ratio | RustCrypto | `ring` | ratio |
| `rsa2048-d3` | 21.7 µs | 1.21 µs | **17.9×** | 98.4 µs | 33.4 µs | 2.95× |
| `rsa-mixed-d3` | 28.0 µs | 1.27 µs | **22.0×** | 240.3 µs | 79.3 µs | 3.03× |
| `rsa-d4` | 54.7 µs | 1.96 µs | **27.9×** | 463.1 µs | 151.8 µs | 3.05× |
| `p256-d2` | 12.5 µs | 0.82 µs | **15.2×** | 145.0 µs | 45.9 µs | 3.16× |
| `p256-p384-d3` | 21.8 µs | 1.34 µs | **16.3×** | 554.9 µs | 506.7 µs | 1.10× |

Two findings, and the second is the uncomfortable one.

The crypto gap is about 3×, consistently, and it is RustCrypto's portable
Rust against `ring`'s hand-written assembly. It is not a fact about
either verifier, it is the price of the `no_std` pure-Rust posture, and
a caller who wants it back can supply their own `SignatureVerifier` —
which is what that trait is for.

**The path validation gap is 15× to 28×, and that part is ours.** It is
small in absolute terms — 20 to 50 µs on chains whose crypto costs 100
to 500 µs, so 15–20% of the end-to-end figure — which is why it hides
inside the 3.4× headline. It also grows with chain depth faster than
webpki's does: four certificates cost `pkix-path` 2.5× what three do,
against webpki's 1.6×. Not measured here: where it goes. See
`PKIX-ady7.4`.

### What the comparison does and does not control for

`pkix_path::validate_path` performs RFC 5280 §6.1 over a chain the caller
has ordered. webpki's `verify_for_usage` performs path *building* over an
unordered intermediate set, then validation, then an Extended Key Usage
check. Those are not the same job and no harness makes them the same job.
What this one does instead:

- **Removed.** Each chain is handed to webpki with exactly the
  intermediates its path needs, so its search has one candidate at every
  step. It pays for the search machinery, not for dead branches.
- **Measured, not argued.** The EKU check webpki performs and
  `validate_path` does not costs **34 ns** — 2.8% of webpki's path
  validation time and 0.1% of its end-to-end time. The `eku-cost` group
  runs one chain with `KeyUsage::server_auth()` and once with a validator
  that accepts anything, and that is the gap.
- **Named, not removed.** The `pre-parsed` benchmark group hoists parsing
  out of the timed region, and hoists a *different amount* on each side:
  `validate_path` takes parsed certificates and a prepared anchor, so all
  of it comes out, while `verify_for_usage` re-parses its intermediates
  on every call and only the leaf and anchor come out. Those two figures
  are each useful about their own library and must not be divided by one
  another. `pkix_bench::NOTE_HOISTING` says the same thing next to the
  code.

### The chains, and what the corpus could not supply

`scripts/extract-fixtures.py` re-derives them from `limbo.json`, which is
already committed here, so the bytes being measured are visible in the
tree rather than inside a 20 MB manifest.

`p256-d2` promotes Cloudflare's issuing CA to the trust anchor and drops
the root. That is a real deployment shape — a pinned issuing CA — and it
is also the only way to get an all-P-256 verification path out of this
corpus: **every ECDSA chain the `online::` suite captured is rooted in a
P-384 key.** A build carrying only RSA and P-256 cannot verify any of
them to their real root. Worth knowing on its own, and the reason
`p256-p384-d3` exists beside it.
