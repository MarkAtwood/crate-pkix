# pkix-bench

Throughput and binary size for `pkix-path` beside `rustls-webpki`, on the
chains both are built to validate. Not published; it exists so the
workspace can stop quoting round numbers about itself.

The claim this replaces was "20× bigger, 2× slower", which was inherited
from conversation and never measured. Neither half survived: the size
figure was wrong by a factor of ten to seventeen, and the speed figure
was optimistic rather than pessimistic. Decomposing the speed figure then
found a real defect, which is fixed; the numbers below are after it.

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
depends on when the benchmark ran. Criterion, 100 samples; each figure is
the lowest point estimate of two full runs, because the point estimates
themselves move 5–16% between runs on a machine doing anything else.

| chain | certs | SANs on leaf | verification path | `pkix-path` | `webpki` | ratio |
|---|---:|---:|---|---:|---:|---:|
| `rsa2048-d3` | 3 | 3 | RSA-2048, SHA-256 | 127.0 µs | 39.6 µs | 3.21× |
| `rsa-mixed-d3` | 3 | 65 | RSA-2048 + RSA-4096, SHA-256/384 | 298.5 µs | 82.1 µs | 3.64× |
| `rsa-d4` | 4 | 163 | RSA-4096 ×2 + RSA-2048 | 459.7 µs | 152.8 µs | 3.01× |
| `p256-d2` | 2 | 5 | ECDSA P-256, SHA-256 | 140.0 µs | 46.7 µs | 2.99× |
| `p256-p384-d3` | 3 | 5 | ECDSA P-256 + P-384 | 573.9 µs | 511.4 µs | 1.12× |

**About 3× slower, not 2×** — except on the P-384 chain, where the two
are within 12% of each other because `ring`'s P-384 is also slow. The
ECDSA rows are the ones to read carefully: P-256 is a 3× gap and P-384 is
almost none, from the same pair of libraries on adjacent curves. A single
"how much slower" number does not survive contact with that.

### Where the time goes

Signature verification is removed from both sides — `pkix-path` takes a
`SignatureVerifier`, webpki takes `&dyn SignatureVerificationAlgorithm`,
so both accept one that does nothing — and parsing is hoisted out as far
as each API allows. What is left is parsing, and path validation: name
chaining, validity, constraints, key usage and the policy tree.

| chain | path validation | | | certificate parsing | | signature arithmetic | | |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| | `pkix-path` | `webpki` | ratio | `pkix-path` | `webpki` | RustCrypto | `ring` | ratio |
| `rsa2048-d3` | 2.85 µs | 0.56 µs | 5.1× | 12.1 µs | 0.56 µs | 112 µs | 38.5 µs | 2.91× |
| `rsa-mixed-d3` | 2.45 µs | 0.59 µs | 4.2× | 10.7 µs | 0.54 µs | 285 µs | 81.0 µs | 3.52× |
| `rsa-d4` | 4.39 µs | 1.45 µs | 3.0× | 18.3 µs | 0.60 µs | 437 µs | 151 µs | 2.90× |
| `p256-d2` | 1.16 µs | 0.13 µs | 9.2× | 7.8 µs | 0.63 µs | 131 µs | 45.9 µs | 2.85× |
| `p256-p384-d3` | 2.35 µs | 0.62 µs | 3.8× | 10.5 µs | 0.54 µs | 561 µs | 510 µs | 1.10× |

Three separate stories, and they have nothing to do with each other.

**The crypto gap is a consistent 3×**, and it is RustCrypto's portable
Rust against `ring`'s hand-written assembly. It is not a fact about
either verifier, it is the price of the pure-Rust posture, and a caller
who wants it back can supply their own `SignatureVerifier` — which is
what that trait is for. It is also the whole of the end-to-end headline:
signature arithmetic is 88–98% of every row above.

**The parsing gap is 12–30× and is not about path validation at all.**
`x509_cert::Certificate` is a fully owned tree — every string, name and
extension allocated and copied out of the DER — while webpki holds
`untrusted::Input` slices over the caller's bytes and decodes lazily.
Those are different data structures serving different purposes, and
`pkix-path` takes `x509_cert::Certificate` on purpose, so that the rest
of the RustCrypto ecosystem composes with it. It is also the largest
remaining item by absolute time, at 8–18 µs against path validation's
1–4.

**The path validation gap is 3.0× to 9.2×.** The worst ratio is now the
*smallest* chain: webpki validates a two-certificate path in 127 ns, and
below a couple of microseconds `pkix-path`'s fixed costs — input guards,
policy graph setup — are most of what is left.

### Keeping the signed bytes instead of rebuilding them

`validate_path` takes the `TBSCertificate` as a subslice of the
certificate's own DER when the path element carries it
(`CertificateWithDer`), and re-encodes the parse when it does not
(a bare `Certificate`). The `tbs-retention` group runs the same five
chains both ways, crypto and parsing out of the way:

| chain | re-encoded | retained | saving |
|---|---:|---:|---:|
| `rsa2048-d3` | 7.56 µs | 2.88 µs | 62% |
| `rsa-mixed-d3` | 6.58 µs | 2.56 µs | 61% |
| `rsa-d4` | 11.99 µs | 4.58 µs | 62% |
| `p256-d2` | 2.96 µs | 1.18 µs | 60% |
| `p256-p384-d3` | 6.49 µs | 2.51 µs | 61% |

**61% of path validation, and it is the same 61% on every chain** — which
is what re-serialising a whole TBSCertificate through a generic encoder
looks like: proportional to the certificate, independent of its shape.

The speed is the lesser reason. Re-encoding is correct only while the
encoder is byte-faithful for every field of every certificate the decoder
accepted, and that has already failed once: x509-cert rewrites a pre-2050
`GeneralizedTime` as a `UTCTime` when it serializes, which is why
`tbs_certificate_der` carries a hand-written encoder keeping each time as
parsed. A `SET OF` the encoder sorts, a `DEFAULT` it omits or an integer
it minimises differently would each produce a correct-looking certificate
whose signature does not verify. Taking the bytes removes the whole
class.

### Measurement, and one way to get it wrong

The `pre-parsed` and `no-crypto-pre-parsed` groups hoist setup out of the
timed region with plain `b.iter`, deliberately, on both sides. Using
criterion's `iter_batched_ref` on one side only — which is what these
groups did at first — allocates a whole batch of inputs before timing
starts, moves the allocator and the cache under the measurement, and read
up to 1.8× high on whichever side used it. It also varied run to run, so
it looked like noise rather than bias. Three repeated runs of the
`tbs-retention` group agree to within 1.05–1.16×, and
`no-crypto-pre-parsed` now agrees with `tbs-retention/retained` on
identical work, which is the check that caught it.

Instruction counts from `valgrind --tool=callgrind` on
`target/release/profile-validate` are unaffected by any of this, and are
what the attributions above rest on.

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
  `validate_path` does not costs on the order of **100 ns** — under 10%
  of webpki's path validation time and under 0.5% of its end-to-end time.
  The `eku-cost` group runs one chain with `KeyUsage::server_auth()` and
  once with a validator that accepts anything. Successive runs put the gap
  between 34 ns and 110 ns, which is the honest precision available at
  that scale; either figure settles the question it was asked.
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
