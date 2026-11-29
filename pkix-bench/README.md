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
depends on when the benchmark ran. Criterion, 100 samples; the figures
are the point estimate.

| chain | certs | SANs on leaf | verification path | `pkix-path` | `webpki` | ratio |
|---|---:|---:|---|---:|---:|---:|
| `rsa2048-d3` | 3 | 3 | RSA-2048, SHA-256 | 119.3 µs | 34.1 µs | 3.50× |
| `rsa-mixed-d3` | 3 | 65 | RSA-2048 + RSA-4096, SHA-256/384 | 265.6 µs | 80.1 µs | 3.32× |
| `rsa-d4` | 4 | 163 | RSA-4096 ×2 + RSA-2048 | 503.6 µs | 151.1 µs | 3.33× |
| `p256-d2` | 2 | 5 | ECDSA P-256, SHA-256 | 149.4 µs | 46.7 µs | 3.20× |
| `p256-p384-d3` | 3 | 5 | ECDSA P-256 + P-384 | 579.6 µs | 493.0 µs | 1.18× |

**3.3× slower, not 2×** — except on the P-384 chain, where the two are
within 18% of each other because `ring`'s P-384 is also slow. The ECDSA
rows are the ones to read carefully: P-256 is a 3.2× gap and P-384 is
almost none, from the same pair of libraries on adjacent curves. A single
"how much slower" number does not survive contact with that.

### Where the time goes

Signature verification is removed from both sides — `pkix-path` takes a
`SignatureVerifier`, webpki takes `&dyn SignatureVerificationAlgorithm`,
so both accept one that does nothing — and parsing is hoisted out as far
as each API allows. What is left is parsing, and path validation:
name chaining, validity, constraints, key usage and the policy tree.

| chain | path validation | | | certificate parsing | | signature arithmetic | | |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| | `pkix-path` | `webpki` | ratio | `pkix-path` | `webpki` | RustCrypto | `ring` | ratio |
| `rsa2048-d3` | 7.28 µs | 0.66 µs | 11.1× | 12.7 µs | 0.56 µs | 98.6 µs | 32.8 µs | 3.01× |
| `rsa-mixed-d3` | 6.93 µs | 0.61 µs | 11.4× | 11.3 µs | 0.60 µs | 247.0 µs | 78.8 µs | 3.13× |
| `rsa-d4` | 11.73 µs | 1.37 µs | 8.6× | 18.2 µs | 0.66 µs | 472.5 µs | 149.1 µs | 3.17× |
| `p256-d2` | 3.26 µs | 0.13 µs | 25.3× | 8.1 µs | 0.64 µs | 137.8 µs | 45.9 µs | 3.00× |
| `p256-p384-d3` | 6.87 µs | 0.62 µs | 11.0× | 11.2 µs | 0.55 µs | 560.7 µs | 491.8 µs | 1.14× |

Three separate stories, and they have nothing to do with each other.

**The crypto gap is a consistent 3×**, and it is RustCrypto's portable
Rust against `ring`'s hand-written assembly. It is not a fact about
either verifier, it is the price of the pure-Rust posture, and a caller
who wants it back can supply their own `SignatureVerifier` — which is
what that trait is for. It is also the whole of the end-to-end headline:
signature arithmetic is 83–97% of every row above.

**The parsing gap is 13–28× and is not about path validation at all.**
`x509_cert::Certificate` is a fully owned tree — every string, name and
extension allocated and copied out of the DER — while webpki holds
`untrusted::Input` slices over the caller's bytes and decodes lazily.
Those are different data structures serving different purposes, and
`pkix-path` takes `x509_cert::Certificate` on purpose, so that the rest
of the RustCrypto ecosystem composes with it.

**The path validation gap is 8.6× to 25×**, and that part belongs to this
workspace. Of what remains, callgrind puts 59% in
`encode_tbs_certificate`: re-serialising the TBSCertificate to recover
the bytes that were signed, because `x509_cert::Certificate` does not
retain the bytes it was decoded from. Three certificates, two structural
passes each through a generic DER encoder. That is not reachable from
inside `pkix-path` — see `PKIX-ady7.5`.

The rest is name comparison: `names_match` 19%, `check_issuer_linkage`
11%, `is_self_issued_cert` 4%, which between them normalise every
distinguished name in the path under RFC 4518 before comparing it. webpki
compares DN bytes.

Note what is *not* in that list any more. The first measurement of this
put the path validation gap at 15× to 28×, growing with chain depth
— and the growth was not depth. It was the `subjectAltName` extension:
one decode of the 163 `dNSName` entries on the microsoft.com leaf was 49%
of `validate_path`, on a chain that read none of them, because it has no
name constraints. `pkix-path` now decodes the extension only where
something reads it, which took `rsa-d4` from 35.1 µs to 11.7 µs and
`rsa-mixed-d3` from 14.7 µs to 6.9 µs. With that gone, four
certificates cost 1.61× what three do against webpki's 2.07×: depth
scaling is now the better of the two, and the apparent superlinearity was
one unusually large certificate all along.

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
