# pkix-fuzz

Fuzz targets for the DER parse boundaries (PKIX-dib3).

Not a workspace member. The empty `[workspace]` table in `Cargo.toml`
detaches it, so `cargo build --workspace`, the MSRV gate and the
bare-metal gate never try to build a crate that needs nightly and
libFuzzer. Nothing in CI runs these; they are run by hand.

```
cargo install cargo-fuzz          # once
cd fuzz
cargo +nightly fuzz run names_match corpus/names_match -- -max_total_time=600
```

## What each target is for

| target | boundary | why |
| --- | --- | --- |
| `cert_parse` | `Certificate::from_der`, then `validate_path` | the deepest one: a parse that succeeds runs on into the code the DoS guards were written for |
| `names_match` | RFC 5280 section 7.1 name comparison | pure, takes two attacker-chosen `Name`s, and owes two properties rather than only "did not panic" |
| `crl_parse` | `CrlChecker::new` | the revoked-certificate list is a length field, and every entry carries its own extensions |
| `ocsp_parse` | `OcspChecker::new` | four nested structures, each with a length off the wire |
| `ac_parse` | `AttributeCertificate::from_der` | the newest parser here, and the only one that keeps a byte range into the original DER rather than owning what it decoded |

## What counts as a finding

From the bead: no panic, no unbounded loop, and no superlinear time on
any input. A crash is a bug. A slow unit is a bug when the growth is
superlinear in the input size -- a parser that is merely linear on a
large input is doing what it was asked to.

`names_match` asserts two properties as well, because an equality
relation owes them. Reflexivity, since a name that does not equal
itself makes a revocation lookup depend on which copy was decoded; and
symmetry, since an order-dependent equality would let a CRL apply to a
certificate while the certificate is not covered by the CRL.

## The corpus is seeded, not random

Structure-aware by seeding rather than by an `Arbitrary` implementation,
which is the cheaper of the two routes the bead allows. A raw fuzzer
spends its whole budget failing the outer SEQUENCE.

Seeds come from what the workspace already vendors, and `corpus/` is
gitignored, so regenerate it with:

```
python3 fuzz/seed-corpus.py
```

`names_match` seeds are built rather than copied: each is one knob byte
followed by a real certificate's issuer DER and subject DER, with the
knob chosen so `split_two` divides exactly on the boundary between
them.

## What these targets cannot find

Signature verification is stubbed out -- `AcceptAll` returns `Ok(())`
without looking at anything. A fuzzer will never stumble on a valid
signature, so a target that gated on real cryptography would spend its
budget being rejected at the signature check and never reach the rest.
That means no signature-verification bug can surface here, which is
what the conformance corpora and the differential oracles are for.

Validation time is pinned to 2025-01-01T00:00:00Z. A target whose
behaviour depends on the time of day produces crashes that do not
reproduce.
