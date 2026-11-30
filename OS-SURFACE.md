# What this workspace needs from an operating system

The claim this document exists to make checkable: `pkix-path` and the
crates around it are callable from high-performance event-oriented code
without hidden OS dependencies. Time and file reads reach the workspace
through seams a caller can intercept rather than being baked in, so
POSIX is not an assumption of the design.

Nothing had ever checked that claim systematically. `PKIX-6h03` is the
audit; this is its result, and `scripts/os-surface.py --check` is what
keeps it true. The gate runs in CI and fails when a crate's production
code acquires an OS dependency that
`scripts/os-surface-baseline.toml` does not allow it.

## The postures

| posture | means |
|---|---|
| **no-std** | compiles without `std`, so it cannot have OS surface at all |
| **std-no-os** | uses `std` types and touches no OS service; time and file reads, where needed, arrive through a caller-supplied seam |
| **os-bound** | needs an OS service to do its job, and exists partly so that nothing else does |
| **dev-tool** | not published and not a dependency of anything published |

## Every crate

35 crates. The `allowed` column is what
`scripts/os-surface-baseline.toml` permits; a crate with `—` is allowed
nothing and has nothing.

| crate | posture | `no_std` | allowed OS surface |
|---|---|---|---|
| `pkix-ac` | no-std | yes, unless `std` | — |
| `pkix-aia` | no-std | yes | — |
| `pkix-aia-http` | std-no-os | no | — |
| `pkix-bench` | dev-tool | no | `process`, `env` |
| `pkix-chain` | std-no-os | no | `clock` |
| `pkix-chain-simple` | std-no-os | no | — |
| `pkix-composite` | no-std | yes, unless `std` | — |
| `pkix-ct` | no-std | yes, unless `std` | — |
| `pkix-ct-google` | no-std | yes | — |
| `pkix-dane` | no-std | yes | — |
| `pkix-dane-resolver` | os-bound | no | `env` |
| `pkix-difftest` | dev-tool | no | `clock`, `fs`, `process`, `env` |
| `pkix-dnssec-anchor` | no-std | yes | — |
| `pkix-identity` | no-std | yes | — |
| `pkix-lint` | std-no-os | no | — |
| `pkix-lint-cabf` | std-no-os | no | — |
| `pkix-mta-sts` | no-std | yes | — |
| `pkix-mta-sts-http` | std-no-os | no | — |
| `pkix-mta-sts-resolver` | std-no-os | no | — |
| `pkix-net-guard` | std-no-os | no | — |
| `pkix-path` | no-std | yes, unless `std` | — |
| `pkix-path-builder` | no-std | yes, unless `std` | — |
| `pkix-pkilint-bridge` | std-no-os *(stub)* | no | — |
| `pkix-policy-pkilint` | std-no-os *(stub)* | no | — |
| `pkix-policy-zlint` | os-bound | no | — |
| `pkix-profiles` | std-no-os | no | — |
| `pkix-profiles-cabf` | std-no-os | no | — |
| `pkix-revocation` | no-std | yes, unless `std` | — |
| `pkix-revocation-http` | os-bound | no | `clock` |
| `pkix-rustls` | std-no-os | no | — |
| `pkix-tlsrpt` | no-std | yes | — |
| `pkix-truststore` | std-no-os | no | `fs` |
| `pkix-truststore-pkcs11` | std-no-os *(stub)* | no | — |
| `pkix-truststore-system` | os-bound | no | `fs`, `env` |
| `pkix-zlint-bridge` | os-bound | no | `clock`, `thread`, `sleep`, `fs`, `process`, `env` |

**Three of those postures are about crates that do not exist yet.**
`pkix-truststore-pkcs11` (34 lines, no dependencies, `PKIX-p8vz` to
wire `cryptoki`), `pkix-pkilint-bridge` (29 lines) and
`pkix-policy-pkilint` (26 lines) are placeholders. Each will be
`os-bound` when implemented — PKCS#11 loads a provider module at
runtime, and a pkilint bridge drives Python as a subprocess. The gate
will fail on the first commit that implements one, which is the right
behaviour: it forces the posture and the reason into the baseline at the
moment the dependency arrives rather than months later.

## The core is clean

`pkix-path`, `pkix-path-builder`, `pkix-identity`, `pkix-revocation`,
`pkix-ac`, `pkix-ct`, `pkix-aia`, `pkix-dane`, `pkix-composite`,
`pkix-mta-sts`, `pkix-tlsrpt`, `pkix-dnssec-anchor` and
`pkix-ct-google` have **no OS surface in their production code at all**
— no clock, no thread, no sleep, no global, no file, no socket, no
subprocess, no environment read. `pkix-lint`, `pkix-lint-cabf`,
`pkix-aia-http`, `pkix-chain-simple`, `pkix-mta-sts-http`,
`pkix-mta-sts-resolver`, `pkix-net-guard`, `pkix-rustls` use `std`
types and have none either.

`PKIX-6h03`'s opening sweep suspected `std::fs` / `std::net` /
`std::process` / `std::env` in `pkix-revocation` (3 hits),
`pkix-path-builder` (1), `pkix-lint` (11) and `pkix-ct` (8). Every one
of those was inside a `#[cfg(test)]` module or a doc comment. That is
why the gate strips test-gated items and comments before it looks, and
why a plain grep over `src/` is not the check: in this workspace the
noise outnumbers the signal roughly ten to one.

## What the audit changed

**The sans-I/O core read a clock.** `pkix-chain`'s `sans_io` module —
whose name and documentation both call it the I/O-free half of
reassembly — called `Instant::now()` in `ChainBuildState::new` and
`started.elapsed()` in the deadline check. That made its central type
impossible to construct deterministically and tied it to `std`.
`ChainBuildState::new` is now deterministic and `next_step` takes the
elapsed time as an argument, so the driver that owns the I/O owns the
only clock read. Two consequences worth having: the deadline branch is
now testable without waiting for wall-clock time, and a caller on
simulated time gets the same answers as one on a real clock.

**Four crates used `std::net` for types, not sockets.** `IpAddr`,
`Ipv4Addr`, `Ipv6Addr` and `SocketAddr` moved to `core::net` in Rust
1.77 and the workspace MSRV is 1.88, so `pkix-aia-http`,
`pkix-dane-resolver`, `pkix-mta-sts-resolver` and `pkix-net-guard` now
name them from `core`. **Nothing in the workspace opens a socket
directly** — every network path goes through a caller-supplied fetcher
or resolver. `pkix-net-guard` had already made that choice explicitly
and said so in a comment.

## What the audit left, and where it is tracked

Every allowed hit has a reason in the baseline, and **no allowance is a
live question any more.** The two that were are both settled:

- **`PKIX-viz9` is closed, and the workspace now has no writable
  global.** `pkix-policy-zlint`'s
  `OnceLock<Mutex<HashSet<&'static ZlintLintInfo>>>` was the last one —
  a mutex a library took on the caller's thread, over a set that
  interned by leaking and never shrank. The leak had to stay, because
  `Lint::id` returns `&'static str` and zlint's catalogue is discovered
  at runtime; `PKIX-hy2e.24` declined relaxing that lifetime, since
  `'static` is what lets `Finding::lint_id` be a `Cow::Borrowed`. What
  went is the global. `ZlintCatalogue` holds the leaked records as a
  value the *caller* owns, so the leak is bounded per fetch at a point
  they can see, instead of by a process-wide set. The set had also been
  guarding a pattern already pathological for another reason: every
  `all_lints` call spawns the zlint binary, which dominates the leak.
- **`PKIX-raox` is closed.** `pkix-truststore`'s four path-taking
  constructors are behind an off-by-default `fs` feature, so with the
  feature off the crate contains no filesystem call at all. The
  allowance stays, because this file records what a crate can reach in
  its widest configuration and `--all-features` is that configuration.

`PKIX-viz9`'s other half was settled first. `pkix-profiles` and
`pkix-profiles-cabf` carried nine `OnceLock<Vec<Box<dyn Lint>>>` statics
between them, six holding an empty `Vec` for lint modules that do not
exist yet, all of them there because `LintProfile::lints` returned a
borrowed slice and so needed storage outliving `&self`. It returns an
owned `Vec` now: every caller was cloning the slice anyway, so the
allocation was already being paid and the global kept beside it for
nothing. Neither crate has an allowance any more. `pkix-profiles` still
declares `std`, but because `pkix-lint` does — not for `OnceLock`, which
was the reason given before.

`pkix-revocation-http`'s `SystemTime::now()` is **not** one of them,
though `PKIX-tnef` was filed saying it was. It sits inside
`SystemClock::now_unix()`, the implementation of a `TimeSource` trait
the caller can replace outright — see "How time gets in" below. That
bead is closed with the correction.

## How time gets in

Two shapes, and the split is the point rather than an inconsistency.

**Everywhere in the core, the caller passes a timestamp as a value.**
`ValidationPolicy::new(now_unix: u64)`. No default, no clock, no trait,
nothing to override — there is no system time to fall back to, because
these crates cannot read one. The same `u64` parameter carries "now"
into `pkix-path`, `pkix-revocation`'s `CrlChecker` and `OcspChecker`,
`pkix-lint`'s runner and deviation store, every `*_policy()` helper in
`pkix-profiles` and `pkix-profiles-cabf`, `pkix-mta-sts`,
`pkix-mta-sts-http` and `pkix-rustls`. `pkix-chain` takes a
`&ValidationPolicy`, so the timestamp arrives inside it. `pkix-ct`
needs no "now" at all: an SCT carries its own timestamp and a log's
window comes from the log list.

That is why thirteen crates have no clock in the table above. They are
not avoiding a clock by discipline; they have no way to read one.

**One crate holds a clock, and it takes one three ways.**
`pkix-revocation-http` is the exception, and the reason is in its own
module documentation: a fetcher built once and kept — which is how a
server uses it — would freeze "now" at process start if it took a
timestamp, and then judge every CRL against that moment. One that
expired last week would still look live, and nothing in the result
would say the clock was wrong. So it holds a clock and asks it once per
revocation check:

```rust
// A pinned instant. Right for a fetcher built per validation.
HttpCrlFetcher::new(fetcher, verifier, now_unix)

// The OS clock, read per check. Right for a long-lived fetcher.
HttpCrlFetcher::with_system_clock(fetcher, verifier)

// Your clock: a coarse cached one, a slewed one, a test clock.
HttpCrlFetcher::with_time_source(fetcher, verifier, clock)
```

`TimeSource` is one method, `fn now_unix(&self) -> u64`, with
`Send + Sync` because fetchers are shared across validation threads,
and an `Arc<T>` forwarding impl so a boxed clock can be handed over
directly. The three variants live in a crate-private enum so the public
type stays `HttpCrlFetcher<F, V>` rather than growing a third
parameter.

Note that `new` gives you the *pinned* clock, not the system one. There
is deliberately no "defaults to the system clock" anywhere in the
workspace: reading the OS clock is something a caller opts into by
name.

`SystemClock` reports `0` for a system clock set before 1970. That
direction is chosen: `0` precedes the `thisUpdate` of every CRL in
existence, and `CrlChecker` rejects `now_unix < thisUpdate`, so a
nonsensical clock produces a revocation failure rather than an
acceptance.

**Monotonic time is a separate question from wall-clock time.** Two
crates read `Instant`, and neither is asking what time it is — they are
measuring elapsed intervals for timeouts. `pkix-chain`'s
`ChainBuilder::build_with` measures the AIA deadline, and
`pkix-zlint-bridge` measures a subprocess timeout and its kill grace
period. The sans-I/O core beneath `build_with` takes the elapsed time
as an argument rather than measuring it, so a caller on its own runtime
supplies both.

## Running it

```sh
python3 -I scripts/os-surface.py            # report every hit, by crate
python3 -I scripts/os-surface.py --check    # the gate; exit 1 on a
                                            # hit the baseline does not allow
```

The gate fails in three ways, all of them deliberate: a hit a crate is
not allowed, an allowance in the baseline that no longer matches any
code, and a baseline entry for a crate that does not exist. The second
is what stops the file drifting into a list of permissions for things
nothing does any more.

It reads the source and needs no toolchain, which is why it runs in the
`lint` job alongside `fmt`, `clippy`, `rustdoc` and `typos`.

## What it does not check

- **Dependencies.** A crate with no `std::fs` of its own that pulls in
  something which reads files is not caught. `cargo tree` is the tool
  for that and the gate does not try to be.
- **`unsafe`.** Out of scope here; every crate in the workspace sets
  `#![forbid(unsafe_code)]` or declares its exceptions locally.
- **Allocation.** `no_std` here means `no_std + alloc`, not
  allocation-free. A caller on a fixed budget is a separate question.
- **Spin loops.** `PKIX-6h03` asked for these specifically. Every
  `loop {` in `pkix-path`, `pkix-path-builder`, `pkix-revocation` and
  `pkix-chain` is a bounded walk over a chain or a documented driver
  example — none is a wait for a state change, and none has a `sleep`
  or a `yield_now` in it, which the gate would catch if one appeared.
