#!/usr/bin/env bash
# Run every gate CI runs, and report by exit code rather than by eye.
#
# WHY THIS EXISTS. The gates are each one command, and running them by
# hand is easy -- reading them is not. A pipeline like
#
#     cargo clippy ... 2>&1 | grep -c error; echo "(0 = clean)"
#
# reports grep's exit status, not clippy's, and the parenthetical is a
# label rather than a measurement. That combination let a clippy failure
# reach main once (a73b9cbd, fixed in the commit after). This script
# keeps each gate's own exit code and refuses to summarise.
#
# Mirrors .github/workflows/quality-gates.yml. When that file changes,
# change this one.
#
# Usage: scripts/gates.sh [-q] [--release-ready]
#   -q               print only the summary and any failures
#   --release-ready  also run scripts/release-ready.py in full, which
#                    checks the two things the per-run gates cannot:
#                    that each crate builds on its own manifest rather
#                    than on workspace feature unification, and that no
#                    crate has changed its source at a version already
#                    published -- across EVERY crate rather than only
#                    the ones that changed, which is what the
#                    "divergence" gate below does. Off by default
#                    because both only have
#                    anything to say when a manifest or a version moves,
#                    and the first half rebuilds every crate separately.
#                    Run it before a release. PKIX-08yz, PKIX-7xdt.

set -u
cd "$(dirname "$0")/.."

QUIET=0
RELEASE_READY=0
for arg in "$@"; do
    case "$arg" in
        -q) QUIET=1 ;;
        --release-ready) RELEASE_READY=1 ;;
        *) echo "gates: unknown option $arg" >&2; exit 2 ;;
    esac
done

FAILED=()
PASSED=0

run_gate() {
    local name="$1"
    shift
    local out
    if out=$("$@" 2>&1); then
        PASSED=$((PASSED + 1))
        [ "$QUIET" -eq 1 ] || printf '  \033[32mok\033[0m    %s\n' "$name"
    else
        FAILED+=("$name")
        printf '  \033[31mFAIL\033[0m  %s\n' "$name"
        printf '%s\n' "$out" | tail -40 | sed 's/^/        /'
    fi
}

[ "$QUIET" -eq 1 ] || echo "gates:"

run_gate "cargo fmt"        cargo fmt --all -- --check
run_gate "cargo clippy"     env RUSTFLAGS=-Dwarnings cargo clippy --workspace --all-targets --all-features
# RUSTDOCFLAGS as well as RUSTFLAGS: rustdoc's own lints
# (broken_intra_doc_links, private_intra_doc_links,
# redundant_explicit_links) answer to RUSTDOCFLAGS only, so for as long
# as this gate set only RUSTFLAGS it denied nothing rustdoc had to say.
# CI sets both, and had five such errors to show for it.
run_gate "cargo doc"        env RUSTFLAGS=-Dwarnings RUSTDOCFLAGS=-Dwarnings cargo doc --workspace --all-features --no-deps
run_gate "cargo test"       cargo test --workspace --all-features
# Default features: what a consumer who writes `pkix-foo = "0.x"` gets.
# `--all-features` above cannot see this, and that blindness let three
# test targets ship without the feature gate their imports needed --
# cache_soak (Dec 1), explicit_ec_parameters (Nov 30) and
# error_and_limits (Nov 27). Each failed CI's own default-features job,
# and because cargo stops at the first crate that will not compile, each
# new one hid behind the last: fourteen consecutive red runs reporting
# one error. `--no-run` because the point is that every target compiles;
# the behaviour is covered by the all-features run.
run_gate "default features" bash scripts/default-features.sh
# The MSRV floor, from data rather than from a second toolchain. CI runs
# `cargo check` on the declared MSRV, which this cannot do and does not
# replace; what it catches is the failure that actually happens -- a
# dependency whose own `rust-version` is above ours, which is sitting in
# `cargo metadata` where nothing local was looking. certval 0.2.0-rc.4
# needing 1.89 against our 1.88 kept that job red from 2026-12-01.
run_gate "msrv floor"       python3 -I scripts/msrv-floor.py
# Bare metal. The only gate that compiles for a target whose pointer
# width differs from the host, which is the one thing no other check
# here can see: `brainpool_p224r1.rs` instantiated
# `MontyFieldElement<_, 4>`, and four limbs is right for `U256` on a
# 64-bit host and wrong on a 32-bit one, so every gate above passed
# while CI failed. Verified by reintroducing that literal: the host
# build reports zero errors and this reports the trait bound.
#
# It also catches a `no_std` crate acquiring a dependency that pulls in
# `std` -- `time`'s `formatting` feature is `["std", ...]`, which made
# pkix-tlsrpt unbuildable for thumbv7em while every host build passed.
#
# Needs the three targets installed: rustup target add
# thumbv7em-none-eabi riscv64gc-unknown-none-elf x86_64-unknown-none
run_gate "bare metal"       bash scripts/bare-metal.sh
run_gate "typos"            typos
run_gate "os-surface"       python3 -I scripts/os-surface.py --check
run_gate "rfc-status"       python3 -I scripts/rfc-status.py --check
run_gate "disagreements"    python3 -I pkix-difftest/scripts/check-disagreements.py --all

# A path dependency stating a version the local crate no longer has.
# Cargo.lock hides it for as long as nothing re-resolves, so every gate
# above can pass on a workspace that will not build the moment anyone
# adds a dependency. That happened: pkix-path went to 0.7.0 and
# pkix-bench kept requiring ^0.6.0.
run_gate "path-deps"        python3 -I scripts/path-dep-versions.py

# The last, and it exists because none of the gates above can see the
# defect it catches: a published crate's source edited without its
# version moving. crates.io versions are immutable, so that lands as a
# repo claiming to be a tarball it is not, and `cargo build` in the
# workspace resolves path dependencies and is always happy.
#
# It reached main FOUR waves running with every other gate green. The
# worst was b6b42a7d, an #[allow]-to-#[expect] sweep that edited eight
# published crates at once: every gate then in the set passed, the push
# went out, and CI went red on `published versions still match`.
#
# The full check lives behind --release-ready because it takes minutes
# -- but the minutes are check 1's per-package builds, not this. Scoped
# to the crates whose own files changed, it is two git commands and no
# network when nothing changed, and one version lookup plus one ~15 KB
# tarball per crate that is both changed and sitting at a published
# version. Measured: 0.08s clean, 0.40s with one suspect, against 318s
# for the full run.
#
# An unreachable registry FAILS this gate. A sweep that reports clean
# without comparing anything is the defect the check exists to catch, so
# an absent answer is not a pass. PKIX_DIVERGENCE_OFFLINE=1 accepts it
# deliberately, reports what it skipped, and counts it apart from what
# was compared -- for working without a network, which has to be typed
# rather than inferred from a failed connection.
#
# Not a replacement for scripts/check-registry-divergence.sh, which
# compares the whole published tarball and stays the authority before a
# release. This is the guard that should make the authority boring.
# PKIX-yzw4.
run_gate "divergence"      python3 -I scripts/release-ready.py --gate

# Release-readiness, behind a flag rather than always on. Both checks it
# runs only have anything to say when a manifest or a version changes,
# and the per-package half rebuilds every crate separately -- minutes,
# against a gate loop that runs dozens of times a day. PKIX-08yz and
# PKIX-7xdt record what each catches and why the gates above cannot.
if [ "$RELEASE_READY" -eq 1 ]; then
    run_gate "release-ready"    python3 -I scripts/release-ready.py
fi

echo
if [ ${#FAILED[@]} -eq 0 ]; then
    echo "all ${PASSED} gates pass"
    exit 0
fi
printf 'FAILED: %s\n' "${FAILED[*]}"
printf '%d of %d gates pass\n' "$PASSED" "$((PASSED + ${#FAILED[@]}))"
exit 1
