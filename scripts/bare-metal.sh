#!/usr/bin/env bash
# Build every `no-std` crate for the bare-metal targets CI uses.
#
# The crate list comes from the `no-std` category in each manifest, so
# adding the category opts a crate in and a crate that cannot hold the
# claim fails here rather than in someone's firmware build. The
# "bare-metal targets" job in .github/workflows/quality-gates.yml runs
# this script; it used to carry a hand-synced copy of these loops, which
# is two places to teach anything new and no way to notice when they
# disagree.
#
# Default features are not the whole claim. A crate may name further
# feature sets that must stay no_std-clean:
#
#     [package.metadata.bare-metal]
#     features = ["crl"]
#
# and each is built for every target in addition to the default build.
# pkix-revocation is why: its `crl` feature stopped implying `std` in
# 81da354b, so offline CRL validation is bare-metal-clean, and a gate
# that only ever built default features would not have held that.
#
# Why this is worth running locally: nothing else can see a target-width
# bug. `brainpool_p224r1.rs` instantiated `MontyFieldElement<_, 4>`, and
# four limbs is correct for `U256` on a 64-bit host and wrong on a 32-bit
# one -- so every host gate passed and only this job failed, which cost
# several push-and-wait cycles to find and confirm. Same for a `no_std`
# crate that gains a dependency pulling in `std`: `time`'s `formatting`
# feature did exactly that, and the host build could not notice.
#
# The library only. A bare-metal *binary* needs a global allocator, which
# is the consumer's to provide.
set -uo pipefail
cd "$(dirname "$0")/.."

# One line per build: the crate name alone for its default features, or
# "crate:feat,feat" for a declared set. Read from cargo metadata rather
# than grepped so that `categories` and the feature declaration come from
# the same parse of the same manifests.
# The status of the pipeline is checked, not assumed. Without the `if`,
# a derivation that failed part-way through would assign a TRUNCATED job
# list and this gate would pass over whatever it still managed to list --
# measured: a bad declaration printed two crates and the run reported
# "clean -- 2 no-std crates" with status 0.
if ! jobs="$(cargo metadata --no-deps --format-version 1 | python3 -I -c '
import json, sys

for pkg in json.load(sys.stdin)["packages"]:
    if "no-std" not in pkg["categories"]:
        continue
    print(pkg["name"])
    metadata = pkg.get("metadata") or {}
    for features in (metadata.get("bare-metal") or {}).get("features") or []:
        # The shell loop below splits job lines on whitespace, so a
        # declaration containing any would silently become two jobs with
        # the wrong arguments. Comma-separated, or not at all.
        if features != "".join(features.split()):
            sys.exit("bare-metal: %s declares %r -- use commas, not spaces"
                     % (pkg["name"], features))
        print(pkg["name"] + ":" + features)
' | sort)"; then
    echo "bare-metal: could not derive the build list -- refusing to pass" >&2
    exit 2
fi

if [ -z "$jobs" ]; then
    echo "bare-metal: no crate claims the no-std category -- refusing to pass vacuously" >&2
    exit 2
fi

# Split one job line into the cargo arguments and a label for failures.
job_args=()
job_label=""
read_job() {
    local job="$1" crate="${1%%:*}" features="${1#*:}"
    if [ "$features" = "$job" ]; then
        job_args=(-p "$crate")
        job_label="$crate"
    else
        job_args=(-p "$crate" --features "$features")
        job_label="$crate --features $features"
    fi
}

failed=0

for target in thumbv7em-none-eabi riscv64gc-unknown-none-elf; do
    for job in $jobs; do
        read_job "$job"
        if ! out=$(cargo build "${job_args[@]}" --target "$target" 2>&1); then
            failed=1
            echo "FAIL $job_label on $target"
            printf '%s\n' "$out" | grep -E '^error' | head -3 | sed 's/^/      /'
        fi
    done
done

# x86_64-unknown-none needs the soft backends for both SIMD-dispatching
# crypto crates: sha2 0.11 and curve25519-dalek 5 each select an x86 SIMD
# backend that hits an LLVM error on this soft-float target.
for job in $jobs; do
    read_job "$job"
    if ! out=$(RUSTFLAGS='--cfg sha2_backend="soft" --cfg curve25519_dalek_backend="serial"' \
            cargo build "${job_args[@]}" --target x86_64-unknown-none 2>&1); then
        failed=1
        echo "FAIL $job_label on x86_64-unknown-none"
        printf '%s\n' "$out" | grep -E '^error' | head -3 | sed 's/^/      /'
    fi
done

if [ "$failed" -eq 0 ]; then
    njobs="$(printf '%s\n' "$jobs" | wc -l)"
    ncrates="$(printf '%s\n' "$jobs" | grep -cv ':')"
    echo "bare-metal: clean -- $ncrates no-std crates, $njobs feature sets, 3 targets ($((njobs * 3)) builds)"
fi
exit "$failed"
