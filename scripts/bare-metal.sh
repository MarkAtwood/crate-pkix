#!/usr/bin/env bash
# Build every `no-std` crate for the bare-metal targets CI uses.
#
# The crate list comes from the `no-std` category in each manifest, so
# adding the category opts a crate in and a crate that cannot hold the
# claim fails here rather than in someone's firmware build. Mirrors the
# "bare-metal targets" job in .github/workflows/quality-gates.yml.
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

crates="$(grep -l '"no-std"' pkix-*/Cargo.toml | xargs -n1 dirname)"
failed=0

for target in thumbv7em-none-eabi riscv64gc-unknown-none-elf; do
    for crate in $crates; do
        if ! out=$(cargo build -p "$crate" --target "$target" 2>&1); then
            failed=1
            echo "FAIL $crate on $target"
            printf '%s\n' "$out" | grep -E '^error' | head -3 | sed 's/^/      /'
        fi
    done
done

# x86_64-unknown-none needs the soft backends for both SIMD-dispatching
# crypto crates: sha2 0.11 and curve25519-dalek 5 each select an x86 SIMD
# backend that hits an LLVM error on this soft-float target.
for crate in $crates; do
    if ! out=$(RUSTFLAGS='--cfg sha2_backend="soft" --cfg curve25519_dalek_backend="serial"' \
            cargo build -p "$crate" --target x86_64-unknown-none 2>&1); then
        failed=1
        echo "FAIL $crate on x86_64-unknown-none"
        printf '%s\n' "$out" | grep -E '^error' | head -3 | sed 's/^/      /'
    fi
done

if [ "$failed" -eq 0 ]; then
    echo "bare-metal: clean -- $(echo "$crates" | wc -l) no-std crates on 3 targets"
fi
exit "$failed"
