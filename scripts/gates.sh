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
# Usage: scripts/gates.sh [-q]
#   -q  print only the summary and any failures

set -u
cd "$(dirname "$0")/.."

QUIET=0
[ "${1:-}" = "-q" ] && QUIET=1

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
run_gate "cargo doc"        env RUSTFLAGS=-Dwarnings cargo doc --workspace --all-features --no-deps
run_gate "cargo test"       cargo test --workspace --all-features
run_gate "typos"            typos
run_gate "os-surface"       python3 -I scripts/os-surface.py --check
run_gate "rfc-status"       python3 -I scripts/rfc-status.py --check
run_gate "disagreements"    python3 -I pkix-difftest/scripts/check-disagreements.py --all

echo
if [ ${#FAILED[@]} -eq 0 ]; then
    echo "all ${PASSED} gates pass"
    exit 0
fi
printf 'FAILED: %s\n' "${FAILED[*]}"
printf '%d of %d gates pass\n' "$PASSED" "$((PASSED + ${#FAILED[@]}))"
exit 1
