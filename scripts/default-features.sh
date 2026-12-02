#!/usr/bin/env bash
# Every crate's test targets must compile on that crate's own manifest,
# with default features.
#
# Three configurations, three different blind spots, and this closes the
# third:
#
#   --all-features        cannot see a missing feature gate at all, since
#                         every gate is satisfied.
#   --workspace           cannot see it either: feature unification across
#                         the workspace turns on features no single crate
#                         asked for, so a target that needs `log-list`
#                         compiles because some sibling enabled it.
#   -p, one at a time     compiles exactly what the manifest declares.
#                         This is what a consumer gets.
#
# Five test targets shipped without the gate their imports needed between
# 2026-11-27 and 2026-12-01, and CI said so on every push. The local gate
# set passed every time, because every cargo line in gates.sh used
# --all-features. Three of the five needed `-p` rather than --workspace
# to appear.
#
# --no-run: the point is that every target compiles. Behaviour is the
# all-features test run's business.
set -euo pipefail
cd "$(dirname "$0")/.."

failed=0
while read -r pkg; do
    if ! out=$(RUSTFLAGS=-Dwarnings cargo test -p "$pkg" --no-run 2>&1); then
        failed=1
        echo "FAIL $pkg"
        printf '%s\n' "$out" | grep -E '^error' | head -3 | sed 's/^/      /'
    fi
done < <(
    cargo metadata --no-deps --format-version 1 \
        | python3 -I -c 'import json,sys; [print(p["name"]) for p in json.load(sys.stdin)["packages"]]' \
        | sort
)
exit "$failed"
