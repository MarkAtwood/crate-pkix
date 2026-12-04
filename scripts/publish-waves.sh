#!/usr/bin/env bash
# publish-waves.sh -- publish the drifted crates to crates.io in dependency order.
#
#   scripts/publish-waves.sh --plan      # print the order, touch nothing
#   scripts/publish-waves.sh --dry-run   # verify as far as is possible
#   scripts/publish-waves.sh             # publish for real, one wave at a time
#
# HOW FAR --dry-run CAN GET, which is less than it looks. `cargo publish`
# resolves a packaged crate's dependencies against the registry in order to
# write its lockfile, so a crate needing a sibling this release has not sent
# yet cannot be packaged at all. --no-verify does not help: it skips the
# build, not the resolution.
#
# So the rehearsal covers wave 1 and then stops, and the stop is reported as
# the end of what is checkable rather than as a failure. Waves 2 onward are
# verified as the real run sends them, each against a registry that already
# holds the wave before it.
#
# What this means in practice: --dry-run proves the five crates you send
# first are sound. The rest is covered by the per-package builds in
# `gates.sh --release-ready`, which compile every member from its own
# manifest, and by the order check above.
#
# WHY A SCRIPT. Twenty-nine crates whose dependencies must already be on
# crates.io when each one goes up. Hand-typing that order is how a release
# gets published half-done, and a half-published wave cannot be taken back:
# this workspace does not yank, it builds forward. The order below is not
# hand-maintained -- it is the topological order of the workspace's own
# non-dev dependency edges, recomputed by --plan against cargo metadata and
# checked against this list, so a manifest change that reorders the waves
# fails here instead of failing against the registry.
#
# RESUMABLE. Every crate is skipped when its target version is already on
# crates.io, so a run interrupted in wave 3 can simply be run again. That is
# the property that matters most: the failure mode this script exists to
# prevent is someone deciding, mid-release, whether it is safe to re-run.
#
# AUTHENTICATION IS THE OPERATOR'S. Nothing here reads or writes a token;
# `cargo publish` uses the credentials already configured for the registry.
set -uo pipefail

cd "$(dirname "$0")/.." || exit 1

MODE="publish"
case "${1-}" in
    --plan)    MODE="plan" ;;
    --dry-run) MODE="dry-run" ;;
    "")        ;;
    *) printf 'usage: %s [--plan|--dry-run]\n' "$0" >&2; exit 2 ;;
esac

# Dependency waves. Crates within a wave have no dependency on each other
# and may go up in any order; a wave must complete before the next starts.
WAVE_1="pkix-aia pkix-dnssec-anchor pkix-identity pkix-net-guard pkix-path pkix-pkilint-bridge pkix-policy-pkilint pkix-truststore-pkcs11"
WAVE_2="pkix-ac pkix-aia-http pkix-chain-simple pkix-composite pkix-ct pkix-dane pkix-lint pkix-mta-sts pkix-path-builder pkix-revocation pkix-truststore"
WAVE_3="pkix-ct-google pkix-dane-resolver pkix-lint-cabf pkix-mta-sts-resolver pkix-profiles pkix-revocation-http pkix-truststore-system pkix-zlint-bridge"
WAVE_4="pkix-chain pkix-mta-sts-http pkix-policy-zlint pkix-profiles-cabf"
WAVE_5="pkix-rustls pkix-tlsrpt"

# pkix-lint-cabf and pkix-profiles-cabf depend on each other, and the order
# between them works only because of a deliberate detail. The runtime edge
# is one-way (profiles-cabf -> lint-cabf); the reverse is a dev dependency
# left WITHOUT a version, so `cargo publish` strips it instead of forming a
# cycle. pkix-lint-cabf/Cargo.toml says so at the declaration.
#
# That distinction is the whole reason --plan counts dev edges by whether
# they carry a version. A dev dependency written `{ workspace = true }`
# inherits one, which is kept in the published manifest and must resolve;
# 21 of this workspace's 23 sibling dev edges are that kind. Ignoring them
# put pkix-ct-google in wave 1 ahead of the pkix-ct it needs, which the
# dry-run caught at the second crate.

say()  { printf '%s\n' "$*"; }
fail() { printf 'publish-waves: %s\n' "$*" >&2; exit 1; }

local_version() {
    cargo metadata --format-version 1 --no-deps 2>/dev/null \
        | python3 -I -c "
import json,sys
want = sys.argv[1]
for p in json.load(sys.stdin)['packages']:
    if p['name'] == want:
        print(p['version']); break
" "$1"
}

published_version() {
    python3 -I -c "
import json, sys, urllib.request, urllib.error
req = urllib.request.Request('https://crates.io/api/v1/crates/' + sys.argv[1],
                             headers={'User-Agent': 'pkix-publish-waves'})
try:
    with urllib.request.urlopen(req, timeout=30) as r:
        print(json.load(r)['crate']['max_version'])
except urllib.error.HTTPError as e:
    print('NONE' if e.code == 404 else 'UNREACHABLE')
except Exception:
    print('UNREACHABLE')
" "$1"
}

# The order is derived, not trusted. A manifest change that moves a crate
# between waves has to fail here rather than against the registry, where
# half the set is already up.
verify_order() {
    # The declared waves go in as one argument, pipe-separated, because the
    # Python script itself arrives on stdin via the heredoc.
    python3 -I - "$WAVE_1|$WAVE_2|$WAVE_3|$WAVE_4|$WAVE_5" <<'PYEOF'
import collections, json, subprocess, sys

waves = [w.split() for w in sys.argv[1].split("|")]
declared = [c for w in waves for c in w]

md = json.loads(subprocess.run(
    ["cargo", "metadata", "--format-version", "1", "--all-features"],
    capture_output=True, text=True, check=True).stdout)
members = set(md["workspace_members"])
names = {p["name"] for p in md["packages"] if p["id"] in members}
deps = collections.defaultdict(set)
for p in md["packages"]:
    if p["id"] not in members:
        continue
    for d in p["dependencies"]:
        # A dev-dependency with NO version requirement is stripped from
        # the published manifest, so it constrains nothing. One WITH a
        # version is kept and has to resolve against the registry before
        # `cargo publish` will verify the package -- so it constrains the
        # order exactly like a normal dependency. `{ workspace = true }`
        # in [dev-dependencies] inherits a version from the workspace
        # table, which makes the constraining case the common one here:
        # 21 of this workspace's 23 sibling dev edges carry a version.
        if d["kind"] == "dev" and d["req"] == "*":
            continue
        if d["name"] in names and d["name"] != p["name"]:
            deps[p["name"]].add(d["name"])

unknown = sorted(set(declared) - names)
if unknown:
    sys.exit(f"publish-waves: not workspace members: {unknown}")

# The check this script went without, and the one that matters most: the
# lists above were verified for ORDER and never for COMPLETENESS, so a
# publishable crate absent from every wave was simply never published and
# nothing said so. Four were -- pkix-composite, pkix-pkilint-bridge,
# pkix-policy-pkilint, pkix-truststore-pkcs11 -- and pkix-composite had a
# bumped version waiting, so a release run would have left it claiming a
# crates.io version whose code it does not match. That is exactly the
# invariant scripts/check-registry-divergence.sh exists to defend, undone
# by the script meant to resolve it.
#
# `publish` is None in cargo metadata for a publishable crate and [] for
# one marked `publish = false`; the three dev-tooling crates are the
# latter and are correctly absent.
publishable = {
    p["name"]
    for p in md["packages"]
    if p["id"] in members and p.get("publish") is None
}
undeclared = sorted(publishable - set(declared))
if undeclared:
    sys.exit(
        "publish-waves: publishable but in no wave, so a release would "
        f"silently skip them: {undeclared}"
    )

dup = sorted(c for c, n in collections.Counter(declared).items() if n > 1)
if dup:
    sys.exit(f"publish-waves: duplicated in the wave lists: {dup}")

remaining, computed = set(declared), []
while remaining:
    ready = sorted(c for c in remaining if not (deps[c] & remaining))
    if not ready:
        sys.exit(f"publish-waves: dependency cycle among {sorted(remaining)}")
    computed.append(ready)
    remaining -= set(ready)

if [sorted(w) for w in waves] != computed:
    print("publish-waves: the declared waves no longer match the manifests.",
          file=sys.stderr)
    for n, (d, c) in enumerate(zip([sorted(w) for w in waves], computed), 1):
        if d != c:
            print(f"  wave {n} declared: {d}", file=sys.stderr)
            print(f"  wave {n} computed: {c}", file=sys.stderr)
    if len(waves) != len(computed):
        print(f"  wave count declared {len(waves)}, computed {len(computed)}",
              file=sys.stderr)
    sys.exit(1)
print(f"order verified against cargo metadata: {len(declared)} crates, {len(waves)} waves")
PYEOF
}

[ "$MODE" = "plan" ] || {
    [ -z "$(git status --porcelain)" ] || fail "working tree is dirty; publish from a committed tree"
    branch="$(git rev-parse --abbrev-ref HEAD)"
    [ "$branch" = "main" ] || fail "on branch '$branch', expected main"
}

verify_order || fail "wave order does not match the manifests"

wave_number=0
for wave in "$WAVE_1" "$WAVE_2" "$WAVE_3" "$WAVE_4" "$WAVE_5"; do
    wave_number=$((wave_number + 1))
    say ""
    say "=== wave $wave_number"
    for crate in $wave; do
        lv="$(local_version "$crate")"
        [ -n "$lv" ] || fail "$crate: no version in cargo metadata"
        pv="$(published_version "$crate")"
        case "$pv" in
            UNREACHABLE) fail "$crate: crates.io did not answer; stopping rather than guessing" ;;
            "$lv")       say "  skip      $crate $lv (already published)"; continue ;;
        esac
        case "$MODE" in
            plan)    say "  would publish $crate $lv (registry has ${pv})" ;;
            dry-run)
                say "  dry-run   $crate $lv"
                out="$(mktemp)"
                if cargo publish -p "$crate" --dry-run >"$out" 2>&1; then
                    rm -f "$out"
                else
                    # Needing a sibling this release has not sent yet is
                    # where a rehearsal ends, not a fault in the package.
                    if grep -q 'failed to select a version for the requirement `pkix-' "$out"; then
                        rm -f "$out"
                        say ""
                        say "  stop: $crate needs a sibling this release has not"
                        say "  published yet, so verification cannot go further."
                        say "  Everything above it verified. This is inherent to a"
                        say "  coordinated release and says nothing about the package."
                        exit 0
                    fi
                    cat "$out" >&2
                    rm -f "$out"
                    fail "$crate: dry-run failed"
                fi
                ;;
            publish) say "  publish   $crate $lv (registry has ${pv})"
                     cargo publish -p "$crate" || fail "$crate: publish failed -- re-run to resume" ;;
        esac
    done
done

say ""
case "$MODE" in
    plan)    say "plan only; nothing was published" ;;
    dry-run) say "dry-run complete; nothing was published" ;;
    publish) say "all waves published" ;;
esac
