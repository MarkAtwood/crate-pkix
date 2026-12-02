#!/usr/bin/env python3
"""No dependency of a published crate may require a newer Rust than the
workspace declares.

CI proves this properly, by running `cargo check` on the declared MSRV
toolchain. This does not replace that -- a crate can declare a low
`rust-version` and still use a newer language feature -- but it needs no
second toolchain, so it can run in the local gate set, where the real
MSRV job cannot.

It is also the exact check for the failure that actually happened.
`certval 0.2.0-rc.4` declares `rust-version = 1.89` against a 1.88 floor,
which is a data mismatch sitting in plain sight in `cargo metadata`, and
it kept CI's MSRV job red from 2026-12-01 because nothing local looked.

Dependencies reachable only from an unpublished member are skipped. The
MSRV claim is a promise to consumers of published crates, and certval is
an optional oracle in `pkix-difftest`, which is `publish = false`:
letting it set the floor would raise the advertised minimum for
thirty-three crates that never link it. The CI job uses the same scope.
"""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent


def version_tuple(text: str) -> tuple[int, ...]:
    parts = [int(n) for n in re.findall(r"\d+", text)[:3]]
    return tuple(parts + [0] * (3 - len(parts)))


def metadata() -> dict:
    out = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--all-features"],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )
    if out.returncode != 0:
        # Cargo itself refused -- a malformed manifest, or a
        # `rust-version` below what the declared edition needs. Report
        # what it said rather than a traceback.
        print("msrv-floor: cargo metadata failed", file=sys.stderr)
        for line in out.stderr.strip().splitlines()[:6]:
            print(f"  {line}", file=sys.stderr)
        sys.exit(2)
    return json.loads(out.stdout)


def reachable_from(root_ids: list[str], nodes: dict[str, dict]) -> set[str]:
    """Every package id reachable from any of `root_ids`, exclusive."""
    seen: set[str] = set()
    stack = list(root_ids)
    while stack:
        current = stack.pop()
        for dep in nodes.get(current, {}).get("deps", []):
            if dep["pkg"] not in seen:
                seen.add(dep["pkg"])
                stack.append(dep["pkg"])
    return seen


def main() -> int:
    floor_text = tomllib.loads((ROOT / "Cargo.toml").read_text())[
        "workspace"]["package"]["rust-version"]
    floor = version_tuple(floor_text)

    meta = metadata()
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    members = meta["workspace_members"]

    published = [i for i in members if packages[i].get("publish") is None]
    unpublished = [i for i in members if packages[i].get("publish") is not None]

    # A dependency counts as dev-only when no published member reaches it.
    from_published = reachable_from(published, nodes) | set(published)
    dev_only = reachable_from(unpublished, nodes) - from_published

    over = []
    for pid, pkg in packages.items():
        if pid in members or pid in dev_only:
            continue
        declared = pkg.get("rust_version")
        if declared and version_tuple(declared) > floor:
            over.append(f'{pkg["name"]} {pkg["version"]} requires {declared}')

    checked = sum(
        1 for pid, p in packages.items()
        if pid not in members and pid not in dev_only and p.get("rust_version")
    )

    if over:
        print(f"msrv-floor: NOT clean -- workspace declares {floor_text}", file=sys.stderr)
        for line in sorted(over):
            print(f"  {line}", file=sys.stderr)
        print(
            "  Either raise rust-version, pin the dependency back, or keep it"
            " reachable only from an unpublished member.",
            file=sys.stderr,
        )
        return 1

    print(
        f"msrv-floor: clean -- {checked} dependencies of published crates "
        f"declare a rust-version, none above {floor_text} "
        f"({len(dev_only)} dev-only skipped)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
