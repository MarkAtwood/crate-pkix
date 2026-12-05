#!/usr/bin/env python3
"""Every path dependency's version requirement must admit the version the
local crate actually declares.

Most crates here reach a sibling through the `[workspace.dependencies]`
table, where the version is written once. A few cannot -- `pkix-bench`
needs `default-features = false`, which is ignored on a workspace
dependency whose own entry does not set it -- so they declare
`{ path = "...", version = "..." }` themselves, and nothing keeps that
copy in step with a bump.

That gap is not theoretical. `pkix-path` went to 0.7.0 and `pkix-bench`
kept asking for `^0.6.0`, a requirement no local version satisfies. All
twelve gates passed anyway: `Cargo.lock` was already resolved, and
nothing in the gate set asks Cargo to resolve again, so the broken
manifest was invisible until an unrelated dependency change forced a
re-resolve and the whole workspace stopped building.

This reads the requirements straight out of `cargo metadata --no-deps`,
which does no resolution at all and therefore still answers when the
workspace cannot be resolved -- the one state where the check is needed
most.

Exit status is 0 when every requirement is satisfiable, 1 otherwise.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

CARET = re.compile(r"^\^(\d+)(?:\.(\d+))?(?:\.(\d+))?$")
EXACT = re.compile(r"^=(\d+)\.(\d+)\.(\d+)$")
VERSION = re.compile(r"^(\d+)\.(\d+)\.(\d+)")


def parse_version(text: str) -> tuple[int, int, int] | None:
    """`major.minor.patch` from a version string, ignoring any
    pre-release or build suffix."""
    match = VERSION.match(text)
    if match is None:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def caret_admits(req: tuple[int, int | None, int | None], have: tuple[int, int, int]) -> bool:
    """Cargo's default caret semantics: the leftmost non-zero component
    is the one that may not change.

    `^0.7.0` admits 0.7.x and nothing else, which is why a minor bump of
    a 0.x crate breaks every requirement naming the old minor. `^1.2.3`
    admits anything from 1.2.3 up to but not including 2.0.0.
    """
    major, minor, patch = req
    lower = (major, minor or 0, patch or 0)
    if have < lower:
        return False
    if major != 0:
        return have[0] == major
    if minor is None:
        # `^0` admits every 0.x.
        return have[0] == 0
    if minor != 0:
        return have[:2] == (0, minor)
    if patch is None:
        # `^0.0` admits every 0.0.x.
        return have[:2] == (0, 0)
    # `^0.0.z` admits only that exact version.
    return have == (0, 0, patch)


def admits(req: str, have: tuple[int, int, int]) -> bool | None:
    """Whether `req` admits `have`, or `None` when this script does not
    understand the requirement.

    `None` is a failure, not a pass. A requirement form nobody here uses
    yet is a reason to teach this script, not a reason to wave it
    through -- the whole point is that an unchecked manifest is how the
    0.7.0 break survived twelve gates.
    """
    req = req.strip()
    if req == "*":
        return True
    match = CARET.match(req)
    if match is not None:
        groups = match.groups()
        return caret_admits(
            (
                int(groups[0]),
                None if groups[1] is None else int(groups[1]),
                None if groups[2] is None else int(groups[2]),
            ),
            have,
        )
    match = EXACT.match(req)
    if match is not None:
        return have == tuple(int(g) for g in match.groups())
    return None


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    try:
        raw = subprocess.run(
            ["cargo", "metadata", "--no-deps", "--format-version", "1"],
            cwd=root,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        stderr = getattr(exc, "stderr", "") or ""
        print(f"path-dep-versions: cargo metadata failed: {exc}\n{stderr}", file=sys.stderr)
        return 1

    metadata = json.loads(raw)

    # Members by the directory holding their manifest, which is what a
    # `path = "..."` dependency resolves to.
    by_dir: dict[Path, tuple[str, str]] = {}
    for package in metadata["packages"]:
        manifest_dir = Path(package["manifest_path"]).resolve().parent
        by_dir[manifest_dir] = (package["name"], package["version"])

    problems: list[str] = []
    checked = 0

    for package in metadata["packages"]:
        manifest_dir = Path(package["manifest_path"]).resolve().parent
        for dependency in package["dependencies"]:
            dep_path = dependency.get("path")
            if dep_path is None:
                continue
            req = dependency.get("req", "*")
            target_dir = Path(dep_path).resolve()
            target = by_dir.get(target_dir)
            if target is None:
                # A path outside the workspace. `fuzz` is its own
                # workspace and reaches in by path; nothing to compare
                # against here.
                continue
            name, version = target
            have = parse_version(version)
            if have is None:
                problems.append(
                    f"{package['name']}: {name} declares version {version!r}, "
                    f"which is not major.minor.patch"
                )
                continue
            verdict = admits(req, have)
            checked += 1
            if verdict is None:
                problems.append(
                    f"{package['name']}: requirement {req!r} on path dependency "
                    f"{name} is a form this check does not understand -- teach "
                    f"scripts/path-dep-versions.py rather than loosening it"
                )
            elif not verdict:
                problems.append(
                    f"{package['name']}: requires {name} {req}, but "
                    f"{name}/Cargo.toml declares {version}. Cargo cannot "
                    f"resolve this; update the requirement in "
                    f"{manifest_dir.relative_to(root)}/Cargo.toml"
                )

    if problems:
        print("path-dep-versions: unsatisfiable path dependencies\n", file=sys.stderr)
        for problem in problems:
            print(f"  {problem}", file=sys.stderr)
        print(
            "\nA path dependency that states a version must state one the local "
            "crate satisfies. Cargo.lock can hide this for as long as nothing "
            "re-resolves, which is why it is checked here and not left to a "
            "build.",
            file=sys.stderr,
        )
        return 1

    print(f"path-dep-versions: clean -- {checked} path requirements satisfiable")
    return 0


if __name__ == "__main__":
    sys.exit(main())
