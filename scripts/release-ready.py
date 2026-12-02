#!/usr/bin/env python3
"""Checks that only matter before a release, and that the eight gates cannot see.

The eight gates run `--workspace --all-features`. Two classes of defect
hide from that, and both reached main in this workspace on 2026-12-01:

1. A crate whose own manifest under-declares what its tests or examples
   need still builds, because workspace-wide feature unification has some
   OTHER member turn the missing feature on. `cargo test -p <crate>
   --all-features` then fails for whoever works on that crate alone.
   pkix-chain's example and pkix-truststore-system's tests were both
   broken this way; the latter ran ELEVEN tests fewer than it appeared to,
   while reporting no failures. A suite that does not compile is
   indistinguishable from a suite that passes when the check is "grep for
   FAILED". See PKIX-08yz.

2. A crate can change its public API while sitting at a version already
   on crates.io. No gate compares a crate to the registry, so pkix-ct
   took ten commits of API change at 0.4.2 with every gate green. See
   PKIX-7xdt.

Both only have anything to say when a manifest or a version changes, so
this is a flag rather than a ninth gate on every run: `gates.sh
--release-ready`. Running it on every iteration would tax the edit-gate
loop for a class of defect that arrives a few times a year.

HOW THE DIVERGENCE CHECK WORKS, and its one limitation. Downloading each
published .crate to diff it would need the network and a tarball per
crate. Git answers the same question locally: find the commit that
introduced the crate's CURRENT version string, then ask whether anything
under that crate's src/ has changed since. If the local version also
equals the registry's latest, any such change is unreleased divergence.

The limitation: it needs one network call per crate to learn the
registry's latest version. With --offline it skips check 2 and says so,
rather than passing silently.

  python3 -I scripts/release-ready.py             both checks
  python3 -I scripts/release-ready.py --offline   check 1 only
"""

from __future__ import annotations

import json
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AGENT = "pkix-release-check"


def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, **kw)


def publishable_members() -> list[tuple[str, str]]:
    """(name, version) for every workspace member that is not publish = false."""
    out = run(["cargo", "metadata", "--no-deps", "--format-version", "1"])
    if out.returncode != 0:
        sys.exit(f"release-ready: cargo metadata failed:\n{out.stderr}")
    meta = json.loads(out.stdout)
    members = []
    for pkg in meta["packages"]:
        # cargo reports publish = false as an empty registry list.
        if pkg.get("publish") == []:
            continue
        members.append((pkg["name"], pkg["version"]))
    return sorted(members)


def check_per_package(names: list[str]) -> list[str]:
    """Each crate's own manifest must declare what its targets need."""
    failures = []
    for i, name in enumerate(names, 1):
        print(f"  [{i}/{len(names)}] {name}", flush=True)
        out = run(["cargo", "test", "-p", name, "--all-features", "--no-run"])
        if out.returncode != 0:
            first = next(
                (ln for ln in out.stderr.splitlines() if ln.startswith("error")),
                "build failed",
            )
            failures.append(f"{name}: per-package build fails -- {first}")
    return failures


class RegistryUnreachable(Exception):
    """The registry did not answer, which is not the same as answering 'no'."""


def registry_version(name: str) -> str | None:
    """The highest version crates.io serves, or `None` if this crate has
    never been published.

    Raises `RegistryUnreachable` when the answer is simply unknown.

    The two used to be one `None`, and the caller reported both as
    "could not reach crates.io". That was wrong in the direction that
    blocks a release for no reason: a crate added to the workspace has
    nothing published to diverge from, and saying the network failed
    when it answered 404 sends whoever reads the gate looking for a
    problem that is not there. `HTTPError` is a subclass of `URLError`,
    so it has to be caught first or the 404 lands in the network arm
    again.
    """
    url = f"https://crates.io/api/v1/crates/{name}"
    req = urllib.request.Request(url, headers={"User-Agent": AGENT})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.load(resp)["crate"]["max_version"]
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise RegistryUnreachable(f"HTTP {e.code}") from e
    except (urllib.error.URLError, OSError) as e:
        raise RegistryUnreachable(f"{type(e).__name__}: {e}") from e
    except (KeyError, json.JSONDecodeError) as e:
        raise RegistryUnreachable("unexpected response shape") from e


def published_src_hashes(name: str, version: str) -> dict[str, str] | None:
    """SHA-256 of every src/ file in the published .crate, by relative path.

    This is the authoritative comparison, and it replaced a git-based
    heuristic that asked "has src/ changed since the commit that set this
    version". That heuristic has a false-positive mode with no fix:
    publishing leaves no commit, so a version set early, edited, and THEN
    published is indistinguishable from one published and then edited. A
    15 KB download per suspect crate buys the real answer.
    """
    import hashlib
    import io
    import tarfile

    url = f"https://static.crates.io/crates/{name}/{name}-{version}.crate"
    req = urllib.request.Request(url, headers={"User-Agent": AGENT})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            blob = resp.read()
    except (urllib.error.URLError, OSError):
        return None

    out = {}
    prefix = f"{name}-{version}/src/"
    try:
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
            for member in tar.getmembers():
                if not member.isfile() or not member.name.startswith(prefix):
                    continue
                fh = tar.extractfile(member)
                if fh is None:
                    continue
                rel = member.name[len(prefix):]
                out[rel] = hashlib.sha256(fh.read()).hexdigest()
    except (tarfile.TarError, EOFError):
        return None
    return out


def local_src_hashes(name: str) -> dict[str, str]:
    import hashlib

    root = ROOT / name / "src"
    out = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            rel = str(path.relative_to(root))
            out[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    return out


def check_divergence(members: list[tuple[str, str]]) -> list[str]:
    """A crate at an already-published version must match what was published."""
    failures = []
    unpublished = []
    for name, local in members:
        try:
            published = registry_version(name)
        except RegistryUnreachable as e:
            failures.append(f"{name}: crates.io lookup failed ({e}); divergence unchecked")
            continue
        if published is None:
            # Never published, so there is nothing to diverge from. Named
            # in the summary rather than passed over in silence: "clean"
            # has to mean every crate was accounted for.
            unpublished.append(name)
            continue
        if published != local:
            continue  # bumped and unreleased: the normal pre-release state
        remote = published_src_hashes(name, local)
        if remote is None:
            failures.append(
                f"{name}: at published {local} but its .crate could not be read, "
                "so divergence cannot be ruled out"
            )
            continue
        mine = local_src_hashes(name)
        changed = sorted(
            rel for rel in set(remote) | set(mine) if remote.get(rel) != mine.get(rel)
        )
        if changed:
            shown = ", ".join(changed[:3])
            more = f", and {len(changed) - 3} more" if len(changed) > 3 else ""
            failures.append(
                f"{name}: src differs from published {local} "
                f"({len(changed)} file(s): {shown}{more}) -- bump it before release"
            )
    if unpublished:
        print(
            f"  {len(unpublished)} crate(s) not yet on crates.io, so nothing to "
            f"compare: {', '.join(unpublished)}"
        )
    return failures


def main(argv: list[str]) -> int:
    offline = "--offline" in argv[1:]
    members = publishable_members()
    names = [n for n, _ in members]
    print(f"release-ready: {len(names)} publishable crates")

    print("\n(1/2) per-package builds")
    failures = check_per_package(names)

    print("\n(2/2) registry divergence")
    if offline:
        print("  skipped (--offline); check 2 needs one request per crate")
    else:
        failures += check_divergence(members)

    if failures:
        print("\nrelease-ready: NOT ready.\n", file=sys.stderr)
        for f in failures:
            print(f"  {f}", file=sys.stderr)
        return 1
    scope = "per-package builds" if offline else "per-package builds and registry versions"
    print(f"\nrelease-ready: clean -- {len(names)} crates, {scope}.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
