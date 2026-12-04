#!/usr/bin/env python3
"""Checks that only matter before a release, and that the gate sweep cannot see.

Counts are deliberately absent from this file's prose. It said "the eight
gates" while there were eleven, and scripts/gates.sh said the same, both
stale without anyone noticing -- a number in a comment about a list that
grows is a fact with an expiry date.

The gates run `--workspace --all-features`. Two classes of defect hide
from that, and both reached main in this workspace on 2026-12-01:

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
import os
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


def changed_crates(members: list[tuple[str, str]]) -> tuple[set[str], list[str]]:
    """Crate names whose own files changed and are not yet on the remote.

    Two sources, unioned, and both halves are needed. At the moment the
    gates run, a change is either uncommitted or committed-and-unpushed;
    neither half alone sees both. The sweep that broke `main` was
    uncommitted when the gates passed and unpushed when the push went
    out, so a guard watching only one of them would have missed it at one
    of the two moments it could still have been caught.

    Returns the names and a list of notes about what could not be
    determined, so an unreadable remote is reported rather than read as
    "nothing changed".
    """
    notes: list[str] = []
    names = {name for name, _ in members}
    paths: set[str] = set()

    # (1) the working tree against HEAD, staged and unstaged alike.
    porcelain = run(["git", "status", "--porcelain", "-z"])
    if porcelain.returncode != 0:
        notes.append("git status failed; the working tree was not inspected")
    else:
        for entry in porcelain.stdout.split("\0"):
            if len(entry) > 3:
                paths.add(entry[3:])

    # (2) HEAD against the remote tracking branch.
    upstream = run(["git", "rev-parse", "--verify", "--quiet", "@{upstream}"])
    if upstream.returncode != 0 or not upstream.stdout.strip():
        notes.append(
            "no upstream branch, so commits that are not yet pushed were not "
            "inspected; the working tree half still applies"
        )
    else:
        diff = run(["git", "diff", "--name-only", "-z", "@{upstream}...HEAD"])
        if diff.returncode != 0:
            notes.append("git diff against the upstream failed")
        else:
            paths.update(p for p in diff.stdout.split("\0") if p)

    # A path belongs to a crate when its first component is that crate's
    # directory. Workspace files (Cargo.toml, scripts/) belong to none, and
    # a change to one of those cannot make a published crate diverge --
    # the published tarball carries the crate's own files.
    changed = set()
    for path in paths:
        head = path.split("/", 1)[0]
        if head in names:
            changed.add(head)
    return changed, notes


def check_divergence(members: list[tuple[str, str]]) -> tuple[list[str], list[str]]:
    """A crate at an already-published version must match what was published.

    Returns (diverged, unchecked). Both fail, everywhere: "I could not
    reach crates.io" is not a pass, it is an absent answer, and a gate
    that reports clean when it checked nothing is the failure mode this
    whole check exists to prevent. The split is kept because the two need
    different words -- a reader has to know whether the source diverged
    or whether nobody looked.

    Gate mode once passed on unreachable, on the argument that reddening
    a dozens-of-times-a-day sweep over a network blip teaches people to
    ignore it. Overruled deliberately (Mark, 2026-12-04): the cost of a
    noisy gate is an annoyance, and the cost of a quiet one is a crate
    published against source nobody compared. PKIX_DIVERGENCE_OFFLINE=1
    is the way to say "I know, I am on a train" -- it reports loudly and
    exits 0, and it has to be typed.
    """
    failures = []
    unchecked = []
    unpublished = []
    for name, local in members:
        try:
            published = registry_version(name)
        except RegistryUnreachable as e:
            unchecked.append(f"{name}: crates.io lookup failed ({e})")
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
            unchecked.append(
                f"{name}: at published {local} but its .crate could not be read"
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
    return failures, unchecked


def gate(members: list[tuple[str, str]]) -> int:
    """Check 2 alone, over the crates whose own files changed. PKIX-yzw4.

    Cheap enough to run on every gate sweep, which is the point: check 2
    is the one that catches a published crate being edited without a
    bump, and it was reachable only through the full run. That run takes
    minutes because of check 1's per-package builds, so it lived behind
    a flag -- and the defect it guards reached main four waves running
    while every other gate passed.

    Scoped, it costs nothing when nothing changed: two git commands and
    no network. When something did change it is one version lookup and
    one ~15 KB tarball per crate that is BOTH changed and sitting at a
    published version.

    Not a replacement for scripts/check-registry-divergence.sh. That
    compares the whole published tarball -- Cargo.toml.orig, build
    scripts, tests, a file present in the package and absent from git --
    and remains the authority before a release. This is the fast guard
    that should make the authority boring to run.
    """
    changed, notes = changed_crates(members)
    for note in notes:
        print(f"  note: {note}")
    if not changed:
        print("  no published crate's own files changed; nothing to check")
        return 0

    suspect = [(n, v) for n, v in members if n in changed]
    print(f"  {len(suspect)} changed crate(s): {', '.join(n for n, _ in suspect)}")
    failures, unchecked = check_divergence(suspect)

    skipped = 0
    if unchecked and os.environ.get("PKIX_DIVERGENCE_OFFLINE") == "1":
        # The deliberate bypass. It must never read as a comparison that
        # happened, so it says what it skipped and the summary below
        # counts it apart.
        for u in unchecked:
            print(f"  NOT CHECKED: {u}")
        print(
            "  PKIX_DIVERGENCE_OFFLINE=1, so an unreachable registry is being "
            "accepted"
        )
        skipped = len(unchecked)
        unchecked = []

    # Fail closed: an absent answer is not a pass.
    all_failures = failures + [f"{u}; divergence unchecked" for u in unchecked]

    if all_failures:
        # Flushed first, or the gate's log shows the verdict above the
        # lines that explain which crates were even looked at.
        sys.stdout.flush()
        # The headline has to match what actually happened. A crate whose
        # registry copy could not be read has not been shown to diverge;
        # it has not been shown to match either, which is why it fails,
        # but calling that "no longer matches its code" would be a claim
        # nobody checked.
        headline = (
            "a published version no longer matches its code"
            if failures
            else "a published version could not be compared"
        )
        print(f"\ndivergence guard: {headline}.\n", file=sys.stderr)
        for f in all_failures:
            print(f"  {f}", file=sys.stderr)
        if failures:
            print(
                "\nBump each diverged crate. crates.io versions are immutable, "
                "so the repo has to stop claiming to be one it is not.",
                file=sys.stderr,
            )
        if len(all_failures) > len(failures):
            print(
                "\nAn unreachable registry fails this gate on purpose: a sweep "
                "that reports clean without comparing anything is the defect "
                "this check exists to catch. PKIX_DIVERGENCE_OFFLINE=1 accepts "
                "it deliberately.",
                file=sys.stderr,
            )
        return 1

    compared = len(suspect) - skipped
    if skipped:
        print(
            f"  {compared} of {len(suspect)} changed crate(s) match what is "
            f"published; {skipped} not compared"
        )
    else:
        print(f"  clean -- {compared} changed crate(s) match what is published")
    return 0


def main(argv: list[str]) -> int:
    args = argv[1:]
    offline = "--offline" in args
    members = publishable_members()
    names = [n for n, _ in members]

    if "--gate" in args:
        print("divergence guard: changed crates only")
        return gate(members)

    print(f"release-ready: {len(names)} publishable crates")

    print("\n(1/2) per-package builds")
    failures = check_per_package(names)

    print("\n(2/2) registry divergence")
    if offline:
        print("  skipped (--offline); check 2 needs one request per crate")
    else:
        diverged, unchecked = check_divergence(members)
        failures += diverged
        # Before a release, not knowing is disqualifying.
        failures += [f"{u}; divergence unchecked" for u in unchecked]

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
