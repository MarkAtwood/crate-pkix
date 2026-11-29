#!/usr/bin/env python3
"""Report OS surface in the production code of every workspace crate.

Answers one question per crate: what does this crate need from an
operating system, and does its declared posture admit that?

Why a script and not a grep. A grep over `src/` is drowned by inline
`#[cfg(test)] mod tests` blocks, by doc comments that quote the very
constructs being looked for, and by prose arguing that a clock must NOT
be read. All three are noise for this question and all three are more
common in this workspace than the real hits. This strips them first.

What it strips, in order:
  1. `#[cfg(test)]`-attributed items, by brace matching from the
     attribute to the end of the item it attaches to. That removes
     inline test modules and test-only functions.
  2. Doc comments (`///`, `//!`) and ordinary line comments. A comment
     saying "a cache that read SystemTime::now() would be wrong" is
     the opposite of a finding.
  3. Block comments.

It does NOT parse Rust. A string literal containing `thread::spawn`
would be reported; none exists today, and a false positive that makes
someone read the line is the right failure direction for a gate.

Usage:
    python3 -I scripts/os-surface.py            # report
    python3 -I scripts/os-surface.py --check    # gate: exit 1 on a
                                                # finding not in the
                                                # recorded baseline
"""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

#: Hazard classes. Each is (class, human name, [regexes]).
#:
#: Grouped by what they cost a caller rather than by Rust module, because
#: the question is about the caller's environment: a crate that reads a
#: clock cannot be driven deterministically, one that spawns a thread
#: cannot be confined to the caller's executor, one that holds a global
#: lock can block the caller's poll.
CLASSES: list[tuple[str, str, list[str]]] = [
    (
        "clock",
        "reads a clock instead of taking the time as a parameter",
        [r"\bInstant::now\s*\(", r"\bSystemTime::now\s*\(",
         r"\bUtc::now\s*\(", r"\bLocal::now\s*\(",
         r"\bclock_gettime\b", r"\blibc::time\b"],
    ),
    (
        "thread",
        "creates or joins OS threads",
        [r"\bthread::spawn\s*\(", r"\bthread::Builder\b",
         r"\bJoinHandle\b", r"\bthread::scope\s*\("],
    ),
    (
        "sleep",
        "sleeps or yields on the caller's thread",
        [r"\bthread::sleep\s*\(", r"\bthread::yield_now\s*\(",
         r"\bsleep\s*\(\s*Duration"],
    ),
    (
        "global",
        "holds mutable process-wide state",
        [r"\bstatic\s+mut\b", r"\bOnceLock\s*<", r"\bOnceCell\s*<",
         r"\bLazy\s*<", r"\blazy_static\b", r"\bonce_cell\b"],
    ),
    (
        "fs",
        "reads or writes the filesystem",
        [r"\bstd::fs\b", r"\bFile::(open|create)\s*\(",
         r"\bfs::(read|read_to_string|write|metadata|canonicalize)\s*\("],
    ),
    (
        "net",
        "opens sockets directly",
        [r"\bstd::net\b", r"\bTcpStream\b", r"\bTcpListener\b",
         r"\bUdpSocket\b", r"\bToSocketAddrs\b"],
    ),
    (
        "process",
        "spawns subprocesses",
        [r"\bstd::process\b", r"\bCommand::new\s*\("],
    ),
    (
        "env",
        "reads process environment",
        [r"\bstd::env\b", r"\benv::(var|var_os|args)\s*\("],
    ),
    (
        "blocking",
        "blocks on an async runtime from sync code",
        [r"\bblock_on\s*\(", r"\bRuntime::new\s*\(",
         r"\bblocking_(get|send|recv|read|write|lock)\s*\("],
    ),
    (
        "dylib",
        "loads a shared library at runtime",
        [r"\blibloading\b", r"\bdlopen\b", r"\bLibrary::(new|open)\s*\("],
    ),
]

COMPILED = [(c, name, [re.compile(p) for p in pats]) for c, name, pats in CLASSES]


#: A `#[cfg(..)]` attribute whose predicate mentions `test` as a bare
#: token: `#[cfg(test)]`, `#[cfg(all(test, feature = "std"))]`,
#: `#[cfg(any(test, feature = "x"))]`. The negative lookbehind keeps
#: `#[cfg(feature = "testing")]` out of it -- a feature whose name
#: merely starts with "test" gates production code.
CFG_TEST = re.compile(r'#\[cfg\((?:[^\]]*[^\w"])?test(?:[^\w"][^\]]*)?\)\]')


def strip_cfg_test(src: str) -> str:
    """Remove every item gated on `test`.

    Brace-matches from the attribute to the end of the item. An item
    with no braces (a `use`, say) ends at the first `;`.
    """
    out = []
    i = 0
    while True:
        m = CFG_TEST.search(src, i)
        if m is None:
            out.append(src[i:])
            return "".join(out)
        out.append(src[i:m.start()])
        k = m.end()
        # Find the item's opening brace, or its terminating semicolon.
        depth = 0
        started = False
        while k < len(src):
            ch = src[k]
            if ch == "{":
                depth += 1
                started = True
            elif ch == "}":
                depth -= 1
                if started and depth == 0:
                    k += 1
                    break
            elif ch == ";" and not started:
                k += 1
                break
            k += 1
        i = k


def strip_comments(src: str) -> str:
    """Remove block comments, doc comments and line comments."""
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return "\n".join(
        "" if re.match(r"\s*(///|//!|//)", line) else line
        for line in src.splitlines()
    )


def production_source(path: pathlib.Path) -> str:
    return strip_comments(strip_cfg_test(path.read_text()))


def crate_of(path: pathlib.Path) -> str:
    return path.relative_to(ROOT).parts[0]


def scan() -> dict[str, dict[str, list[tuple[str, int, str]]]]:
    """Map crate -> class -> [(file, line, text)]."""
    files = subprocess.run(
        ["git", "ls-files", "pkix-*/src/**/*.rs", "pkix-*/src/*.rs"],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout.split()
    found: dict[str, dict[str, list[tuple[str, int, str]]]] = {}
    for rel in sorted(set(files)):
        path = ROOT / rel
        if not path.is_file():
            continue
        text = production_source(path)
        for lineno, line in enumerate(text.splitlines(), start=1):
            for cls, _name, pats in COMPILED:
                if any(p.search(line) for p in pats):
                    found.setdefault(crate_of(path), {}).setdefault(cls, []).append(
                        (rel, lineno, line.strip())
                    )
    return found


BASELINE = ROOT / "scripts" / "os-surface-baseline.toml"

#: A posture that forbids all OS surface. A crate claiming it and
#: carrying any is a contradiction, not an allowance to be granted.
NO_SURFACE_POSTURES = {"no-std"}

VALID_POSTURES = {"no-std", "std-no-os", "os-bound", "dev-tool"}


def load_baseline() -> dict[str, dict]:
    try:
        import tomllib
    except ImportError:  # pragma: no cover - Python < 3.11
        sys.exit(
            "os-surface: needs Python 3.11 or newer for tomllib, to read "
            f"{BASELINE.relative_to(ROOT)}. Reporting still works without "
            "it: run without --check."
        )

    if not BASELINE.is_file():
        sys.exit(f"os-surface: {BASELINE} is missing; the gate cannot run")
    data = tomllib.loads(BASELINE.read_text())
    classes = {c for c, _n, _p in CLASSES}
    for crate, entry in data.items():
        posture = entry.get("posture")
        if posture not in VALID_POSTURES:
            sys.exit(
                f"os-surface: {crate} declares posture {posture!r}; "
                f"expected one of {sorted(VALID_POSTURES)}"
            )
        if not (ROOT / crate / "Cargo.toml").is_file():
            sys.exit(
                f"os-surface: the baseline has an entry for {crate}, which "
                "is not a crate in this workspace. Remove the entry."
            )
        unknown = set(entry.get("allow", [])) - classes
        if unknown:
            sys.exit(
                f"os-surface: {crate} allows unknown class(es) "
                f"{sorted(unknown)}; known classes are {sorted(classes)}"
            )
        if posture in NO_SURFACE_POSTURES and entry.get("allow"):
            sys.exit(
                f"os-surface: {crate} claims posture {posture!r} and also "
                "allows OS surface. One of the two is wrong."
            )
        if not entry.get("reason", "").strip():
            sys.exit(
                f"os-surface: {crate} allows OS surface with no reason. "
                "An allowance nobody explained is the thing this gate "
                "exists to prevent."
            )
    return data


def report(found: dict) -> None:
    for crate in sorted(found):
        print(f"\n{crate}")
        for cls, _name, _pats in COMPILED:
            hits = found[crate].get(cls)
            if not hits:
                continue
            print(f"  {cls}:")
            for rel, lineno, text in hits:
                print(f"    {rel}:{lineno}  {text[:96]}")
    print(f"\n{sum(len(v) for d in found.values() for v in d.values())} hits "
          f"across {len(found)} crates")


POSTURE_DOC = ROOT / "OS-SURFACE.md"


def check_doc_agrees(baseline: dict[str, dict]) -> list[str]:
    """Cross-check `OS-SURFACE.md`'s table against the baseline.

    The document and the baseline are two statements of the same thing,
    written for different readers, and nothing else keeps them in step.
    A posture table that has drifted is worse than none, because it is
    the thing a person reads when deciding whether this workspace will
    touch their filesystem.
    """
    if not POSTURE_DOC.is_file():
        return [f"{POSTURE_DOC.name} is missing; the postures are unrecorded"]
    doc = POSTURE_DOC.read_text()
    problems = []
    for crate, entry in sorted(baseline.items()):
        row = re.search(rf"^\|\s*`{re.escape(crate)}`\s*\|(.*)$", doc, re.M)
        if row is None:
            problems.append(
                f"{crate} is in the baseline and has no row in "
                f"{POSTURE_DOC.name}"
            )
            continue
        cells = [c.strip() for c in row.group(1).split("|")]
        # posture | no_std | allowed
        declared = cells[0].split()[0] if cells[0] else ""
        if declared != entry["posture"]:
            problems.append(
                f"{crate}: {POSTURE_DOC.name} says posture {declared!r}, "
                f"the baseline says {entry['posture']!r}"
            )
        listed = set() if cells[2].strip() in {"", "\u2014"} else {
            a.strip().strip("`") for a in cells[2].split(",")
        }
        if listed != set(entry["allow"]):
            problems.append(
                f"{crate}: {POSTURE_DOC.name} lists {sorted(listed)} as "
                f"allowed, the baseline allows {sorted(entry['allow'])}"
            )
    return problems


def check(found: dict) -> int:
    baseline = load_baseline()
    names = {c: n for c, n, _p in CLASSES}
    violations: list[str] = check_doc_agrees(baseline)

    for crate in sorted(found):
        entry = baseline.get(crate)
        allowed = set(entry.get("allow", [])) if entry else set()
        for cls, _name, _pats in COMPILED:
            hits = found[crate].get(cls)
            if not hits or cls in allowed:
                continue
            where = ", ".join(f"{rel}:{line}" for rel, line, _t in hits[:4])
            if len(hits) > 4:
                where += f", and {len(hits) - 4} more"
            posture = f" (posture {entry['posture']!r})" if entry else ""
            violations.append(
                f"{crate}{posture} {names[cls]} and is not allowed to: {where}"
            )

    # An allowance that no longer matches any code is stale: it tells the
    # next reader the crate still needs something it does not.
    for crate, entry in sorted(baseline.items()):
        for cls in entry.get("allow", []):
            if not found.get(crate, {}).get(cls):
                violations.append(
                    f"{crate} is allowed {cls!r} and no longer has any; "
                    "drop the allowance so the baseline keeps meaning "
                    "something"
                )

    if violations:
        print("os-surface: the gate failed.\n")
        for v in violations:
            print(f"  {v}")
        print(
            "\nEither remove the dependency, or add it to "
            f"{BASELINE.relative_to(ROOT)} with a reason. See OS-SURFACE.md "
            "for what each posture claims."
        )
        return 1

    crates = len(baseline)
    print(
        f"os-surface: clean. {sum(len(v) for d in found.values() for v in d.values())} "
        f"hits, every one allowed by one of {crates} baseline entries, no "
        f"allowance is stale, and {POSTURE_DOC.name} agrees with all of them."
    )
    return 0


def main() -> int:
    found = scan()
    if "--check" in sys.argv[1:]:
        return check(found)
    report(found)
    return 0


if __name__ == "__main__":
    sys.exit(main())
