#!/usr/bin/env python3
"""Report when a specification this workspace stands on has moved.

Reads `scripts/rfc-manifest.toml` against the RFC Editor's own index and
reports two things about every RFC marked `normative`:

  * it has been obsoleted, and the successor is not acknowledged;
  * it has gained an updating RFC nobody here has read.

Plus two totality checks that keep the manifest honest, in both
directions: an RFC cited in the tree and missing from the manifest, and
a manifest entry nothing cites any more.

Usage:
    python3 -I scripts/rfc-status.py            # report
    python3 -I scripts/rfc-status.py --check    # exit 1 on a finding
    python3 -I scripts/rfc-status.py --offline INDEX.xml

The index is ~14 MB and fetched once. `--offline` takes a saved copy, so
the gate can be re-run without hammering rfc-editor.org and so a CI
network failure is distinguishable from a finding: a fetch that fails
exits 2 and says so, and the workflow does not raise an issue on a 2.
"""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "scripts" / "rfc-manifest.toml"
INDEX_URL = "https://www.rfc-editor.org/rfc-index.xml"
NS = {"r": "https://www.rfc-editor.org/rfc-index"}

#: Exit codes. Distinct so the workflow can tell a finding from a
#: failure to look: raising an issue because rfc-editor.org was down
#: would train everyone to ignore the issues.
OK, FINDING, UNAVAILABLE = 0, 1, 2


def cited_rfcs() -> dict[str, int]:
    """Every RFC number cited in the tree, with how many times.

    Searches the tracked tree only, so a stray file in `target/` or an
    untracked scratch note cannot add an entry the manifest must then
    carry forever.
    """
    files = subprocess.run(
        ["git", "ls-files", "*.rs", "*.md", "*.toml", "*.py"],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout.split()
    # This file and the manifest are excluded: both name RFCs in order to
    # talk about classifying them, and scanning them would make the
    # manifest a citation of itself.
    skip = {"scripts/rfc-status.py", "scripts/rfc-manifest.toml"}
    files = [f for f in files if f not in skip]
    # The negative lookahead is what stops `RFC822Name` being counted as a
    # citation of RFC 822. It is the
    # `cryptography` library's class for an rfc822Name SAN, and it
    # appears 134 times across the fixture generators; without the
    # lookahead the manifest would have to carry an entry for RFC 822 to
    # account for an API type name.
    pattern = re.compile(r"RFC ?(\d{3,5})(?![A-Za-z0-9])")
    counts: dict[str, int] = {}
    for rel in files:
        path = ROOT / rel
        if not path.is_file():
            continue
        try:
            text = path.read_text()
        except (UnicodeDecodeError, OSError):
            continue
        for num in pattern.findall(text):
            # Strip leading zeros so RFC 822 and RFC 0822 are one key.
            key = str(int(num))
            counts[key] = counts.get(key, 0) + 1
    return counts


def fetch_index(offline: pathlib.Path | None) -> bytes:
    if offline is not None:
        try:
            return offline.read_bytes()
        except OSError as e:
            # Same treatment as an unreachable server: a failure to look
            # is not a finding, and must not become one.
            print(f"rfc-status: cannot read {offline}: {e}", file=sys.stderr)
            sys.exit(UNAVAILABLE)
    try:
        with urllib.request.urlopen(INDEX_URL, timeout=120) as resp:
            return resp.read()
    except (urllib.error.URLError, OSError, TimeoutError) as e:
        print(
            f"rfc-status: could not fetch {INDEX_URL}: {e}\n"
            "This is a failure to look, not a finding. Nothing is reported.",
            file=sys.stderr,
        )
        sys.exit(UNAVAILABLE)


def parse_index(raw: bytes) -> dict[str, dict]:
    root = ET.fromstring(raw)
    index: dict[str, dict] = {}
    for entry in root.findall("r:rfc-entry", NS):
        doc_id = entry.findtext("r:doc-id", "", NS)
        if not doc_id.startswith("RFC"):
            continue
        index[str(int(doc_id[3:]))] = {
            "title": " ".join((entry.findtext("r:title", "", NS) or "").split()),
            "year": entry.findtext("r:date/r:year", "", NS),
            "status": entry.findtext("r:current-status", "", NS),
            "obsoleted_by": [
                str(int(x.text[3:]))
                for x in entry.findall("r:obsoleted-by/r:doc-id", NS)
                if x.text and x.text.startswith("RFC")
            ],
            "updated_by": [
                str(int(x.text[3:]))
                for x in entry.findall("r:updated-by/r:doc-id", NS)
                if x.text and x.text.startswith("RFC")
            ],
        }
    if len(index) < 9000:
        print(
            f"rfc-status: the index parsed to only {len(index)} entries, which is "
            "too few to be the real one. Treating as unavailable rather than "
            "reporting against a truncated index.",
            file=sys.stderr,
        )
        sys.exit(UNAVAILABLE)
    return index


def load_manifest() -> dict[str, dict]:
    try:
        import tomllib
    except ImportError:  # pragma: no cover
        sys.exit("rfc-status: needs Python 3.11 or newer for tomllib")
    data = tomllib.loads(MANIFEST.read_text())
    out: dict[str, dict] = {}
    for key, entry in data.items():
        m = re.fullmatch(r"rfc(\d{3,5})", key)
        if not m:
            sys.exit(f"rfc-status: {key!r} is not an `rfc<number>` section")
        for num, bead in entry.get("tracked_updates", {}).items():
            if not re.fullmatch(r"\d{3,5}", num):
                sys.exit(f"rfc-status: {key} tracks {num!r}, not an RFC number")
            if not re.match(r"PKIX-[a-z0-9.]+", str(bead)):
                sys.exit(
                    f"rfc-status: {key} tracks RFC {num} with {bead!r}, which is "
                    "not a bead id. A tracked update with nowhere to look is an "
                    "acknowledgement pretending to be a plan."
                )
        if entry.get("disposition") not in {"normative", "context"}:
            sys.exit(
                f"rfc-status: {key} has disposition "
                f"{entry.get('disposition')!r}; expected normative or context"
            )
        if not entry.get("why", "").strip():
            sys.exit(
                f"rfc-status: {key} has no `why`. An entry nobody explained is "
                "the thing this manifest exists to prevent."
            )
        out[str(int(m.group(1)))] = entry
    return out


def main() -> int:
    args = sys.argv[1:]
    check = "--check" in args
    offline = None
    if "--offline" in args:
        offline = pathlib.Path(args[args.index("--offline") + 1])

    manifest = load_manifest()
    index = parse_index(fetch_index(offline))
    cited = cited_rfcs()

    problems: list[str] = []
    findings: list[str] = []

    # --- totality, both directions -------------------------------------
    for num in sorted(cited, key=int):
        if num not in manifest and num in index:
            problems.append(
                f"RFC {num} is cited {cited[num]}x and is not in the manifest. "
                f"Classify it: \"{index[num]['title'][:60]}\""
            )
    for num in sorted(manifest, key=int):
        if num not in cited:
            problems.append(
                f"RFC {num} is in the manifest and nothing cites it any more. "
                "Drop the entry so the manifest keeps meaning something."
            )
        if num not in index:
            problems.append(f"RFC {num} is in the manifest and not in the RFC index.")

    # --- the watch -----------------------------------------------------
    for num in sorted(manifest, key=int):
        entry = manifest[num]
        if entry["disposition"] != "normative" or num not in index:
            continue
        info = index[num]
        # Two lists, because "somebody looked" and "nothing to do" are
        # different claims and collapsing them loses the backlog.
        # `acknowledged_updates`: read, and needs nothing here.
        # `tracked_updates`: read, needs work, and a bead says what.
        acked = {str(int(x)) for x in entry.get("acknowledged_updates", [])}
        tracked = entry.get("tracked_updates", {})
        acked |= {str(int(x)) for x in tracked}

        unacked_obs = [o for o in info["obsoleted_by"] if o not in acked]
        if unacked_obs:
            for o in unacked_obs:
                succ = index.get(o, {})
                findings.append(
                    f"**RFC {num} is obsoleted by RFC {o}.** "
                    f"RFC {num} is \"{info['title']}\"; "
                    f"RFC {o} ({succ.get('year','?')}) is "
                    f"\"{succ.get('title','?')}\". "
                    f"{'It is cited elsewhere in the tree.' if o in cited else 'It is cited nowhere in the tree.'}"
                )

        unacked_upd = [u for u in info["updated_by"] if u not in acked]
        if unacked_upd:
            lines = []
            for u in unacked_upd:
                upd = index.get(u, {})
                seen = "cited" if u in cited else "**not cited**"
                lines.append(
                    f"  - RFC {u} ({upd.get('year','?')}) "
                    f"\"{upd.get('title','?')[:68]}\" — {seen}"
                )
            findings.append(
                f"**RFC {num} has {len(unacked_upd)} update(s) nobody here has "
                f"acknowledged.**\n" + "\n".join(lines)
            )

    if problems:
        print("rfc-status: the manifest does not account for the tree.\n")
        for p in problems:
            print(f"  {p}")
        print(
            f"\nAdd or remove entries in {MANIFEST.relative_to(ROOT)}. Every RFC "
            "the tree cites must be classified, and every classification must "
            "still be cited."
        )
        return FINDING

    if findings:
        print("rfc-status: a specification this workspace stands on has moved.\n")
        for f in findings:
            print(f"- {f}\n")
        print(
            "To acknowledge one, add the moving RFC's number to that entry's\n"
            f"`acknowledged_updates` in {MANIFEST.relative_to(ROOT)}, with the\n"
            "reading recorded in the commit. Acknowledging is not the same as\n"
            "implementing: the list records that somebody looked."
        )
        return FINDING if check else OK

    normative = sum(1 for e in manifest.values() if e["disposition"] == "normative")
    tracked = {
        num: bead
        for e in manifest.values()
        for num, bead in e.get("tracked_updates", {}).items()
    }
    print(
        f"rfc-status: clean. {len(manifest)} RFCs classified "
        f"({normative} normative, {len(manifest) - normative} context); none "
        "watched has been obsoleted or gained an update nobody has read."
    )
    if tracked:
        print(
            f"\n{len(tracked)} update(s) are read and tracked as work, which is "
            "not the same as done:"
        )
        for num in sorted(tracked, key=int):
            title = index.get(num, {}).get("title", "?")
            print(f"  RFC {num}  {tracked[num]:12} {title[:56]}")
    return OK


if __name__ == "__main__":
    sys.exit(main())
