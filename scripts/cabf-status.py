#!/usr/bin/env python3
"""Report when a CA/B Forum section this workspace cites has moved.

The IETF side of this is watched by `scripts/rfc-status.py`. The forum
side was not, and the Baseline Requirements renumber: 7.1.3 has already
split into 7.1.3.1 and 7.1.3.2 across its history. A ballot that
renumbers a section leaves a lint citing a section that is gone, and
the lint keeps firing with a citation an operator cannot follow --
`Lint::spec_section_id` is the string an operator deviates from by
name, so a stale one is worse than a missing one.

Reads every `cabf-tls-br-<section>` identifier out of the tracked tree
and checks each against the headings of the Baseline Requirements,
which the forum publishes as Markdown.

Usage:
    python3 -I scripts/cabf-status.py            # report
    python3 -I scripts/cabf-status.py --check    # exit 1 on a finding
    python3 -I scripts/cabf-status.py --offline BR.md

A third form appears in the tree -- `BR 7.1.4.3`, with no section
sign -- and is deliberately not matched. Every section it names today
is already caught by one of the two forms above, so matching it would
add no coverage, while `BR` followed by a dotted number is ambiguous
enough to risk a false finding. A watcher that cries wolf gets ignored,
which is the same reason a failure to fetch exits 2 rather than
reporting drift.

Only one direction is a finding. A cited section that the document no
longer has is drift. The reverse -- a BR section nothing here cites --
is not: the Baseline Requirements run to hundreds of sections and this
workspace lints a deliberate handful, so a totality check that way
would be noise forever.

`--offline` takes a saved copy, so the gate can be re-run without
fetching and so a CI network failure is distinguishable from a finding:
a fetch that fails exits 2 and says so, and the workflow does not raise
an issue on a 2. Raising one because GitHub was unreachable would train
everyone to ignore the issues.
"""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
# The forum's own source for the Baseline Requirements. Markdown, which
# is why this check is cheap: the PDF would need parsing.
BR_URL = "https://raw.githubusercontent.com/cabforum/servercert/main/docs/BR.md"

#: Exit codes, distinct so the workflow can tell a finding from a
#: failure to look.
OK, FINDING, UNAVAILABLE = 0, 1, 2

#: Every citation form this workspace uses.
#:
#: `spec_section_id` is written two ways, and both are live:
#: `cabf-tls-br-7.1.2.7.8` on most lints and `cabf-br-tls-7.2.1` on the
#: five CRL-profile ones. Matching only the first spelling left those
#: five invisible to this check, which is the failure it exists to
#: prevent, so both orderings are matched rather than one being
#: declared canonical by a script nobody reads.
#:
#: `TLS BR §7.1` is the prose shape, used in rustdoc and Markdown,
#: and it reaches sections no lint has an id for -- §3.2.2.9 and
#: §7.1.4.2 among them.
CITATION = re.compile(
    r"cabf-(?:tls-br|br-tls)-(\d+(?:\.\d+)*)"
    r"|TLS BR\s*\u00a7\s*(\d+(?:\.\d+)*)"
)

#: A BR heading: one to six hashes, the section number, the title.
HEADING = re.compile(r"^#{1,6}\s+(\d+(?:\.\d+)*)\.?\s+(.*?)\s*$")


def cited_sections() -> dict[str, list[str]]:
    """Every BR section cited in the tracked tree, with where.

    Tracked files only, so a scratch note under `target/` cannot invent
    a citation this gate then has to keep satisfying. This file is
    skipped: it names sections in order to talk about checking them.
    """
    files = subprocess.run(
        ["git", "ls-files", "*.rs", "*.md", "*.toml", "*.py"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()

    found: dict[str, list[str]] = {}
    for name in files:
        if name == "scripts/cabf-status.py":
            continue
        try:
            text = (ROOT / name).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for groups in CITATION.findall(text):
            section = next(g for g in groups if g)
            found.setdefault(section, [])
            if name not in found[section]:
                found[section].append(name)
    return found


def br_headings(markdown: str) -> dict[str, str]:
    """Section number to heading title, for every numbered heading."""
    return {
        m.group(1): m.group(2)
        for line in markdown.splitlines()
        if (m := HEADING.match(line))
    }


def fetch(url: str) -> str:
    try:
        with urllib.request.urlopen(url, timeout=60) as response:
            return response.read().decode("utf-8")
    except (urllib.error.URLError, OSError, UnicodeDecodeError) as e:
        print(f"cabf-status: could not fetch {url}: {e}", file=sys.stderr)
        sys.exit(UNAVAILABLE)


def main() -> int:
    args = sys.argv[1:]
    check = "--check" in args

    if "--offline" in args:
        where = args.index("--offline") + 1
        if where >= len(args):
            sys.exit("cabf-status: --offline needs a path")
        try:
            markdown = pathlib.Path(args[where]).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            print(f"cabf-status: could not read the saved copy: {e}", file=sys.stderr)
            return UNAVAILABLE
    else:
        markdown = fetch(BR_URL)

    headings = br_headings(markdown)
    if not headings:
        # An empty parse means the document's shape changed, not that
        # every citation is stale. Reporting 10 findings here would be
        # a lie about which thing moved.
        print(
            "cabf-status: no numbered headings found. The Baseline "
            "Requirements' format has changed and this script needs "
            "updating; not reporting the citations as stale.",
            file=sys.stderr,
        )
        return UNAVAILABLE

    cited = cited_sections()
    missing = {s: w for s, w in cited.items() if s not in headings}

    print(f"cabf-status: {len(headings)} numbered sections in the Baseline Requirements")
    print(f"cabf-status: {len(cited)} cited here\n")
    for section in sorted(cited, key=lambda s: [int(p) for p in s.split(".")]):
        title = headings.get(section)
        mark = "ok  " if title else "GONE"
        print(f"  {mark} {section:<12} {title or '-- not a section any more'}")

    if missing:
        print(
            f"\ncabf-status: {len(missing)} cited section(s) are not in the "
            "Baseline Requirements any more:",
            file=sys.stderr,
        )
        for section, where in sorted(missing.items()):
            print(f"  {section} cited by {', '.join(where)}", file=sys.stderr)
        print(
            "\nA renumbering ballot is the usual cause. Fix the citation "
            "and the lint's spec_section_id together: an operator "
            "deviates from that string by name.",
            file=sys.stderr,
        )
        return FINDING if check else OK

    print("\ncabf-status: every cited section still exists.")
    return OK


if __name__ == "__main__":
    raise SystemExit(main())
