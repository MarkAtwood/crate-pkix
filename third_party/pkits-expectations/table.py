#!/usr/bin/env python3
"""Assemble the harvested expectations into one table.

Reads each source's `expectations.json`, adds the three columns this
workspace has actually measured, and writes `table.json` and
`table.md`.

The two kinds of column are not the same kind of fact and the table says
so everywhere it can:

* **Observed.** `pkix-path`, OpenSSL and pyca/cryptography were run
  against the corpus by `pkix-difftest`, and the verdicts are
  measurements.
* **Expected.** Go, BouncyCastle, AOSP and Heimdal were not run. What is
  recorded is what each project's own committed test material asserts,
  which is evidence of behaviour and not a measurement of it. A stale
  test file says what was true when it was written.

Run from the repository root:

    python3 -I third_party/pkits-expectations/table.py [--check]
"""

from __future__ import annotations

import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import pkitscommon as pc  # noqa: E402

HERE = pathlib.Path(__file__).resolve().parent
BASELINE = pc.ROOT / "pkix-difftest" / "baseline-pkits.json"

#: Harvested columns, in the order the table shows them.
HARVESTED = ["go", "bouncycastle", "aosp", "heimdal"]

#: Observed columns, from `pkix-difftest`.
OBSERVED = ["pkix-path", "openssl", "pyca"]

#: Which observed oracles can be given the initial state RFC 5280 6.1.1
#: takes. `pkix-difftest` records this, and it matters: the OpenSSL CLI
#: and pyca's verifier take no initial-policy-set, so on the 35 vectors
#: that specify one they were asked a different question and their
#: verdict is not comparable with one that was asked the suite's.
#: Publishing those as disagreements would be an artefact of the harness.
HONOURS_INITIAL_STATE = {"pkix-path": True, "openssl": False, "pyca": False}

#: The two PKITS tests `pkix-path` does not evaluate, and why. Both are
#: documented limitations in the crate's own docs rather than results, so
#: the table shows them as declined rather than as a missing measurement.
PKIX_PATH_DECLINED = {
    "4.1.5 Valid DSA Parameter Inheritance Test5": (
        "DSA is not implemented; the recorded stance is verify-only and "
        "opt-in, and RFC 3279 2.3.2 domain-parameter inheritance is the "
        "awkward half of this one"
    ),
    "4.2.3 Valid pre2000 UTC notBefore Date Test3": (
        "UTCTime before 1970 is out of scope: der 0.8 supports 1970-2049 "
        "and lifting the floor would mean forking the DER layer"
    ),
}


def load_harvested() -> dict[str, dict]:
    out = {}
    for name in HARVESTED:
        path = HERE / name / "expectations.json"
        if not path.is_file():
            raise SystemExit(f"{path} missing; run its gen.py first")
        out[name] = json.loads(path.read_text())
    return out


def load_observed(manifest: pc.Manifest) -> tuple[dict[str, dict[str, str]], dict]:
    if not BASELINE.is_file():
        raise SystemExit(f"{BASELINE} missing")
    base = json.loads(BASELINE.read_text())
    cols: dict[str, dict[str, str]] = {o: {} for o in OBSERVED}
    for row in base["classified"]:
        name = manifest.by_name(row["name"])
        for v in row["verdicts"]:
            cols[v["oracle"]][name] = (
                pc.EXPECT_PASS if v["verdict"] == "pass" else pc.EXPECT_FAIL
            )
    meta = {
        "source": "pkix-difftest/baseline-pkits.json",
        "rows": len(base["classified"]),
    }
    return cols, meta


def summarise(column: dict[str, str], manifest: pc.Manifest) -> dict[str, int]:
    counts = {
        pc.EXPECT_PASS: 0,
        pc.EXPECT_FAIL: 0,
        pc.SKIPPED: 0,
        pc.NOT_COMPARABLE: 0,
        pc.NOT_ATTEMPTED: 0,
        "declined": 0,
    }
    for name in manifest.names:
        counts[column.get(name, pc.NOT_ATTEMPTED)] += 1
    return counts


def sections_touched(column: dict[str, str], manifest: pc.Manifest) -> set[str]:
    out = set()
    for name in manifest.names:
        v = column.get(name, pc.NOT_ATTEMPTED)
        if v in (pc.EXPECT_PASS, pc.EXPECT_FAIL):
            out.add(".".join(pc.dotted_of(name).split(".")[:2]))
    return out


def main() -> int:  # noqa: PLR0915 - it is one report, written once
    check = pc.args()
    manifest = pc.Manifest()
    harvested = load_harvested()
    observed, observed_meta = load_observed(manifest)

    columns: dict[str, dict[str, str]] = {}
    for name in HARVESTED:
        columns[name] = dict(harvested[name]["expectations"])
    for name in OBSERVED:
        columns[name] = dict(observed[name])

    # An oracle that cannot be given a non-default initial state did not
    # run the suite's test on the vectors that specify one.
    not_comparable: dict[str, int] = {}
    for test in manifest.tests:
        if pc.has_default_initial_state(test):
            continue
        for col in OBSERVED:
            if not HONOURS_INITIAL_STATE[col]:
                columns[col][test["Name"]] = pc.NOT_COMPARABLE
                not_comparable[col] = not_comparable.get(col, 0) + 1

    # `pkix-path` did not evaluate two tests, and the reason is a
    # documented scope decision rather than a gap in the measurement.
    declined = {"pkix-path": dict(PKIX_PATH_DECLINED)}
    for name, _reason in PKIX_PATH_DECLINED.items():
        columns["pkix-path"][name] = "declined"
    # Heimdal records its own, with its own reasons.
    declined["heimdal"] = {
        d["pkits"]: d["reason"] for d in harvested["heimdal"]["declined_with_a_reason"]
    }

    all_cols = HARVESTED + OBSERVED
    rows = []
    for name in manifest.names:
        row = {
            "pkits": name,
            "section": pc.dotted_of(name),
            "ground_truth": manifest.ground_truth(name),
        }
        for col in all_cols:
            row[col] = columns[col].get(name, pc.NOT_ATTEMPTED)
        rows.append(row)

    # Where two or more sources actually ran a test, do they agree?
    comparable = 0
    disagreements = []
    for row in rows:
        ran = {
            c: row[c]
            for c in all_cols
            if row[c] in (pc.EXPECT_PASS, pc.EXPECT_FAIL)
        }
        if len(ran) < 2:
            continue
        comparable += 1
        if len(set(ran.values())) > 1:
            disagreements.append(
                {
                    "pkits": row["pkits"],
                    "ground_truth": row["ground_truth"],
                    "verdicts": ran,
                }
            )

    payload = {
        "corpus": {
            "suite": "NIST PKITS, Path Validation Testing",
            "manifest": str(pc.MANIFEST.relative_to(pc.ROOT)),
            "tests": len(manifest.names),
            "version": "PKITS 1.0.1, posted 2011-04-14",
            "provenance": (
                "Developed by NIST with BAE Systems and the NSA. Public "
                "domain: a United States Government work under 17 USC 105."
            ),
        },
        "columns": {
            **{
                c: {
                    "kind": "expectation",
                    "source": harvested[c]["source"],
                    "what_is_measured": harvested[c]["what_is_measured"],
                }
                for c in HARVESTED
            },
            **{
                c: {
                    "kind": "observation",
                    "source": observed_meta,
                }
                for c in OBSERVED
            },
        },
        "summary": {c: summarise(columns[c], manifest) for c in all_cols},
        "sections_attempted": {
            c: sorted(sections_touched(columns[c], manifest), key=lambda s: int(s.split(".")[1]))
            for c in all_cols
        },
        "declined_with_a_reason": declined,
        "not_comparable_initial_state": not_comparable,
        "comparable_tests": comparable,
        "disagreements": disagreements,
        "rows": rows,
    }

    md = render(payload, manifest)
    j = json.dumps(payload, indent=2, sort_keys=True) + "\n"

    if check:
        bad = 0
        for path, text in ((HERE / "table.json", j), (HERE / "table.md", md)):
            if not path.is_file():
                print(f"could not compare: {path} missing", file=sys.stderr)
                bad = max(bad, 2)
            elif path.read_text() != text:
                print(f"DRIFT in {path.relative_to(pc.ROOT)}", file=sys.stderr)
                bad = max(bad, 1)
        if not bad:
            print("table.json and table.md: no drift")
        return bad

    (HERE / "table.json").write_text(j)
    (HERE / "table.md").write_text(md)
    print(f"wrote table.json and table.md: {len(rows)} rows, {len(all_cols)} columns")
    return 0


SHORT = {
    pc.EXPECT_PASS: "pass",
    pc.EXPECT_FAIL: "fail",
    pc.SKIPPED: "skip",
    pc.NOT_ATTEMPTED: "—",
    pc.NOT_COMPARABLE: "n/c",
    "declined": "decl",
}


def render(p: dict, manifest: pc.Manifest) -> str:
    all_cols = HARVESTED + OBSERVED
    out: list[str] = []
    w = out.append

    w("# NIST PKITS: what seven implementations expect of it\n")
    w(
        "249 certification-path tests, four projects' committed expectations\n"
        "and three measured columns. Generated by `table.py`; do not edit.\n"
    )
    w("## Read this first\n")
    w(
        "**Three of these columns are measurements and four are not.**\n"
        "`pkix-path`, `openssl` and `pyca` were run against the corpus by\n"
        "`pkix-difftest`. Go, BouncyCastle, AOSP and Heimdal were not run at\n"
        "all: what is recorded is what each project's own test material\n"
        "asserts about itself. That is evidence of behaviour, and a test file\n"
        "says what was true when it was written.\n"
    )
    w(
        "**A test a project does not run is not a test it fails.** `—` means\n"
        "the suite's test is not in that project's harness; `skip` means the\n"
        "harness carries it and does not run it; `decl` means the project\n"
        "declines it on the record, with a reason, and those reasons are\n"
        "listed below. None of the three is a failure, and reading them as\n"
        "one would turn a coverage table into a scoreboard that nothing here\n"
        "supports.\n"
    )
    w(
        "**The subject is coverage, not correctness.** PKITS is the only\n"
        "corpus that systematically exercises certificate policy processing,\n"
        "policy mapping, `inhibitAnyPolicy` and name constraints — the\n"
        "machinery the browser-shaped verifiers declined. The question worth\n"
        "asking of it is who attempts these 249 chains at all, and where the\n"
        "attempts disagree.\n"
    )
    c = p["corpus"]
    w(f"**The corpus is old.** {c['version']}, untouched since. {c['provenance']}\n")

    w("## Coverage\n")
    w("| column | kind | pass | fail | skip | not comparable | not attempted | declined |")
    w("|---|---|---:|---:|---:|---:|---:|---:|")
    for col in all_cols:
        s = p["summary"][col]
        kind = "observed" if col in OBSERVED else "expectation"
        w(
            f"| `{col}` | {kind} | {s[pc.EXPECT_PASS]} | {s[pc.EXPECT_FAIL]} | "
            f"{s[pc.SKIPPED]} | {s[pc.NOT_COMPARABLE]} | {s[pc.NOT_ATTEMPTED]} | "
            f"{s['declined']} |"
        )
    w("")
    w(
        "`n/c` is the one that needs explaining. The OpenSSL CLI and pyca's\n"
        "verifier take no initial-policy-set, so on the 35 vectors that\n"
        "specify one they were asked a different question than the suite\n"
        "asks. Their verdicts there are real, and they are not comparable\n"
        "with a verdict from something that was given the initial state;\n"
        "counting them as disagreements would measure the harness.\n"
    )

    w("### Which sections each one touches\n")
    w(
        "The striking result, and the one a single total hides: Go runs the\n"
        "policy sections and nothing else, AOSP runs everything *but* the\n"
        "policy sections, and their generator says why — `# TODO: this script\n"
        "needs to be fixed to support the test cases in 4.8 to 4.12`. Between\n"
        "them the suite is covered. Neither covers it alone.\n"
    )
    sections = sorted(
        {".".join(pc.dotted_of(n).split(".")[:2]) for n in manifest.names},
        key=lambda s: int(s.split(".")[1]),
    )
    w("| column | " + " | ".join(s for s in sections) + " |")
    w("|---" * (len(sections) + 1) + "|")
    for col in all_cols:
        touched = set(p["sections_attempted"][col])
        w(
            f"| `{col}` | "
            + " | ".join("•" if s in touched else " " for s in sections)
            + " |"
        )
    w("")

    w("## Declined, with the project's own reason\n")
    for col, items in p["declined_with_a_reason"].items():
        if not items:
            continue
        w(f"**`{col}`**\n")
        for name, reason in sorted(items.items()):
            w(f"- `{name}` — {reason}")
        w("")

    w("## Where the attempts disagree\n")
    w(
        f"{p['comparable_tests']} of {c['tests']} tests were attempted by two or\n"
        f"more of these columns. They disagree on {len(p['disagreements'])}.\n"
    )
    if p["disagreements"]:
        w("| test | suite says | who says what |")
        w("|---|---|---|")
        for d in p["disagreements"]:
            says = ", ".join(
                f"`{k}`={SHORT[v]}" for k, v in sorted(d["verdicts"].items())
            )
            w(
                f"| {d['pkits']} | {'validate' if d['ground_truth'] else 'reject'} "
                f"| {says} |"
            )
        w("")

    w("## Every test\n")
    w("| test | suite | " + " | ".join(f"`{c0}`" for c0 in all_cols) + " |")
    w("|---|---" + "|---" * len(all_cols) + "|")
    for row in p["rows"]:
        cells = " | ".join(SHORT[row[c0]] for c0 in all_cols)
        w(f"| {row['pkits']} | {'pass' if row['ground_truth'] else 'fail'} | {cells} |")
    w("")
    return "\n".join(out)


if __name__ == "__main__":
    sys.exit(main())
