#!/usr/bin/env python3
"""Checks that would catch the table being wrong, not just incomplete.

`gen.py --check` tells you whether a source has drifted. This asks
whether the join was right in the first place, which is the failure mode
that matters: a silent regex miss fails quietly in the direction of
"that project does not test this", which is exactly the misleading
direction.

Reads no network. Run from the repository root:

    python3 -I third_party/pkits-expectations/verify.py
"""

from __future__ import annotations

import collections
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import pkitscommon as pc  # noqa: E402

HERE = pathlib.Path(__file__).resolve().parent
HARVESTED = ["go", "bouncycastle", "aosp", "heimdal"]
OBSERVED = ["pkix-path", "openssl", "pyca"]
RAN = (pc.EXPECT_PASS, pc.EXPECT_FAIL)

failures: list[str] = []


def check(ok: bool, what: str) -> None:
    print(f"{'ok  ' if ok else 'FAIL'}  {what}")
    if not ok:
        failures.append(what)


def main() -> int:
    manifest = pc.Manifest()
    table = json.loads((HERE / "table.json").read_text())
    rows = {r["pkits"]: r for r in table["rows"]}

    # 1. The identifier space. `Manifest.__init__` already asserts the
    # three indices are injective; this says so out loud and pins the
    # count, so a manifest that lost a test is not read as a source that
    # gained coverage.
    check(len(manifest.names) == 249, f"the manifest holds 249 tests (got {len(manifest.names)})")
    check(len(set(manifest.names)) == 249, "every test name is distinct")
    check(len(rows) == 249, f"the table has one row per test (got {len(rows)})")

    # 2. Every harvested column covers the whole id space, so a test can
    # never be missing rather than explicitly not-attempted.
    for col in HARVESTED:
        e = json.loads((HERE / col / "expectations.json").read_text())["expectations"]
        check(
            set(e) == set(manifest.names),
            f"{col}: an expectation for every test, no extras",
        )

    # 3. Count reconciliation. Each source's own enumeration of what it
    # runs must equal what the extractor found.
    go = json.loads((HERE / "go" / "expectations.json").read_text())
    ran = sum(1 for v in go["expectations"].values() if v in RAN)
    check(
        ran == go["counts"]["attempted"],
        f"go: {ran} expectations match its stated {go['counts']['attempted']} attempted",
    )

    aosp = json.loads((HERE / "aosp" / "expectations.json").read_text())
    ran = sum(1 for v in aosp["expectations"].values() if v in RAN)
    check(
        ran == aosp["counts"]["test_methods"] == aosp["counts"]["attempted"],
        f"aosp: {ran} expectations match its {aosp['counts']['test_methods']} test methods",
    )
    check(
        aosp["generator_skips_sections_4_8_to_4_12"],
        "aosp: the generator still says it skips 4.8 to 4.12",
    )

    bc = json.loads((HERE / "bouncycastle" / "expectations.json").read_text())
    ran = sum(1 for v in bc["expectations"].values() if v in RAN)
    check(
        ran == bc["counts"]["NistCertPathTest"]["matched_subparts"],
        f"bouncycastle: {ran} expectations match its matched subparts",
    )

    hd = json.loads((HERE / "heimdal" / "expectations.json").read_text())
    ran = sum(1 for v in hd["expectations"].values() if v in RAN)
    check(
        ran == hd["counts"]["nist_data2_attempted"],
        f"heimdal: {ran} expectations match its {hd['counts']['nist_data2_attempted']} rows",
    )
    check(hd["counts"]["tables_disagree"] == 0, "heimdal: its two tables agree where they overlap")

    # 4. Go and AOSP are disjoint and together cover everything. This is
    # the harvest's most striking claim; if a join broke, it would stop
    # being true.
    def sections(col: str) -> set[str]:
        return {
            ".".join(pc.dotted_of(n).split(".")[:2])
            for n, v in json.loads(
                (HERE / col / "expectations.json").read_text()
            )["expectations"].items()
            if v in RAN
        }

    go_s, aosp_s = sections("go"), sections("aosp")
    all_s = {".".join(pc.dotted_of(n).split(".")[:2]) for n in manifest.names}
    check(not (go_s & aosp_s), f"go and aosp touch disjoint sections (overlap {sorted(go_s & aosp_s)})")
    check(go_s | aosp_s == all_s, f"together they touch every section (missing {sorted(all_s - (go_s | aosp_s))})")

    # 5. The cross-source sanity check, and the strongest evidence the
    # joins are right: where four or more columns ran a test and all
    # agreed, they should agree with the suite. A mis-join shows up here
    # as a unanimous-and-wrong row.
    unanimous = []
    for row in rows.values():
        verdicts = {row[c] for c in HARVESTED + OBSERVED if row[c] in RAN}
        n = sum(1 for c in HARVESTED + OBSERVED if row[c] in RAN)
        if n >= 4 and len(verdicts) == 1:
            unanimous.append((row, next(iter(verdicts))))
    wrong = [
        r["pkits"] for r, v in unanimous if (v == pc.EXPECT_PASS) != r["ground_truth"]
    ]
    check(len(unanimous) >= 100, f"{len(unanimous)} tests are unanimous across 4+ columns")
    check(not wrong, f"every unanimous test matches the suite (wrong: {wrong[:5]})")

    # And they should be the uncontroversial sections rather than an
    # arbitrary scatter, which is what a broken normalisation looks like.
    secs = collections.Counter(
        ".".join(r["section"].split(".")[:2]) for r, _ in unanimous
    )
    check(
        {"4.1", "4.2", "4.13"} <= set(secs),
        f"the unanimous set covers the basic sections (got {sorted(secs)})",
    )

    # 6. Our own column is read from the measurement, not transcribed.
    base = json.loads(
        (pc.ROOT / "pkix-difftest" / "baseline-pkits.json").read_text()
    )
    measured = {
        r["name"]: next(v["verdict"] for v in r["verdicts"] if v["oracle"] == "pkix-path")
        for r in base["classified"]
    }
    mismatch = [
        n
        for n, verdict in measured.items()
        if rows[n]["pkix-path"]
        != (pc.EXPECT_PASS if verdict == "pass" else pc.EXPECT_FAIL)
    ]
    check(
        not mismatch,
        f"pkix-path's column is baseline-pkits.json verbatim (differs on {mismatch[:3]})",
    )

    # 7. "Declined" is never rendered as a failure: every declined entry
    # carries a reason.
    for col, items in table["declined_with_a_reason"].items():
        check(
            all(bool(r.strip()) for r in items.values()),
            f"{col}: every declined test carries a reason",
        )

    print()
    if failures:
        print(f"{len(failures)} check(s) failed", file=sys.stderr)
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
