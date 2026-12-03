"""Summarise a pkix-path vs capi run, for the CI log.

The point is that a reader sees whether the oracle said anything without
downloading an artifact. Verdict-class counts, then every disagreement
with both reasons, because the reasons are the whole value of a new
lineage: a chain both reject for different stated causes is a different
finding from one they disagree about.

Reports; never exits non-zero on a disagreement. Until the rows are
classified there is no budget to hold them to, and a job that failed on
the first unexplained one would be muted before anyone read it.
"""

import collections
import json
import pathlib
import sys


def main(path: str) -> int:
    report = json.loads(pathlib.Path(path).read_text())
    summary = report.get("summary", {})
    classified = report.get("classified", [])
    errored = report.get("harness_errored_chains", [])

    print("verdict classes:")
    for name, count in sorted(summary.items(), key=lambda kv: -kv[1] if isinstance(kv[1], int) else 0):
        print(f"  {count:5}  {name}")

    if errored:
        print(f"\n{len(errored)} chain(s) the harness could not run:")
        for name in errored:
            print(f"  - {name}")

    # PARTICIPATION FIRST, and loudly, because the first run of this
    # oracle reported "248 Agreement, 0 disagreements" while contributing
    # nothing at all: every row carried one verdict, pkix-path's, so the
    # summary was reporting that pkix-path agreed with itself. An oracle
    # that abstains on everything is indistinguishable from an oracle
    # that agrees with everything unless the count is printed.
    voted = sum(
        1
        for entry in classified
        if any(v["oracle"] == "capi" for v in entry.get("verdicts", []))
    )
    print(f"\ncapi voted on {voted} of {len(classified)} chains")
    if voted == 0:
        print(
            "  *** THE ORACLE ABSTAINED ON EVERY CHAIN AND SAID NOTHING. ***\n"
            "  Nothing below is a comparison. Check OracleName::honours_*\n"
            "  for this oracle: an abstention that covers the whole corpus\n"
            "  is inert rather than conservative, which is what happened to\n"
            "  certval under PKIX-ypit.1 and to capi on its first run."
        )
    elif voted < len(classified):
        print(f"  {len(classified) - voted} chain(s) abstained on; see honours_* for why")

    disagreements = []
    for entry in classified:
        verdicts = {v["oracle"]: v for v in entry.get("verdicts", [])}
        pkix = verdicts.get("pkix-path")
        capi = verdicts.get("capi")
        if not pkix or not capi:
            continue
        if pkix["verdict"] != capi["verdict"]:
            disagreements.append((entry["name"], pkix, capi))

    print(f"\n{len(disagreements)} verdict disagreement(s) of "
          f"{voted} chains both oracles voted on")
    causes = collections.Counter()
    for name, pkix, capi in disagreements:
        loser = capi if pkix["verdict"] == "pass" else pkix
        causes[(loser["reason"] or "<no reason>")[:70]] += 1
        print(f"\n  {name}")
        print(f"    pkix-path {pkix['verdict']:4}  {(pkix['reason'] or '-')[:90]}")
        print(f"    capi      {capi['verdict']:4}  {(capi['reason'] or '-')[:90]}")

    if causes:
        print("\nreasons on the refusing side, by frequency:")
        for reason, n in causes.most_common():
            print(f"  {n:4}  {reason}")

    # Always 0: see the module docstring.
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: capi-summary.py <run.json>")
    sys.exit(main(sys.argv[1]))
