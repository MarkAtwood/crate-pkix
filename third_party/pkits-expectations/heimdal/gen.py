#!/usr/bin/env python3
"""What Heimdal's hx509 expects of the NIST PKITS suite.

Shipped by Apple in `Heimdal/lib/hx509`, and the richest of the four
sources: two data files, each a table of per-test expectations, driven by
shell harnesses that diff `hxtool verify` against them.

    data/nist-data    4.1, 4.2, 4.4, 4.13. `p` or `f` per section number,
                      with disabled tests left in place as comments.
    data/nist-data2   4.1-4.7 and 4.10-4.16. `0` for success and `1` for
                      failure, with the test's full PKITS title and, where
                      hx509 deliberately differs from the suite, the
                      reason.

That last part is why this source matters out of proportion to its size.
`nist-data2` does not merely record an expectation, it records a
*declined* one with an explanation:

    # 4.1.4 Valid DSA Signatures Test4 - Reject - Application can not
    #   process DSA signatures

The suite says that chain should validate. hx509 expects it to fail, and
says why. That is the difference between "got it wrong" and "does not
implement DSA", stated by the implementation itself rather than inferred
by this table -- and it is exactly the distinction the parent bead
forbids collapsing.

# Two tables, two columns

They are not the same harness and do not always agree, so neither is
merged into the other. `nist-data2` is the primary column: it is larger,
it carries the titles, and it is the one with the reasons. A
disagreement between the two is reported.

# What is not read

`nist-data` also carries ids ending in `i` -- its header says "Those
id's that end with i are invariants of the orignal test" [sic]. Those are
hx509's own variations, not PKITS tests, and they are counted and
dropped rather than guessed at.

Run from the repository root:

    python3 -I third_party/pkits-expectations/heimdal/gen.py [--check]
"""

from __future__ import annotations

import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

import pkitscommon as pc  # noqa: E402

#: `main`, because this mirror carries no tags of its own.
REF = "main"
BASE = f"https://raw.githubusercontent.com/apple-oss-distributions/Heimdal/{REF}/lib/hx509"

HERE = pathlib.Path(__file__).resolve().parent


def parse_nist_data(text: str, manifest: pc.Manifest):
    """`(expectations, skipped, invariants)` from `data/nist-data`.

    Lines are `<section> <p|f> <certs...>`. A line commented out with a
    leading `#` is a test the harness carries and does not run.
    """
    expectations: dict[str, str] = {}
    skipped: list[str] = []
    invariants: list[str] = []

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line == "end":
            continue

        disabled = line.startswith("#")
        body = line.lstrip("#").strip()
        fields = body.split()
        if len(fields) < 2:
            continue
        ident, verdict = fields[0], fields[1]
        if not re.match(r"^4\.\d+\.\d+", ident):
            continue

        if ident.endswith("i"):
            invariants.append(ident)
            continue
        # One disabled line reads `4.4.13-xxx`, a section number with a
        # suffix rather than a PKITS id.
        if not re.fullmatch(r"4\.\d+\.\d+", ident):
            skipped.append(ident)
            continue
        if verdict not in ("p", "f"):
            continue

        name = manifest.by_dotted(ident)
        if disabled:
            skipped.append(name)
        else:
            expectations[name] = pc.EXPECT_PASS if verdict == "p" else pc.EXPECT_FAIL

    return expectations, skipped, invariants


def parse_nist_data2(text: str, manifest: pc.Manifest):
    """`(expectations, declined, not_run, unreliable)` from `data/nist-data2`.

    A `# <section> <title> - <disposition>` header followed by a
    `<0|1> <leaf cert>` line is a test the harness runs. A header with no
    data line after it is one it carries and does not.

    Every row is cross-checked against the certificate it names: the leaf
    must appear in the certification path the suite gives for the section
    the header claims. That is not a formality -- one row of 107 fails
    it, and it is the row that would otherwise have been assigned to the
    wrong test:

        # 4.10.1 Valid Policy Mapping Test1, subtest 1 - Reject - ...
        1 InvalidSelfIssuedrequireExplicitPolicyTest8EE.crt

    The certificate is 4.9.8's, not 4.10.1's. The comment is prose and
    the certificate is what the harness actually verifies, so the row
    cannot be assigned confidently either way and is reported instead.
    """
    expectations: dict[str, str] = {}
    declined: list[dict] = []
    not_run: list[str] = []
    unreliable: list[dict] = []

    def candidates(dotted: str) -> list[dict]:
        """The tests a section number names, subparts included.

        `4.10.1` is a parent of `4.10.1.1` through `.3` and has no test
        of its own, which is the one place a bare section number in this
        file is not a leaf.
        """
        try:
            return [t for t in manifest.tests if t["Name"].startswith(dotted + " ")] or [
                t for t in manifest.tests if t["Name"].startswith(dotted + ".")
            ]
        except Exception:  # noqa: BLE001
            return []

    header: tuple[str, str] | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        m = re.match(r"^#\s*(4\.\d+\.\d+)\s+(.*)$", line)
        if m:
            if header is not None:
                # The previous header never got a data line.
                not_run.append(header[0])
            header = (m.group(1), m.group(2).strip())
            continue
        m = re.match(r"^([01])\s+(\S+)", line)
        if not m or header is None:
            continue
        expect_ok = m.group(1) == "0"
        cert = m.group(2)
        ident, prose = header
        header = None

        cands = candidates(ident)
        if not cands:
            unreliable.append({"section": ident, "why": "no such PKITS section"})
            continue
        if not any(cert in t["CertPath"] for t in cands):
            unreliable.append(
                {
                    "section": ident,
                    "title": prose,
                    "certificate": cert,
                    "why": (
                        "the certificate this row verifies is not in the "
                        "certification path the suite gives for the section "
                        "its comment names"
                    ),
                }
            )
            continue
        if len(cands) > 1:
            unreliable.append(
                {
                    "section": ident,
                    "why": f"names {len(cands)} subparts and the row does not say which",
                }
            )
            continue

        name = cands[0]["Name"]
        expectations[name] = pc.EXPECT_PASS if expect_ok else pc.EXPECT_FAIL
        if manifest.ground_truth(name) and not expect_ok:
            reason = prose.split(" - ", 1)[1] if " - " in prose else prose
            declined.append({"pkits": name, "reason": reason})

    if header is not None:
        not_run.append(header[0])

    return expectations, declined, not_run, unreliable


def main() -> int:
    check = pc.args()
    manifest = pc.Manifest()

    one, skipped, invariants = parse_nist_data(
        pc.fetch_text(f"{BASE}/data/nist-data"), manifest
    )
    two, declined, not_run, unreliable = parse_nist_data2(
        pc.fetch_text(f"{BASE}/data/nist-data2"), manifest
    )

    disagreements = sorted(
        {n for n in set(one) & set(two) if one[n] != two[n]}
    )

    expectations = {name: two.get(name, pc.NOT_ATTEMPTED) for name in manifest.names}
    # A test either table carries and does not run reads as skipped, not
    # as never attempted: the harness knows about it.
    carried = set(skipped)
    for section in not_run:
        carried.update(t["Name"] for t in manifest.tests if t["Name"].startswith(section + " "))
    for name in carried:
        if name in manifest.policies and expectations[name] == pc.NOT_ATTEMPTED:
            expectations[name] = pc.SKIPPED

    payload = {
        "source": {
            "project": "Heimdal (as shipped by Apple)",
            "component": "lib/hx509",
            "repository": "https://github.com/apple-oss-distributions/Heimdal",
            "paths": [
                "lib/hx509/data/nist-data",
                "lib/hx509/data/nist-data2",
                "lib/hx509/test_nist.in",
                "lib/hx509/test_nist2.in",
            ],
            "version": REF,
        },
        "what_is_measured": (
            "hxtool verify against data/nist-data2, which is the larger of the "
            "two tables and the one carrying hx509's reasons for declining a "
            "test. data/nist-data is reported beside it, not merged into it."
        ),
        "counts": {
            "nist_data_attempted": len(one),
            "nist_data_commented_out": len(skipped),
            "nist_data_own_invariants": len(invariants),
            "nist_data2_attempted": len(two),
            "nist_data2_carried_but_not_run": len(not_run),
            "nist_data2_rows_not_assigned": len(unreliable),
            "declined_with_a_reason": len(declined),
            "tables_disagree": len(disagreements),
            "total": len(manifest.names),
        },
        "nist_data_expectations": one,
        "nist_data_commented_out": sorted(skipped),
        "nist_data_own_invariants": sorted(invariants),
        "declined_with_a_reason": declined,
        "nist_data2_carried_but_not_run": sorted(set(not_run)),
        "nist_data2_rows_not_assigned": unreliable,
        "tables_disagree": disagreements,
        "expectations": expectations,
    }
    return pc.write(HERE, payload, check)


if __name__ == "__main__":
    sys.exit(main())
