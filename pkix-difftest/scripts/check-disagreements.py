#!/usr/bin/env python3
"""Asks whether the recorded ground-truth disagreements are understood.

`ci-diff-baseline.sh` compares a fresh run against the committed
baseline, so a *new* disagreement fails it. What it cannot catch is the
recorded set being wrong: an entry filed as a deliberate choice that is
really a bug stays invisible for as long as nobody re-reads it, and the
gate reports success the whole time. A committed count of 2,902 reads as
coverage to anyone who does not open the file.

This is the other half. It joins a baseline's
`ground_truth_disagreements` against `disagreements.toml` and fails when
the two have drifted apart in any direction:

* a disagreement nothing accounts for, beyond the corpus's declared
  budget of ones nobody has got to yet;
* a classification for a chain that no longer disagrees, which is how a
  ledger rots into fiction;
* a budget larger than the debt, which would let the debt grow back.

The budget is the honest part. 2,902 entries cannot be hand-read in one
sitting, and pretending otherwise would produce 2,902 rubber-stamped
rationales, which is worse than an explicit number. So the ledger
declares how many are still unexamined, this gate pins it, and the
number can only go down. Lowering it is PKIX-hbzo.2's work.

Usage:

    python3 -I pkix-difftest/scripts/check-disagreements.py <corpus> [baseline.json]
    python3 -I pkix-difftest/scripts/check-disagreements.py --all
    python3 -I pkix-difftest/scripts/check-disagreements.py --self-test

`--all` discovers every committed `baseline-*.json` and requires a
section for each, so a new corpus cannot arrive exempt. `--self-test`
exercises this script's own failure paths against synthetic input,
because a gate whose failures are untested has the very problem it was
written to fix. CI runs both.

Exit codes: 0 understood, 1 drifted, 2 could not tell.
"""

from __future__ import annotations

import collections
import contextlib
import io
import json
import pathlib
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[2]
LEDGER = ROOT / "pkix-difftest" / "disagreements.toml"

#: Rules are implemented here, not expressed in the ledger. A ledger that
#: could define its own predicates would be a small language, and the
#: point of a rule is that it needs no judgement per entry -- so there
#: are few of them and they are readable in one screen.
def rule_all_oracles_agree(entry: dict) -> bool:
    """Every oracle in the run reached the same verdict.

    The chain disagrees with the corpus, but no implementation disagrees
    with any other. That is evidence about the corpus's expectation, or
    about a reading of RFC 5280 that every implementation here shares --
    not about `pkix-path` specifically, which is what a ground-truth
    disagreement is usually reached for.

    It is not a claim that the corpus is wrong. It is a claim that this
    entry cannot distinguish `pkix-path` from OpenSSL or
    pyca/cryptography, so re-reading it one at a time would not answer
    the question a reader of the count is asking.
    """
    return len({v["verdict"] for v in entry["verdicts"]}) == 1


RULES = {"all-oracles-agree": rule_all_oracles_agree}


def die(msg: str) -> int:
    print(f"check-disagreements: {msg}", file=sys.stderr)
    return 2


def check_all() -> int:
    """Every committed baseline, each of which must be declared.

    Discovery rather than a list, so adding `baseline-newcorpus.json`
    without a `[corpus.newcorpus]` section fails here instead of being
    quietly ungated -- which is the shape of the problem this gate was
    written for.
    """
    baselines = sorted((ROOT / "pkix-difftest").glob("baseline-*.json"))
    if not baselines:
        return die("no baseline-*.json found; expected at least one")
    worst = 0
    for path in baselines:
        corpus = path.stem.removeprefix("baseline-")
        print(f"=== {corpus}")
        worst = max(worst, check_one(corpus, path))
        print()
    if worst:
        print(f"check-disagreements: {len(baselines)} corpora checked, worst exit {worst}", file=sys.stderr)
    else:
        print(f"check-disagreements: all {len(baselines)} corpora accounted for")
    return worst


SELF_TEST_LEDGER = """
[classes]
scope = "the corpus wants something out of scope"

[corpus.t]
rules = ["all-oracles-agree"]
unexamined_budget = {budget}
{classified}
"""

CLASSIFIED = """
[[corpus.t.classified]]
name = "{name}"
class = "{cls}"
rationale = "{rationale}"
"""


def self_test() -> int:  # noqa: PLR0915 - one table of cases, read once
    """Does this gate still fail when it should?

    The problem this script exists for is a gate that reports success
    while the thing it guards has gone wrong. A gate whose own failure
    paths are untested has exactly that problem one level up, so each of
    them is exercised here against synthetic input and CI runs it
    alongside `--all`.
    """
    import tempfile

    def baseline(entries: list[tuple[str, list[tuple[str, str]]]]) -> dict:
        return {
            "ground_truth_disagreements": [
                {
                    "name": name,
                    "class": "LooserThanWild",
                    "ground_truth_agreement": False,
                    "verdicts": [
                        {"oracle": o, "verdict": v, "reason": None} for o, v in verdicts
                    ],
                }
                for name, verdicts in entries
            ]
        }

    SPLIT = [("pkix-path", "pass"), ("openssl", "fail")]
    SAME = [("pkix-path", "pass"), ("openssl", "pass")]

    cases: list[tuple[str, dict, str, int]] = [
        (
            "a split disagreement inside budget passes",
            baseline([("a", SPLIT)]),
            SELF_TEST_LEDGER.format(budget=1, classified=""),
            0,
        ),
        (
            "an all-oracles-agree disagreement needs no budget",
            baseline([("a", SAME)]),
            SELF_TEST_LEDGER.format(budget=0, classified=""),
            0,
        ),
        (
            "a classified disagreement needs no budget",
            baseline([("a", SPLIT)]),
            SELF_TEST_LEDGER.format(
                budget=0,
                classified=CLASSIFIED.format(
                    name="a", cls="scope", rationale="because"
                ),
            ),
            0,
        ),
        (
            "an unexplained disagreement over budget fails",
            baseline([("a", SPLIT), ("b", SPLIT)]),
            SELF_TEST_LEDGER.format(budget=1, classified=""),
            1,
        ),
        (
            "a budget with slack fails",
            baseline([("a", SPLIT)]),
            SELF_TEST_LEDGER.format(budget=5, classified=""),
            1,
        ),
        (
            "a classification for a chain that no longer disagrees fails",
            baseline([("a", SPLIT)]),
            SELF_TEST_LEDGER.format(
                budget=1,
                classified=CLASSIFIED.format(
                    name="gone", cls="scope", rationale="because"
                ),
            ),
            1,
        ),
        (
            "an empty rationale is not a classification",
            baseline([("a", SPLIT)]),
            SELF_TEST_LEDGER.format(
                budget=0,
                classified=CLASSIFIED.format(name="a", cls="scope", rationale="   "),
            ),
            2,
        ),
        (
            "a class outside the vocabulary is refused",
            baseline([("a", SPLIT)]),
            SELF_TEST_LEDGER.format(
                budget=0,
                classified=CLASSIFIED.format(
                    name="a", cls="made-up", rationale="because"
                ),
            ),
            2,
        ),
        (
            "a rule this script does not implement is refused",
            baseline([("a", SPLIT)]),
            SELF_TEST_LEDGER.format(budget=1, classified="").replace(
                '"all-oracles-agree"', '"wishful-thinking"'
            ),
            2,
        ),
        (
            "an undeclared corpus is refused",
            baseline([("a", SPLIT)]),
            SELF_TEST_LEDGER.format(budget=1, classified="").replace(
                "[corpus.t]", "[corpus.other]"
            ),
            2,
        ),
    ]

    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = pathlib.Path(tmp)
        for i, (what, report, ledger_text, want) in enumerate(cases):
            b = tmpdir / f"baseline-{i}.json"
            l = tmpdir / f"ledger-{i}.toml"
            b.write_text(json.dumps(report))
            l.write_text(ledger_text)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                got = check_one("t", b, l)
            ok = got == want
            print(f"{'ok  ' if ok else 'FAIL'}  exit {got} (want {want})  {what}")
            if not ok:
                failures += 1
                print(buf.getvalue(), file=sys.stderr)

    print()
    if failures:
        print(f"check-disagreements: {failures} self-test case(s) failed", file=sys.stderr)
        return 1
    print(f"check-disagreements: all {len(cases)} self-test cases behaved")
    return 0


def main() -> int:
    argv = sys.argv[1:]
    if argv == ["--self-test"]:
        return self_test()
    if argv == ["--all"]:
        return check_all()
    if not argv or len(argv) > 2:
        return die(f"usage: {sys.argv[0]} <corpus> [baseline.json] | --all")
    corpus = argv[0]
    baseline_path = (
        pathlib.Path(argv[1])
        if len(argv) == 2
        else ROOT / "pkix-difftest" / f"baseline-{corpus}.json"
    )
    return check_one(corpus, baseline_path)


def check_one(
    corpus: str, baseline_path: pathlib.Path, ledger: pathlib.Path = LEDGER
) -> int:  # noqa: PLR0911, PLR0915
    if not ledger.is_file():
        return die(f"{ledger} not found")
    if not baseline_path.is_file():
        return die(f"{baseline_path} not found")

    spec_text = ledger.read_text()
    ledger_name = ledger.name
    ledger = tomllib.loads(spec_text)
    if corpus not in ledger.get("corpus", {}):
        return die(
            f"{ledger_name} has no [corpus.{corpus}] section; a corpus with a "
            "committed baseline needs one, even if its budget is its whole "
            "disagreement count"
        )
    spec = ledger["corpus"][corpus]

    report = json.loads(baseline_path.read_text())
    entries = {e["name"]: e for e in report.get("ground_truth_disagreements", [])}

    # Which rule, if any, accounts for each entry.
    for name in spec.get("rules", []):
        if name not in RULES:
            return die(
                f"[corpus.{corpus}] names rule {name!r}, which this script does "
                f"not implement. Known: {sorted(RULES)}"
            )
    active = [RULES[n] for n in spec.get("rules", [])]
    by_rule: dict[str, list[str]] = collections.defaultdict(list)
    for name, entry in entries.items():
        for rule_name in spec.get("rules", []):
            if RULES[rule_name](entry):
                by_rule[rule_name].append(name)
                break

    ruled = {n for names in by_rule.values() for n in names}

    # Explicit per-chain classifications.
    explicit: dict[str, dict] = {}
    for item in spec.get("classified", []):
        for field in ("name", "class", "rationale"):
            if not str(item.get(field, "")).strip():
                return die(
                    f"[corpus.{corpus}] has a classified entry missing {field!r}: "
                    f"{item.get('name', '<unnamed>')}"
                )
        if item["class"] not in ledger["classes"]:
            return die(
                f"{item['name']}: class {item['class']!r} is not in [classes]; "
                f"known: {sorted(ledger['classes'])}"
            )
        explicit[item["name"]] = item

    stale = sorted(set(explicit) - set(entries))
    unclassified = sorted(set(entries) - ruled - set(explicit))
    budget = int(spec.get("unexamined_budget", 0))

    print(f"corpus:            {corpus}")
    try:
        shown = baseline_path.relative_to(ROOT)
    except ValueError:
        # A baseline outside the repository, which is how the gate's own
        # failure modes are exercised.
        shown = baseline_path
    print(f"baseline:          {shown}")
    print(f"disagreements:     {len(entries)}")
    for rule_name in spec.get("rules", []):
        print(f"  by rule {rule_name:<22} {len(by_rule.get(rule_name, []))}")
    print(f"  classified by hand           {len(explicit)}")
    print(f"  unexamined                   {len(unclassified)} (budget {budget})")

    failed = False

    if stale:
        failed = True
        print(
            f"\nFAIL: {len(stale)} classification(s) name a chain that no longer "
            "disagrees with the corpus. Remove them; a ledger that keeps "
            "explaining a disagreement that is gone is fiction.",
            file=sys.stderr,
        )
        for name in stale[:20]:
            print(f"  {name}", file=sys.stderr)

    if len(unclassified) > budget:
        failed = True
        print(
            f"\nFAIL: {len(unclassified)} disagreements are unexamined and the "
            f"budget is {budget}. Either classify them in {LEDGER.name} or, if "
            "the corpus genuinely grew, say so by raising the budget in the "
            "same commit that explains why.",
            file=sys.stderr,
        )
        for name in unclassified[:20]:
            print(f"  {name}", file=sys.stderr)
        if len(unclassified) > 20:
            print(f"  ... and {len(unclassified) - 20} more", file=sys.stderr)

    if len(unclassified) < budget:
        failed = True
        print(
            f"\nFAIL: the budget is {budget} but only {len(unclassified)} "
            "disagreements are unexamined. Lower it to "
            f"{len(unclassified)} in the same commit — a budget with slack in "
            "it lets the debt grow back silently, which is the whole thing "
            "this gate exists to stop.",
            file=sys.stderr,
        )

    if failed:
        return 1
    print("\nevery recorded disagreement is accounted for")
    return 0


if __name__ == "__main__":
    sys.exit(main())
