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

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import dissent as dissent_mod  # noqa: E402


def _load_classifications() -> tuple[dict[str, str], set[str]]:
    """Per-entry classifications, read from `classify-disagreements.py`.

    Two files must not each hold half the answer, so the classifications
    live once, next to the rationales that justify them, and this gate
    reads them rather than restating them. The ledger stays the authority
    on corpus-level posture -- which rules apply, how much is still
    unexamined -- which is the part a human maintains by hand.

    Importing is data-only: that module runs `openssl` inside a function
    this gate never calls, so the import costs nothing and this gate
    still needs no corpus, no oracles and no network. A missing or
    unparseable module leaves the ledger as the only source, which fails
    closed -- entries simply go unaccounted.
    """
    import importlib.util

    path = pathlib.Path(__file__).resolve().parent / "classify-disagreements.py"
    try:
        spec = importlib.util.spec_from_file_location("_classify", path)
        if spec is None or spec.loader is None:
            return {}, set()
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        by_entry = {
            name: cls for cls, _h, _r, members in mod.GROUPS for name in members
        }
        return by_entry, set(mod.UNEXAMINED)
    except Exception as exc:  # noqa: BLE001 - a broken module must not pass the gate
        print(f"check-disagreements: cannot read {path.name}: {exc}", file=sys.stderr)
        return {}, set()


MODULE_CLASSIFIED, MODULE_UNEXAMINED = _load_classifications()

#: `classify-disagreements.py` classifies one corpus. Its entry names are
#: only evidence of staleness against that corpus: a name absent from
#: `baseline-pkits.json` says nothing, since it was never about PKITS.
LIVE_MODULE_CORPUS = "limbo"

ROOT = pathlib.Path(__file__).resolve().parents[2]
LEDGER = ROOT / "pkix-difftest" / "disagreements.toml"

#: Rules are named dissent shapes, derived in `dissent.py` so that this
#: gate and `classify-disagreements.py` cannot come to different
#: conclusions about the same entry. A ledger names a rule; it cannot
#: define one, because a ledger that could define its own predicates
#: would be a small language.
#:
#: What a rule claims, and what it does not: that the entry's dissent
#: shape already says whose behaviour is in question, so re-reading it
#: one at a time would not answer that. It is never a claim that the
#: corpus is wrong -- establishing that means reading the chain.
#:
#: `only-pkix-path-dissents` is deliberately NOT available as a rule.
#: That shape is the one that is evidence about this workspace, and a
#: rule accounting for it would be the gate excusing exactly what it
#: exists to surface.
RULES = {
    dissent_mod.UNANIMOUS: lambda e: dissent_mod.dissent(e) == dissent_mod.UNANIMOUS,
    "only-openssl-dissents": lambda e: dissent_mod.dissent(e) == "only-openssl-dissents",
    "only-pyca-dissents": lambda e: dissent_mod.dissent(e) == "only-pyca-dissents",
}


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
rules = ["unanimous", "only-openssl-dissents"]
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

    # Three oracles, because the dissent shape is only meaningful with a
    # tiebreaker: two disagreeing oracles have no odd one out.
    SPLIT = [("pkix-path", "pass"), ("openssl", "fail"), ("pyca", "fail")]
    SAME = [("pkix-path", "pass"), ("openssl", "pass"), ("pyca", "pass")]
    #: One oracle. The gate must NOT treat this as agreement, however the
    #: rule is phrased: there is nobody to agree with.
    ALONE = [("pkix-path", "pass")]

    cases: list[tuple[str, dict, str, int]] = [
        (
            "a pkix-path-alone disagreement inside budget passes",
            baseline([("a", SPLIT)]),
            SELF_TEST_LEDGER.format(budget=1, classified=""),
            0,
        ),
        (
            "a unanimous disagreement needs no budget",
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
            "a one-oracle disagreement is not agreement",
            baseline([("a", ALONE)]),
            SELF_TEST_LEDGER.format(budget=0, classified=""),
            1,
        ),
        (
            "the uncorroborated shape is refused as a rule",
            baseline([("a", ALONE)]),
            SELF_TEST_LEDGER.format(budget=0, classified="").replace(
                '"unanimous"', '"uncorroborated"'
            ),
            2,
        ),
        (
            "a rule this script does not implement is refused",
            baseline([("a", SPLIT)]),
            SELF_TEST_LEDGER.format(budget=1, classified="").replace(
                '"unanimous"', '"wishful-thinking"'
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

    # Classifications held in `classify-disagreements.py`, where the
    # rationale that justifies each one lives. Validated against the same
    # [classes] vocabulary as the ledger's own, so neither route can
    # invent a class.
    from_module = {n: c for n, c in MODULE_CLASSIFIED.items() if n in entries}
    for name, cls in sorted(from_module.items()):
        if cls not in ledger["classes"]:
            return die(
                f"{name}: classify-disagreements.py gives class {cls!r}, which "
                f"is not in [classes]; known: {sorted(ledger['classes'])}"
            )

    # An entry declared unexamined there must actually be unaccounted
    # for; otherwise the two files disagree about the same entry and the
    # budget is measuring nothing.
    for name in sorted(MODULE_UNEXAMINED & set(entries)):
        if name in ruled or name in explicit or name in from_module:
            return die(
                f"{name}: classify-disagreements.py lists it as unexamined, but "
                "this gate already accounts for it. One of the two is wrong"
            )

    classified = set(explicit) | set(from_module)
    if corpus == LIVE_MODULE_CORPUS:
        known = set(explicit) | set(MODULE_CLASSIFIED) | MODULE_UNEXAMINED
    else:
        known = set(explicit)
    stale = sorted(known - set(entries))
    unclassified = sorted(set(entries) - ruled - classified)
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
    if from_module:
        print(f"  classified         {len(from_module)} (classify-disagreements.py)")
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
