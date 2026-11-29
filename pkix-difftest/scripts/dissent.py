"""Who disagrees with whom, in one place.

Both `check-disagreements.py` (is every disagreement accounted for?) and
`classify-disagreements.py` (what is each one?) key on the same thing,
and two copies of a classification predicate that have to agree is a
drift waiting to happen. This is the copy.

## Verdicts only, never reasons

An oracle's reason string is not stable. OpenSSL rewords diagnostics
between minor releases and pyca/cryptography changes error formatting,
which is why `ci-diff-baseline.sh` strips reasons before diffing. A
classification keyed on them would rot the same way, and would do it
silently -- an entry would change class because OpenSSL 3.2 phrased
something differently. So only pass/fail is read here.

## Why the shape is the classification

A ground-truth disagreement says the corpus expected one thing and the
run produced another. On its own that does not say *whose* behaviour is
in question. The dissent shape does:

* every oracle agreeing, and all of them differing from the corpus, says
  nothing about any one implementation -- the entry cannot distinguish
  `pkix-path` from OpenSSL or pyca, which is what a reader of the count
  is usually trying to find out;
* one oracle dissenting from two independent others says something about
  that one;
* `pkix-path` being the dissenter is the only shape that is evidence
  about this workspace, and there are few enough of those to read one at
  a time.
"""

from __future__ import annotations

#: The dissent shapes, as rule names. `check-disagreements.py` will only
#: honour a rule it finds here, so a ledger cannot invent one.
UNANIMOUS = "unanimous"
PKIX_PATH_ALONE = "only-pkix-path-dissents"

#: One oracle ran, so nothing corroborates it. Named separately because
#: the alternative is worse: `unanimous` is true of a one-oracle run
#: vacuously -- a set of one verdict has one distinct element -- and a
#: rule written to excuse genuine cross-implementation agreement would
#: then excuse a run where no other implementation was even consulted.
#: That is the exact failure PKIX-hbzo.3's gate exists to catch, so it
#: must not be in that gate's own rule table.
UNCORROBORATED = "uncorroborated"


def shape(entry: dict) -> dict[str, str]:
    """`{oracle: verdict}` for one recorded disagreement."""
    return {v["oracle"]: v["verdict"] for v in entry["verdicts"]}


def dissent(entry: dict) -> str:
    """The entry's dissent shape.

    One of `uncorroborated`, `unanimous`, `only-<oracle>-dissents`, or
    `split` when no two oracles agree. `split` has never occurred in any
    corpus; it is named rather than merged into something else so that it
    would show up as itself if it did.

    The `uncorroborated` case is not a corner: OpenSSL and pyca abstain
    on a chain that states a peer name, which is nearly every x509-limbo
    testcase, so a limbo run is one-oracle in practice until PKIX-rnsv
    wires their hostname checks. Agreement needs two parties, and a
    one-oracle run has one.
    """
    s = shape(entry)
    if len(s) < 2:
        return UNCORROBORATED
    if len(set(s.values())) == 1:
        return UNANIMOUS
    odd = [o for o in s if all(s[o] != s[p] for p in s if p != o)]
    if len(odd) == 1:
        return f"only-{odd[0]}-dissents"
    return "split"
