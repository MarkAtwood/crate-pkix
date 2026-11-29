"""Shared machinery for the PKITS expectation extractors.

Each sibling directory holds one `gen.py` that reads another project's
committed test material and writes `expectations.json`: what that project
says it expects for each NIST PKITS test. The point of the exercise is in
`../README.md`; this module is the parts they all need.

A committed expectation is evidence of behaviour, not a measurement of
it. Nothing here runs anyone else's code.
"""

from __future__ import annotations

import json
import pathlib
import re
import sys
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[2]

# The canonical PKITS manifest. Vendored in this workspace for
# `pkix-path`'s own tests, byte-identical in content to the copy in Go's
# standard library, which is where it came from and which is in turn
# extracted from NIST's PKITS.pdf. 249 tests.
MANIFEST = ROOT / "pkix-path" / "tests" / "pkits" / "vectors.json"

#: How long to wait on any one fetch.
TIMEOUT = 60

#: A generic client name. Nothing about the person running this belongs in
#: a request to someone else's server.
USER_AGENT = "pkits-expectations-extractor/1"


def fetch(url: str) -> bytes:
    """GET `url`, or die saying which one failed."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:  # noqa: S310
            return r.read()
    except Exception as e:  # noqa: BLE001 - the message is the point
        raise SystemExit(f"could not fetch {url}: {e}") from e


def fetch_text(url: str) -> str:
    return fetch(url).decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# The identifier space
# ---------------------------------------------------------------------------
#
# A PKITS test is named by its section number and title, and sixteen
# section numbers carry more than one test because the same chain is run
# against several initial policy sets -- "(Subpart 1)" and so on. So the
# dotted number alone is not an identifier; the full name is, and it is
# the one this harvest uses because two of the four sources already write
# it out verbatim.
#
# The other two write only the dotted number. That would be ambiguous for
# a section with subparts, and every one of those is in 4.8, 4.10 or 4.12
# -- the policy sections -- which neither of those two sources covers.
# `by_dotted` therefore refuses an ambiguous lookup rather than guessing,
# and the refusal has never fired.
#
# BouncyCastle writes neither: its test methods are named after the test
# title, and a method runs one call per subpart. What distinguishes the
# subparts is the initial state RFC 5280 6.1.1 takes -- the initial
# policy set, and the three inhibit/require flags -- which BouncyCastle
# passes as arguments. So the join key there is the title plus that whole
# state. The policy set alone is not enough: 4.8.2, 4.8.3, 4.10.2 and
# 4.12.3 each have two subparts that share it and differ only in a flag,
# and `Manifest` asserts the five-part key is injective rather than
# trusting that.


class Manifest:
    """The PKITS test list, indexed the three ways the sources need."""

    def __init__(self) -> None:
        if not MANIFEST.is_file():
            raise SystemExit(f"{MANIFEST} not found")
        self.tests = json.loads(MANIFEST.read_text())
        self.names = [t["Name"] for t in self.tests]
        self.policies = {t["Name"]: tuple(t["InitialPolicySet"]) for t in self.tests}

        self._dotted: dict[str, list[str]] = {}
        self._by_state: dict[tuple, str] = {}
        self._by_chain: dict[tuple, str] = {}
        self._by_chain_policies: dict[tuple, list[dict]] = {}
        for t in self.tests:
            name = t["Name"]
            self._dotted.setdefault(dotted_of(name), []).append(name)
            self._by_state[initial_state(t)] = name
            self._by_chain[chain_and_state(t)] = name
            loose = (chain_and_state(t)[0], tuple(sorted(t["InitialPolicySet"])))
            self._by_chain_policies.setdefault(loose, []).append(t)

        if len(self._by_state) != len(self.names):
            raise SystemExit(
                "the (title, initial state) index is not injective over the "
                "manifest, so a title-keyed source cannot be joined to subparts"
            )
        if len(self._by_chain) != len(self.names):
            raise SystemExit(
                "the (certification path, initial state) index is not injective "
                "over the manifest, so a chain-keyed source cannot be joined"
            )

    def by_name(self, name: str) -> str:
        if name not in self.policies:
            raise SystemExit(f"{name!r} is not a PKITS test name")
        return name

    def by_dotted(self, dotted: str) -> str:
        """The one test with this section number.

        # Raises

        Dies if the section number carries subparts, because then it names
        several tests and the caller has not said which.
        """
        hits = self._dotted.get(dotted)
        if not hits:
            raise SystemExit(f"no PKITS test has section number {dotted!r}")
        if len(hits) > 1:
            raise SystemExit(
                f"section {dotted!r} has {len(hits)} subparts, so the number "
                f"alone does not identify a test: {hits}"
            )
        return hits[0]

    def by_chain_and_policies(
        self,
        chain: tuple[str, ...],
        policies: tuple[str, ...],
        explicit: bool,
        inhibit_mapping: bool,
        inhibit_any: bool,
    ) -> tuple[str, bool] | None:
        """The test with these certificates and this initial policy set.

        Returns `(name, exact)`, where `exact` says whether the rest of
        the initial state matches too. `None` when no test uses that
        chain with that policy set at all.

        This is the lookup BouncyCastle needs, and the looseness is
        deliberate. Its helper sets `requireExplicitPolicy` whenever an
        initial policy set is given:

            if (policies != null) {
                params.setExplicitPolicyRequired(true);
                params.setInitialPolicies(policies);
            }

        so it cannot express a subpart that constrains the policy set
        *without* requiring explicit policy -- 4.8.6, 4.8.10 and 4.8.11
        are all of that shape. Keyed strictly, twenty of its calls would
        join to nothing and the column would look far emptier than the
        harness is. Keyed on the chain and the policy set, they join, and
        `exact` records that BouncyCastle ran a stricter configuration
        than the suite specifies.

        Chain and policy set together are ambiguous for five pairs, each
        differing in exactly one flag; those are resolved with the flags
        the caller did supply.
        """
        key = (tuple(sorted(chain)), tuple(sorted(policies)))
        group = self._by_chain_policies.get(key)
        if not group:
            return None
        if len(group) == 1:
            t = group[0]
            return t["Name"], initial_state(t)[1:] == (
                tuple(sorted(policies)),
                explicit,
                inhibit_mapping,
                inhibit_any,
            )
        want = (tuple(sorted(policies)), explicit, inhibit_mapping, inhibit_any)
        for t in group:
            if initial_state(t)[1:] == want:
                return t["Name"], True
        return None

    def by_chain_and_state(
        self,
        chain: tuple[str, ...],
        policies: tuple[str, ...],
        explicit: bool,
        inhibit_mapping: bool,
        inhibit_any: bool,
    ) -> str | None:
        """The test with these certificates and this initial state.

        The preferred join, because it is data rather than a naming
        convention: a caller's own test-method names need not resemble the
        suite's titles, and BouncyCastle's do not. The pair is injective
        over the manifest -- `__init__` asserts it.

        `None` when the combination is not in PKITS, which happens and is
        worth recording: BouncyCastle runs initial-state variations the
        suite does not enumerate.
        """
        return self._by_chain.get(
            (tuple(sorted(chain)), tuple(sorted(policies)), explicit, inhibit_mapping, inhibit_any)
        )

    def by_state(
        self,
        camel: str,
        policies: tuple[str, ...],
        explicit: bool,
        inhibit_mapping: bool,
        inhibit_any: bool,
    ) -> str | None:
        """The test with this title and this RFC 5280 6.1.1 initial state.

        `None` when the combination is not in PKITS, which happens and is
        worth recording: BouncyCastle runs initial-state variations the
        suite does not enumerate -- 4.8.15 is one test there and three
        calls in BouncyCastle.
        """
        return self._by_state.get((camel, policies, explicit, inhibit_mapping, inhibit_any))

    def dotted_has_subparts(self, dotted: str) -> bool:
        return len(self._dotted.get(dotted, [])) > 1

    def ground_truth(self, name: str) -> bool:
        return bool(next(t for t in self.tests if t["Name"] == name)["ShouldValidate"])


def initial_state(test: dict) -> tuple:
    """The five things that identify a PKITS test.

    Its title, and the four inputs RFC 5280 6.1.1 calls the initial state.
    Subparts of one section differ in nothing else.
    """
    return (
        camel_of(test["Name"]),
        # Sorted: the manifest writes a two-policy set in one order and a
        # caller may name it in another, and a set has no order anyway.
        tuple(sorted(test["InitialPolicySet"])),
        bool(test["InitialExplicitPolicy"]),
        bool(test["InitialPolicyMappingInhibit"]),
        bool(test["InitialAnyPolicyInhibit"]),
    )


def chain_and_state(test: dict) -> tuple:
    """The certificates below the anchor, plus the initial state.

    The anchor is dropped because a caller passes it separately, and the
    `.crt` suffix because a caller names certificates without it. Sorted,
    because a caller's ordering is not reliable: BouncyCastle's test file
    lists some chains target-first and others target-last, which its own
    helper tolerates and which would otherwise make half the joins fail.
    Sorting loses nothing -- the key stays injective over all 249 tests,
    which `Manifest` asserts.
    """
    chain = tuple(sorted(c.removesuffix(".crt") for c in test["CertPath"][1:]))
    return (chain, *initial_state(test)[1:])


def has_default_initial_state(test: dict) -> bool:
    """Does this test run under RFC 5280 6.1.1's defaults?

    35 of the 249 do not: they constrain the initial policy set, or set
    one of the inhibit/require flags. A harness that cannot supply those
    inputs is not running the test the suite specifies on those 35, and
    its verdict there is not comparable with one that did.
    """
    return (
        list(test["InitialPolicySet"]) == ["anyPolicy"]
        and not test["InitialExplicitPolicy"]
        and not test["InitialPolicyMappingInhibit"]
        and not test["InitialAnyPolicyInhibit"]
    )


def dotted_of(name: str) -> str:
    """`"4.8.1 All Certificates ... (Subpart 2)"` -> `"4.8.1"`."""
    m = re.match(r"^(\d+(?:\.\d+)*)\s", name)
    if not m:
        raise SystemExit(f"{name!r} does not start with a section number")
    return m.group(1)


def camel_of(name: str) -> str:
    """`"4.8.1 All Certificates Same Policy Test1 (Subpart 2)"` ->
    `"AllCertificatesSamePolicyTest1"`.

    The section number, the subpart marker and every non-alphanumeric
    character come off, which is the form BouncyCastle and AOSP build
    their Java method names from.
    """
    rest = re.sub(r"^\d+(?:\.\d+)*\s+", "", name)
    rest = re.sub(r"\s*\(Subpart \d+\)\s*$", "", rest)
    return re.sub(r"[^A-Za-z0-9]", "", rest)


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------
#
# One vocabulary across all four sources, because the table joins them.
# "declined" is the load-bearing one: a project that does not implement
# certificate policy processing and does not run those tests has not
# failed them, and rendering it as a failure is the scoreboard this whole
# exercise is supposed to avoid.

#: The project asserts the test validates.
EXPECT_PASS = "expects-pass"
#: The project asserts the test does not validate.
EXPECT_FAIL = "expects-fail"
#: The project's harness carries the test but does not run it -- commented
#: out, suppressed, or excluded by name.
SKIPPED = "attempted-and-skipped"
#: The test is not in the project's harness at all.
NOT_ATTEMPTED = "not-attempted"
#: The project ran something, but not the test the suite specifies --
#: most often because the harness could not supply the initial state
#: RFC 5280 6.1.1 takes, so the verdict answers a different question.
NOT_COMPARABLE = "not-comparable"


def write(out_dir: pathlib.Path, payload: dict, check: bool) -> int:
    """Write `expectations.json`, or compare against the committed one.

    Exit codes follow `third_party/trust-stores`: 0 agreement, 1 drift,
    2 could not tell.
    """
    path = out_dir / "expectations.json"
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if not check:
        path.write_text(text)
        n = len(payload["expectations"])
        print(f"wrote {path.relative_to(ROOT)}: {n} expectations")
        return 0

    if not path.is_file():
        print(f"could not compare: {path} does not exist", file=sys.stderr)
        return 2
    if path.read_text() == text:
        print(f"{path.relative_to(ROOT)}: no drift")
        return 0
    old = json.loads(path.read_text())
    a, b = old["expectations"], payload["expectations"]
    moved = sorted(set(a) | set(b))
    print(f"DRIFT in {path.relative_to(ROOT)}", file=sys.stderr)
    for k in moved:
        if a.get(k) != b.get(k):
            print(f"  {k}: {a.get(k)} -> {b.get(k)}", file=sys.stderr)
    return 1


def args() -> bool:
    """`--check` or nothing."""
    argv = sys.argv[1:]
    if argv == ["--check"]:
        return True
    if not argv:
        return False
    raise SystemExit(f"usage: {sys.argv[0]} [--check]")
