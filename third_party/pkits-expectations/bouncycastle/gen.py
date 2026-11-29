#!/usr/bin/env python3
"""What BouncyCastle expects of the NIST PKITS suite.

Two test classes under the JCE provider's test tree, and they are not the
same thing: `NistCertPathTest` drives `CertPathValidator`, and
`NistCertPathReviewerTest` drives `PKIXCertPathReviewer`, a different API
with different behaviour. A test present in one and absent from the other
is a real distinction, so they are extracted separately and the table
keeps both columns.

# How an expectation is read out

A method's body makes one call per subpart, and the helper says the
expectation: `doTest` and `doAcceptingTest` assert the path validates,
`doExceptionTest` and `doErrorTest` assert it does not.

Which test a call *is* comes from its certificate list and its initial
state, not from the method name. That pair identifies a PKITS test
uniquely -- `Manifest` asserts as much over all 249 -- and it is data
rather than a naming convention, which matters because BouncyCastle's
names are not a mechanical transform of the suite's titles. Three of the
44 differ in more than case: `testInvalidDSASignaturesTest6` for
"Invalid DSA Signature Test6", `testCANotBeforeDateTest1` for "Invalid
CA notBefore Date Test1", and `testInvalidValidPre2000UTCNotAfterDateTest7`
for "Invalid pre2000 UTC EE notAfter Date Test7". Keyed on the chain,
all three join without an alias table; the method name is kept only as a
cross-check and a disagreement is reported rather than fatal.

Which subpart a call is depends on the RFC 5280 6.1.1 initial state,
which BouncyCastle passes as the optional fourth argument. Both classes
do the same thing with it:

    if (policies != null) {
        params.setExplicitPolicyRequired(true);
        params.setInitialPolicies(policies);
    }

So an omitted policy argument is the unconstrained default -- any-policy,
no explicit requirement -- and any policy argument, `noPolicies`
included, additionally sets requireExplicitPolicy. That is what
distinguishes the two subparts of 4.8.2 and 4.8.3, which share an initial
policy set and differ only in that flag.

# BouncyCastle tests more than PKITS enumerates

`testUserNoticeQualifierTest15` makes three calls, and 4.8.15 is one test
in the suite. The extra calls are initial-state variations PKITS does not
list; they are counted and reported, not forced onto a subpart they do
not correspond to.

# What is deliberately not read

The `index` and message arguments to `doExceptionTest`/`doErrorTest` pin
which certificate failed and what BouncyCastle said about it. That is
richer than pass/fail and it is not comparable across implementations,
so the table does not carry it.

Run from the repository root:

    python3 -I third_party/pkits-expectations/bouncycastle/gen.py [--check]
"""

from __future__ import annotations

import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

import pkitscommon as pc  # noqa: E402

#: Read at a release tag, not at `main`.
TAG = "r1rv82"
BASE = (
    f"https://raw.githubusercontent.com/bcgit/bc-java/{TAG}"
    "/prov/src/test/java/org/bouncycastle/jce/provider/test/nist"
)

#: `(file, class, pass helper, fail helper)`.
CLASSES = [
    ("NistCertPathTest.java", "NistCertPathTest", {"doTest", "doBuilderTest"}, {"doExceptionTest"}),
    (
        "NistCertPathReviewerTest.java",
        "NistCertPathReviewerTest",
        {"doAcceptingTest"},
        {"doErrorTest"},
    ),
]

HELPERS = r"doTest|doExceptionTest|doBuilderTest|doAcceptingTest|doErrorTest"

#: Certificate-name constants both classes declare.
CERT_CONSTANTS = {
    "TRUST_ANCHOR_ROOT_CERTIFICATE": "TrustAnchorRootCertificate",
    "GOOD_CA_CERT": "GoodCACert",
}

#: BouncyCastle's policy-set constants, as the initial state PKITS calls
#: them. The boolean is `InitialExplicitPolicy`, which the helpers set
#: whenever a policy argument is present at all.
POLICY_SETS = {
    "null": (("anyPolicy",), False),
    "noPolicies": (("anyPolicy",), True),
    "anyPolicy": (("anyPolicy",), True),
    "nistTestPolicy1": (("NIST-test-policy-1",), True),
    "nistTestPolicy2": (("NIST-test-policy-2",), True),
    "nistTestPolicy3": (("NIST-test-policy-3",), True),
    "nistTestPolicy1And2": (("NIST-test-policy-1", "NIST-test-policy-2"), True),
}

HERE = pathlib.Path(__file__).resolve().parent


def split_args(text: str) -> list[str]:
    """Top-level commas only, so `new String[] { "a", "b" }` stays whole."""
    out, depth, cur, in_str = [], 0, "", False
    for ch in text:
        if ch == '"':
            in_str = not in_str
        if not in_str:
            if ch in "({[":
                depth += 1
            elif ch in ")}]":
                depth -= 1
            elif ch == "," and depth == 0:
                out.append(cur.strip())
                cur = ""
                continue
        cur += ch
    out.append(cur.strip())
    return [a for a in out if a]


def calls_in(body: str) -> list[tuple[str, list[str]]]:
    """Every helper call in a method body, in source order."""
    found = []
    for m in re.finditer(r"\b(" + HELPERS + r")\(", body):
        i, depth, buf = m.end(), 1, ""
        while depth:
            ch = body[i]
            if ch in "({[":
                depth += 1
            elif ch in ")}]":
                depth -= 1
            if depth:
                buf += ch
            i += 1
        found.append((m.group(1), split_args(buf)))
    return found


def state_of(helper: str, argv: list[str]) -> tuple[tuple[str, ...], bool, bool, bool]:
    """The initial state a call runs under.

    # Raises

    Dies on an argument shape this does not know, rather than guessing a
    state and silently attaching an expectation to the wrong subpart.
    """
    policy_arg = "null"
    inhibit_mapping = False
    inhibit_any = False

    if helper == "doBuilderTest":
        # (anchor, certs, crls, policies, policyMappingInhibited, anyPolicyInhibited)
        if len(argv) != 6:
            raise SystemExit(f"doBuilderTest with {len(argv)} arguments: {argv}")
        policy_arg = argv[3]
        inhibit_mapping = argv[4] == "true"
        inhibit_any = argv[5] == "true"
    elif len(argv) > 3:
        # The fourth argument is either a policy set or the start of the
        # diagnostic arguments. A policy set is always one of the named
        # constants; the diagnostics start with an integer index.
        head = argv[3]
        if head in POLICY_SETS:
            policy_arg = head
        elif re.fullmatch(r"-?\d+", head):
            policy_arg = "null"
        else:
            raise SystemExit(f"{helper}: unrecognised fourth argument {head!r}")

    policies, explicit = POLICY_SETS[policy_arg]
    return tuple(sorted(policies)), explicit, inhibit_mapping, inhibit_any


def cert_list(body: str, arg: str) -> tuple[str, ...] | None:
    """The chain a call names, with the anchor dropped.

    `arg` is either an inline `new String[] { ... }` or a local variable
    holding one. `None` when neither, which is reported rather than
    guessed at.
    """
    literal = arg
    if "new String[]" not in literal:
        m = re.search(
            r"String\[\]\s+" + re.escape(literal) + r"\s*=\s*(new String\[\]\s*\{[^}]*\})",
            body,
        )
        if not m:
            return None
        literal = m.group(1)
    inner = re.search(r"\{([^}]*)\}", literal)
    if not inner:
        return None
    out = []
    for item in split_args(inner.group(1)):
        if item.startswith('"'):
            out.append(item.strip('"'))
        elif item in CERT_CONSTANTS:
            out.append(CERT_CONSTANTS[item])
        else:
            return None
    return tuple(out)


def extract(manifest: pc.Manifest, src: str, pass_helpers: set[str], fail_helpers: set[str]):
    """`(expectations, unmatched, name_mismatches, stricter)` for one class."""
    parts = re.split(r"\n    public void (test\w+)\(", src)
    expectations: dict[str, str] = {}
    unmatched: list[dict] = []
    name_mismatches: list[dict] = []
    stricter: list[dict] = []

    for i in range(1, len(parts), 2):
        method, body = parts[i], parts[i + 1]
        # The chunk after the last test method runs on into the private
        # helpers, whose own signatures would otherwise be read as calls.
        cut = body.find("\n    private ")
        if cut != -1:
            body = body[:cut]
        camel = method[len("test") :]
        for helper, argv in calls_in(body):
            if helper not in pass_helpers and helper not in fail_helpers:
                continue
            state = state_of(helper, argv)
            chain = cert_list(body, argv[1]) if len(argv) > 1 else None
            verdict = pc.EXPECT_PASS if helper in pass_helpers else pc.EXPECT_FAIL
            hit = manifest.by_chain_and_policies(chain, *state) if chain else None
            name, exact = hit if hit else (None, False)
            if name is None:
                unmatched.append(
                    {
                        "method": method,
                        "helper": helper,
                        "chain": list(chain) if chain else None,
                        "initial_policies": list(state[0]),
                        "explicit_policy": state[1],
                        "verdict": verdict,
                    }
                )
                continue
            # The name is not the key, but a name that disagrees with the
            # chain is worth knowing about.
            if pc.camel_of(name).lower() != camel.lower():
                name_mismatches.append({"method": method, "pkits": name})
            if name in expectations and expectations[name] != verdict:
                raise SystemExit(
                    f"{method} gives {name!r} both {expectations[name]} and {verdict}"
                )
            expectations[name] = verdict
            if not exact:
                stricter.append(
                    {
                        "method": method,
                        "pkits": name,
                        "note": (
                            "BouncyCastle additionally set requireExplicitPolicy, "
                            "which the suite does not for this subpart"
                        ),
                    }
                )

    return expectations, unmatched, name_mismatches, stricter


def main() -> int:
    check = pc.args()
    manifest = pc.Manifest()

    classes = {}
    for filename, cls, pass_helpers, fail_helpers in CLASSES:
        src = pc.fetch_text(f"{BASE}/{filename}")
        found, unmatched, mismatches, stricter = extract(
            manifest, src, pass_helpers, fail_helpers
        )
        methods = len(re.findall(r"\n    public void test\w+\(", src))
        classes[cls] = {
            "path": (
                "prov/src/test/java/org/bouncycastle/jce/provider/test/nist/" + filename
            ),
            "test_methods": methods,
            "matched_subparts": len(found),
            "calls_with_no_pkits_subpart": unmatched,
            "method_names_that_differ_from_the_title": mismatches,
            "ran_a_stricter_initial_state": stricter,
            "expectations": found,
        }

    # The table's own column is the validator, which is the API a caller
    # reaching for CertPathValidator gets. The reviewer is reported
    # beside it rather than merged into it.
    primary = classes["NistCertPathTest"]["expectations"]
    expectations = {
        name: primary.get(name, pc.NOT_ATTEMPTED) for name in manifest.names
    }

    payload = {
        "source": {
            "project": "BouncyCastle",
            "component": "bc-java, JCE provider tests",
            "repository": "https://github.com/bcgit/bc-java",
            "version": TAG,
            "classes": {k: v["path"] for k, v in classes.items()},
        },
        "what_is_measured": (
            "CertPathValidator for the primary column; PKIXCertPathReviewer "
            "is a separate API and is reported separately rather than merged."
        ),
        "counts": {
            cls: {
                "test_methods": v["test_methods"],
                "matched_subparts": v["matched_subparts"],
                "calls_with_no_pkits_subpart": len(v["calls_with_no_pkits_subpart"]),
                "method_names_that_differ_from_the_title": len(
                    v["method_names_that_differ_from_the_title"]
                ),
                "ran_a_stricter_initial_state": len(v["ran_a_stricter_initial_state"]),
            }
            for cls, v in classes.items()
        },
        "reviewer_expectations": classes["NistCertPathReviewerTest"]["expectations"],
        "calls_with_no_pkits_subpart": {
            cls: v["calls_with_no_pkits_subpart"] for cls, v in classes.items()
        },
        "method_names_that_differ_from_the_title": {
            cls: v["method_names_that_differ_from_the_title"] for cls, v in classes.items()
        },
        "ran_a_stricter_initial_state": {
            cls: v["ran_a_stricter_initial_state"] for cls, v in classes.items()
        },
        "expectations": expectations,
    }
    return pc.write(HERE, payload, check)


if __name__ == "__main__":
    sys.exit(main())
