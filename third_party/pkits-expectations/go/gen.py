#!/usr/bin/env python3
"""What Go's crypto/x509 expects of the NIST PKITS suite.

Go runs a subset. `src/crypto/x509/pkits_test.go` carries an explicit
allowlist -- a `policyTests` map keyed on the full PKITS test name -- and
for every test in it asserts that `policiesValid` agrees with the
suite's own `ShouldValidate`. There is no per-test exception and no skip
list: a test is either in the allowlist, in which case Go expects the
suite's answer, or it is not run at all.

Two things to carry into the table rather than discover later.

Go calls `policiesValid` on a path it is given, not its full verifier.
Its own comment says why: "the suite assumes you are only validating the
path, rather than building _and_ validating the path, we take the path as
given". So "Go expects pass" here means Go's certificate-policy
processing accepts, not that `Certificate.Verify` would.

The subset is the policy sections and nothing else, which is the
complement of what AOSP covers. Neither project runs the whole suite, and
between them they still do not, because neither runs the other's half.

Run from the repository root:

    python3 -I third_party/pkits-expectations/go/gen.py [--check]
"""

from __future__ import annotations

import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

import pkitscommon as pc  # noqa: E402

#: Read at a release tag, not at tip, so the expectations have a version.
TAG = "go1.25.0"
TEST = f"https://raw.githubusercontent.com/golang/go/{TAG}/src/crypto/x509/pkits_test.go"

HERE = pathlib.Path(__file__).resolve().parent


def main() -> int:
    check = pc.args()
    manifest = pc.Manifest()
    src = pc.fetch_text(TEST)

    # The allowlist, which is a Go map literal of `"<name>": true,`. Taken
    # from inside `policyTests` only: the file holds another map,
    # `nistTestPolicies`, whose keys are policy names rather than tests.
    m = re.search(r"policyTests := map\[string\]bool\{(.*?)\n\t\}", src, re.S)
    if not m:
        print("could not find the policyTests allowlist", file=sys.stderr)
        return 2
    allowed = re.findall(r'"([^"]+)":\s*true', m.group(1))
    if not allowed:
        print("the policyTests allowlist parsed empty", file=sys.stderr)
        return 2

    # Every name in the allowlist must be a PKITS test. A typo upstream,
    # or a name this manifest does not carry, is a finding and not
    # something to skip past.
    for name in allowed:
        manifest.by_name(name)

    attempted = set(allowed)
    expectations = {}
    for name in manifest.names:
        if name in attempted:
            expectations[name] = (
                pc.EXPECT_PASS if manifest.ground_truth(name) else pc.EXPECT_FAIL
            )
        else:
            expectations[name] = pc.NOT_ATTEMPTED

    payload = {
        "source": {
            "project": "Go",
            "component": "crypto/x509",
            "repository": "https://github.com/golang/go",
            "path": "src/crypto/x509/pkits_test.go",
            "version": TAG,
            "url": TEST,
        },
        "what_is_measured": (
            "policiesValid on a caller-supplied path, not Certificate.Verify. "
            "The harness asserts agreement with the suite's own "
            "ShouldValidate for every test in its allowlist."
        ),
        "counts": {
            "attempted": len(attempted),
            "not_attempted": len(manifest.names) - len(attempted),
            "total": len(manifest.names),
        },
        "expectations": expectations,
    }
    return pc.write(HERE, payload, check)


if __name__ == "__main__":
    sys.exit(main())
