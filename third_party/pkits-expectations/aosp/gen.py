#!/usr/bin/env python3
"""What AOSP expects of the NIST PKITS suite.

`platform/external/nist-pkits` imports the suite as generated JUnit
tests. The generator, `extract-pkits-tests.pl`, reads the PKITS PDF's
text and emits one method per test, tagged with the section number and
calling `assertValidPath` or `assertInvalidPath` according to whether the
document says "should validate" or "should not validate".

So the section number is the identifier, written by the generator and
not inferred here, and the assertion is the expectation.

# What this column measures, and what it does not

The generated tests exercise whatever `CertPathValidator` the Android
version they were run against provided -- Conscrypt and the platform
`java.security.cert` stack -- not current OpenJDK and not BouncyCastle's
standalone provider. It is a snapshot, and `pkits.version` pins which
PKITS distribution it was generated from rather than which Android it
ran on.

# The deliberate gap

The generator contains:

    # TODO: this script needs to be fixed to support the test cases in
    # 4.8 to 4.12

and skips those sections outright, leaving `// skipping sections 4.8 to
4.12` in the output. Those are the certificate-policy sections --
policies, requireExplicitPolicy, policy mapping, inhibitPolicyMapping,
inhibitAnyPolicy -- and they are the only ones with subparts, which is
why a bare section number is an unambiguous identifier for everything
this source does cover.

They are also exactly the sections Go covers and nothing else. The two
projects between them run the whole suite; neither runs it alone.

Run from the repository root:

    python3 -I third_party/pkits-expectations/aosp/gen.py [--check]
"""

from __future__ import annotations

import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

import pkitscommon as pc  # noqa: E402

#: Read at a commit, because this repository has no release tags.
COMMIT = "8dc2613fd7b87320915503751d8f0d95da6556b9"
BASE = f"https://android.googlesource.com/platform/external/nist-pkits/+/{COMMIT}"
TEST_PATH = "src/libcore/java/security/cert/X509CertificateNistPkitsTest.java"
GENERATOR = "extract-pkits-tests.pl"

HERE = pathlib.Path(__file__).resolve().parent


def fetch_gitiles(path: str) -> str:
    """Gitiles serves file contents base64-encoded under `?format=TEXT`."""
    import base64

    return base64.b64decode(pc.fetch(f"{BASE}/{path}?format=TEXT")).decode(
        "utf-8", errors="replace"
    )


def main() -> int:
    check = pc.args()
    manifest = pc.Manifest()

    src = fetch_gitiles(TEST_PATH)
    generator = fetch_gitiles(GENERATOR)

    # The generator's own skip, read from the generator rather than
    # assumed: if it ever learns 4.8-4.12, this stops being true and the
    # column should grow rather than silently stay short.
    skips_policy_sections = "4.8 to 4.12" in generator
    if not skips_policy_sections:
        print(
            "the generator no longer mentions skipping 4.8 to 4.12; re-read it "
            "before trusting the not-attempted column",
            file=sys.stderr,
        )
        return 2

    found: dict[str, str] = {}
    methods = re.split(
        r"\n    /\*\* NIST PKITS test ([0-9.]+) \*/\n    public void (test\w+)\(", src
    )
    for i in range(1, len(methods), 3):
        dotted, method, body = methods[i], methods[i + 1], methods[i + 2]
        calls = re.findall(r"assert(Valid|Invalid)Path\(", body)
        if len(calls) != 1:
            print(f"{method} makes {len(calls)} path assertions", file=sys.stderr)
            return 2
        name = manifest.by_dotted(dotted)
        found[name] = pc.EXPECT_PASS if calls[0] == "Valid" else pc.EXPECT_FAIL

    tagged = (len(methods) - 1) // 3
    untagged = [
        m for m in re.findall(r"\n    public void (test\w+)\(", src) if True
    ]
    if tagged != len(untagged):
        print(
            f"{len(untagged)} test methods but {tagged} carry a section number; "
            "an untagged one would be silently dropped",
            file=sys.stderr,
        )
        return 2

    expectations = {
        name: found.get(name, pc.NOT_ATTEMPTED) for name in manifest.names
    }

    payload = {
        "source": {
            "project": "AOSP",
            "component": "platform/external/nist-pkits",
            "repository": "https://android.googlesource.com/platform/external/nist-pkits",
            "paths": [TEST_PATH, GENERATOR],
            "version": COMMIT,
        },
        "what_is_measured": (
            "The platform CertPathValidator of the Android the generated tests "
            "were run against, via assertValidPath / assertInvalidPath. The "
            "generator skips sections 4.8 to 4.12 outright."
        ),
        "counts": {
            "test_methods": tagged,
            "attempted": len(found),
            "not_attempted": len(manifest.names) - len(found),
            "total": len(manifest.names),
        },
        "generator_skips_sections_4_8_to_4_12": skips_policy_sections,
        "expectations": expectations,
    }
    return pc.write(HERE, payload, check)


if __name__ == "__main__":
    sys.exit(main())
