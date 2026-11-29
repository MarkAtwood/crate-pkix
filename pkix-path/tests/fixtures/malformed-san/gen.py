#!/usr/bin/env python3
"""Extract the malformed-subjectAltName chains from the vendored x509-limbo corpus.

Two end-entity certificates whose subjectAltName extension cannot be
decoded, each malformed in a different way, with the root each was
issued by. Both are corpus FAILURE cases, and both are properly signed:
nothing here is hand-edited, so a test can drive real signature
verification rather than stubbing it out.

    rfc5280::san::malformed        extn_value holds ASCII bytes where
                                   GeneralNames DER was expected, so the
                                   extension fails to decode at all
    webpki::san::unicode-emoji-san a dNSName carrying an emoji, which is
                                   well-framed DER but not IA5String

Run from the repository root:

    python3 -I pkix-path/tests/fixtures/malformed-san/gen.py
"""

import base64
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[4]
LIMBO = ROOT / "third_party" / "x509-limbo" / "limbo.json"
OUT = pathlib.Path(__file__).resolve().parent

CASES = [
    ("rfc5280::san::malformed", "bad-der"),
    ("webpki::san::unicode-emoji-san", "non-ia5"),
]


def der_from_pem(pem: str) -> bytes:
    blocks = re.findall(
        r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", pem, re.S
    )
    if len(blocks) != 1:
        raise SystemExit(f"expected one certificate, found {len(blocks)}")
    return base64.b64decode("".join(blocks[0].split()))


def dates(der: bytes) -> str:
    return subprocess.run(
        ["openssl", "x509", "-inform", "DER", "-noout", "-dates"],
        input=der, capture_output=True, check=True,
    ).stdout.decode().strip().replace("\n", "  ")


def main() -> int:
    if not LIMBO.is_file():
        raise SystemExit(f"{LIMBO} not found")
    cases = {t["id"]: t for t in json.loads(LIMBO.read_text())["testcases"]}

    for case_id, name in CASES:
        tc = cases.get(case_id)
        if tc is None:
            raise SystemExit(f"{case_id} is not in the corpus")
        if tc.get("expected_result") != "FAILURE":
            raise SystemExit(f"{case_id} is no longer a FAILURE case")
        trusted = tc.get("trusted_certs") or []
        if len(trusted) != 1 or (tc.get("untrusted_intermediates") or []):
            raise SystemExit(f"{case_id} is no longer a two-certificate chain")

        leaf = der_from_pem(tc["peer_certificate"])
        root = der_from_pem(trusted[0])
        (OUT / f"{name}-leaf.der").write_bytes(leaf)
        (OUT / f"{name}-root.der").write_bytes(root)
        print(f"{name}-leaf.der   {len(leaf):5d} bytes  {dates(leaf)}")
        print(f"{name}-root.der   {len(root):5d} bytes  {dates(root)}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
