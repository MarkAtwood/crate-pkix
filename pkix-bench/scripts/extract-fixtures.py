#!/usr/bin/env python3
"""Extract the benchmark chains from the vendored x509-limbo corpus.

The chains are real captured TLS handshakes from `third_party/x509-limbo`'s
`online::` suite, which is already committed in this repository. This script
re-derives the DER files under `pkix-bench/fixtures/` so the benchmark does
not have to parse a 20 MB JSON manifest to start, and so the exact bytes
being measured are visible in the tree.

Each chain becomes a directory:

    fixtures/<name>/00-leaf.der      the end-entity certificate
    fixtures/<name>/01-....der       intermediates, leaf-ward first
    fixtures/<name>/anchor.der       the trust anchor
    fixtures/<name>/meta.json        validation time and provenance

`TRUNCATE_TO_INTERMEDIATE` promotes a chain's first intermediate to the
anchor and drops everything above it. That is a real deployment shape
(a pinned issuing CA) and it is the only way to get an all-P-256
verification path out of this corpus: every ECDSA chain the `online::`
suite captured is rooted in a P-384 key, so the full chain cannot be
verified by a build carrying only RSA and P-256.

Run from the repository root:

    python3 -I pkix-bench/scripts/extract-fixtures.py
"""

import base64
import datetime
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
LIMBO = ROOT / "third_party" / "x509-limbo" / "limbo.json"
OUT = ROOT / "pkix-bench" / "fixtures"

# (limbo testcase id, fixture directory name, truncate?)
#
# Chosen for the shapes a TLS client actually meets, and so that the
# verification path of each is within RSA + P-256 except where the name
# says otherwise:
#
#   rsa2048-d3   RSA-2048 end to end, sha256WithRSA. The plainest chain.
#   rsa-mixed-d3 RSA-2048 issuing CA under an RSA-4096 root, sha256 then
#                sha384. The Google Trust Services shape, very common.
#   rsa-d4       Four certificates, RSA-4096 twice then RSA-2048. Depth.
#   p256-d2      Leaf under its own issuing CA as a pinned anchor. The
#                only all-P-256 verification path available here.
#   p256-p384-d3 The same chain to its real root, whose key is P-384.
#                Needs a build with P-384; included to show what the
#                ECDSA web actually requires.
CHAINS = [
    ("online::fastly.com", "rsa2048-d3", False),
    ("online::google.com", "rsa-mixed-d3", False),
    ("online::microsoft.com", "rsa-d4", False),
    ("online::cloudflare.com", "p256-d2", True),
    ("online::cloudflare.com", "p256-p384-d3", False),
]

TRUNCATE_TO_INTERMEDIATE = {"p256-d2"}


def der_from_pem(pem: str) -> bytes:
    """Decode the single certificate in `pem`, rejecting anything else."""
    blocks = re.findall(
        r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", pem, re.S
    )
    if len(blocks) != 1:
        raise SystemExit(f"expected exactly one certificate, found {len(blocks)}")
    return base64.b64decode("".join(blocks[0].split()))


def main() -> int:
    if not LIMBO.is_file():
        raise SystemExit(f"{LIMBO} not found; is the x509-limbo corpus checked out?")
    cases = {t["id"]: t for t in json.loads(LIMBO.read_text())["testcases"]}

    manifest = []
    for case_id, name, _ in CHAINS:
        tc = cases.get(case_id)
        if tc is None:
            raise SystemExit(f"{case_id} is not in the corpus")
        if tc.get("expected_result") != "SUCCESS":
            raise SystemExit(f"{case_id} is not a SUCCESS case; it would time the error path")

        leaf = der_from_pem(tc["peer_certificate"])
        inters = [der_from_pem(p) for p in (tc.get("untrusted_intermediates") or [])]
        trusted = [der_from_pem(p) for p in (tc.get("trusted_certs") or [])]
        if len(trusted) != 1:
            raise SystemExit(f"{case_id} has {len(trusted)} trust anchors; expected 1")

        if name in TRUNCATE_TO_INTERMEDIATE:
            if not inters:
                raise SystemExit(f"{case_id} has no intermediate to promote")
            anchor, inters = inters[0], []
        else:
            anchor = trusted[0]

        validation_time = tc.get("validation_time")
        if validation_time is None:
            raise SystemExit(f"{case_id} has no validation_time; the clock would drift")

        d = OUT / name
        d.mkdir(parents=True, exist_ok=True)
        for f in d.glob("*.der"):
            f.unlink()
        (d / "00-leaf.der").write_bytes(leaf)
        for i, der in enumerate(inters, start=1):
            (d / f"{i:02d}-intermediate.der").write_bytes(der)
        (d / "anchor.der").write_bytes(anchor)

        meta = {
            "source": case_id,
            "validation_time": validation_time,
            "validation_time_unix": int(
                datetime.datetime.fromisoformat(validation_time).timestamp()
            ),
            "truncated_to_intermediate": name in TRUNCATE_TO_INTERMEDIATE,
            "certificates": 2 + len(inters),
        }
        (d / "meta.json").write_text(json.dumps(meta, indent=2) + "\n")
        manifest.append((name, meta))
        print(
            f"{name:14s} {case_id:26s} {meta['certificates']} certs  "
            f"{validation_time}  = {meta['validation_time_unix']}"
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
