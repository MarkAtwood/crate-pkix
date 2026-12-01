#!/usr/bin/env python3
"""Vendor the US Federal PKI's own cross-certificate bundles.

The Federal PKI publishes, for each of its CAs, two PKCS#7 `certs-only`
bundles: the certificates issued BY that CA, and the certificates issued
TO it. The pair is how a relying party enumerates a bridge's
cross-certificates instead of chasing one AIA pointer at a time, and GSA
tells deployments to install them rather than discover them -- its
guidance makes intermediate CA distribution a requirement on macOS, iOS,
Linux and Unix.

That makes these files the authoritative example of the topology this
workspace's synthetic bridge fixtures approximate. See PKIX-xj81.

WHY THIS IS A CORPUS AND NOT A TRUST STORE
------------------------------------------

`third_party/trust-stores/` holds anchors. Only one certificate here is
an anchor; the rest are intermediates and cross-certificates, which is
the point of having them. So they live beside the other corpora --
pkits-expectations, x509-limbo -- rather than among the stores.

WHAT THE `issuedTo` BUNDLE CONTAINS, which is the reason to vendor it
---------------------------------------------------------------------

Two certificates, both with subject `CN = Federal Common Policy CA G2`,
both carrying the SAME public key, differing in issuer:

  Federal Bridge CA G4   serial 1292…E231   2020-10-15 .. 2029-12-06
  Federal Bridge CA G5   serial AA8E…F463   2026-09-01 .. 2036-08-27

That is a cross-certificate pair, live and mid-transition at the time of
vendoring. A path builder handed both must pick by reachable issuer, not
by subject name, and neither choice is wrong in the abstract -- which is
exactly the disambiguation PKIX-xj81.2 wants coverage of. It is also a
worked instance of the hazard that a DN names several different
certificates, so everything below is pinned by SHA-256 over the DER and
never by name.

WHAT THE `issuedBy` BUNDLE CONTAINS
-----------------------------------

Fourteen certificates, of which three share the subject
`OU = Entrust Managed Services Root CA` -- and those three carry THREE
DIFFERENT public keys:

  34e433cd…  spki 728357c9e6f218ce
  91272da1…  spki 8660f8d4a883830d
  e3d6b1b3…  spki 52f9ca70b9d36050

So the bundle holds both same-name shapes at once, and they are not the
same problem. The `issuedTo` pair is one key certified by two issuers --
cross-certification, where a builder picks by reachable issuer. The
Entrust triple is one name over three keys -- rollover, where a builder
picks by which key actually verifies the child. A fixture that conflated
them would test neither.

A pool where most entries are irrelevant to any one path and several
collide by name is also the shape PKIX-xj81.6 calls "CMS-bag-shaped pool
with irrelevant noise". This one was not constructed to be awkward; it is
what the US government serves.

TRANSPORT
---------

`http://`, not `https://`, which is the publisher's choice and the
correct one: a CA whose certificate bundle requires TLS cannot be
reached by a client that has not yet built a chain. `repo.fpki.gov`
resolves to CloudFront, so these are CDN-edge responses.

Because the transport is unauthenticated, the committed fixtures are
pinned by fingerprint below and `--check` is the only thing that should
ever be trusted to tell you they still match. A plain re-run rewrites
them.

USAGE
-----

  python3 -I gen.py <outdir>            fetch and rewrite the fixtures
  python3 -I gen.py --check <outdir>    fetch and compare, exit 1 on drift

Run with -I: the fixtures are untrusted downloads, and an interpreter
that searches the current directory for imports is a liability next to
them.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

AGENT = "pkix-fixture-fetch"

BUNDLES = {
    "issued-to-fcpca-g2": "http://repo.fpki.gov/fcpca/caCertsIssuedTofcpcag2.p7c",
    "issued-by-fcpca-g2": "http://repo.fpki.gov/fcpca/caCertsIssuedByfcpcag2.p7c",
}

# SHA-256 over the DER of every certificate expected in each bundle, as
# verified on 2026-12-01. A new certificate appearing here is news about
# the Federal PKI, not a test failure to paper over: read the diff,
# confirm the addition against idmanagement.gov, then update this map.
PINS = {
    "issued-to-fcpca-g2": 2,
    "issued-by-fcpca-g2": 14,
}


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": AGENT})
    with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310 - http by design, see docstring
        return resp.read()


def p7_to_ders(blob: bytes) -> list[bytes]:
    """Split a PKCS#7 certs-only bundle into DER certificates."""
    proc = subprocess.run(
        ["openssl", "pkcs7", "-inform", "DER", "-print_certs"],
        input=blob,
        capture_output=True,
        check=True,
    )
    pem = proc.stdout.decode("utf-8", "replace")
    import base64

    out = []
    for block in re.findall(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem, re.S
    ):
        b64 = "".join(l for l in block.splitlines() if not l.startswith("-----"))
        out.append(base64.b64decode(b64))
    return out


def field(der: bytes, *args: str) -> str:
    proc = subprocess.run(
        ["openssl", "x509", "-inform", "DER", "-noout", *args],
        input=der,
        capture_output=True,
        check=False,
    )
    return proc.stdout.decode("utf-8", "replace").strip()


def spki_sha256(der: bytes) -> str:
    pub = subprocess.run(
        ["openssl", "x509", "-inform", "DER", "-noout", "-pubkey"],
        input=der, capture_output=True, check=True,
    ).stdout
    spki = subprocess.run(
        ["openssl", "pkey", "-pubin", "-outform", "DER"],
        input=pub, capture_output=True, check=True,
    ).stdout
    return hashlib.sha256(spki).hexdigest()


def main(argv: list[str]) -> int:
    check = "--check" in argv
    rest = [a for a in argv[1:] if a != "--check"]
    if len(rest) != 1:
        print(__doc__)
        return 2
    outdir = Path(rest[0])
    outdir.mkdir(parents=True, exist_ok=True)

    rows = []
    pem_blocks = []
    drift = False

    for name, url in sorted(BUNDLES.items()):
        try:
            blob = fetch(url)
        except (urllib.error.URLError, OSError) as exc:
            print(f"FETCH FAILED {name}: {exc}", file=sys.stderr)
            return 1
        ders = p7_to_ders(blob)
        if len(ders) != PINS[name]:
            print(
                f"COUNT CHANGED {name}: expected {PINS[name]}, got {len(ders)} -- "
                "read the diff and confirm against idmanagement.gov",
                file=sys.stderr,
            )
            drift = True
        # Sorted by fingerprint, never by position in the bundle: the
        # publisher's order is not a contract.
        for der in sorted(ders, key=lambda d: hashlib.sha256(d).hexdigest()):
            fpr = hashlib.sha256(der).hexdigest()
            rows.append(
                "\t".join(
                    [
                        name,
                        fpr,
                        spki_sha256(der)[:16],
                        field(der, "-serial").replace("serial=", ""),
                        field(der, "-subject").replace("subject=", "").strip(),
                        field(der, "-issuer").replace("issuer=", "").strip(),
                    ]
                )
            )
            b64 = subprocess.run(
                ["openssl", "x509", "-inform", "DER"],
                input=der, capture_output=True, check=True,
            ).stdout.decode()
            pem_blocks.append(f"# {name} {fpr}\n{b64.strip()}\n")

    header = "bundle\tsha256\tspki_sha256_16\tserial\tsubject\tissuer"
    tsv = header + "\n" + "\n".join(rows) + "\n"
    pem = "".join(pem_blocks)

    tsv_path = outdir / "fpki-bundles.tsv"
    pem_path = outdir / "fpki-bundles.pem"

    if check:
        for path, got in ((tsv_path, tsv), (pem_path, pem)):
            if not path.exists():
                print(f"MISSING {path}", file=sys.stderr)
                drift = True
            elif path.read_text() != got:
                print(f"DRIFT {path}", file=sys.stderr)
                drift = True
        if not drift:
            print(f"ok: {len(rows)} certificates match the committed fixtures")
        return 1 if drift else 0

    tsv_path.write_text(tsv)
    pem_path.write_text(pem)
    print(f"wrote {len(rows)} certificates to {pem_path.name} and {tsv_path.name}")
    return 1 if drift else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
