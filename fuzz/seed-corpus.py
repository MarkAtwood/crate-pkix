#!/usr/bin/env python3
"""Seed the fuzz corpora from the corpora this workspace already vendors.

`fuzz/corpus/` is gitignored, so this reconstructs it. Run from the
repository root or from `fuzz/`; it finds the root either way.

A raw fuzzer spends its whole budget failing the outer SEQUENCE, so
every target starts from real DER. Four of the five are copies. The
fifth, `names_match`, takes a pair of names in one buffer and so has to
be built: one knob byte, then a certificate's issuer DER, then its
subject DER, with the knob chosen so `split_two` divides exactly on the
boundary between them.
"""

from __future__ import annotations

import glob
import pathlib
import shutil
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
CORPUS = HERE / "corpus"

COPIED = {
    "cert_parse": ["pkix-path/tests/pkits/certs/*.crt"],
    "crl_parse": [
        "pkix-path/tests/pkits/crls/*.crl",
        "pkix-revocation/tests/fixtures/crl-*.der",
    ],
    "ocsp_parse": ["pkix-revocation/tests/fixtures/ocsp-*.der"],
    "ac_parse": [
        "pkix-ac/tests/fixtures/ac-*.der",
        "pkix-ac/tests/fixtures/aa-*.der",
    ],
}

LIMIT = 400


def seed_copies(target: str, patterns: list[str]) -> int:
    out = CORPUS / target
    out.mkdir(parents=True, exist_ok=True)
    n = 0
    for pattern in patterns:
        for name in sorted(glob.glob(str(ROOT / pattern))):
            if n >= LIMIT:
                break
            src = pathlib.Path(name)
            if src.is_file() and src.stat().st_size > 0:
                shutil.copyfile(src, out / f"{n:04d}-{src.name}")
                n += 1
    return n


def seed_chains() -> int:
    """Concatenated end-entity + CA pairs for `cert_parse`.

    The target reads its input as a concatenation of certificates, and
    a one-certificate chain cannot reach `check_inputs`' pairwise
    duplicate scan. Seeding the two-certificate shape means that code
    is exercised from the first iteration rather than only once the
    mutator happens to append one certificate to another.
    """
    certs = ROOT / "pkix-path/tests/pkits/certs"
    out = CORPUS / "cert_parse"
    out.mkdir(parents=True, exist_ok=True)
    pairs = [
        ("ValidCertificatePathTest1EE.crt", "GoodCACert.crt"),
        ("InvalidNameChainingTest1EE.crt", "GoodCACert.crt"),
        ("ValidCertificatePathTest1EE.crt", "TrustAnchorRootCertificate.crt"),
        # A chain holding the same certificate twice: the duplicate scan
        # is the point, so give it a duplicate.
        ("GoodCACert.crt", "GoodCACert.crt"),
    ]
    made = 0
    for leaf, issuer in pairs:
        a, b = certs / leaf, certs / issuer
        if not (a.is_file() and b.is_file()):
            continue
        (out / f"chain-{made:02d}-{a.stem}-{b.stem}").write_bytes(
            a.read_bytes() + b.read_bytes()
        )
        made += 1
    return made


def seed_name_pairs() -> tuple[int, int]:
    """Build knob+issuer+subject buffers. Needs `cryptography`."""
    try:
        from cryptography import x509
    except ImportError:
        return (-1, -1)

    out = CORPUS / "names_match"
    out.mkdir(parents=True, exist_ok=True)
    made = exact = 0
    for name in sorted(glob.glob(str(ROOT / "pkix-path/tests/pkits/certs/*.crt")))[:300]:
        src = pathlib.Path(name)
        try:
            cert = x509.load_der_x509_certificate(src.read_bytes())
        except Exception:
            continue
        issuer = cert.issuer.public_bytes()
        subject = cert.subject.public_bytes()
        total = len(issuer) + len(subject)
        if total == 0:
            continue
        # split_two computes at = (knob * total) // 256; solve at == len(issuer).
        knob = -(-256 * len(issuer) // total)
        if knob > 255:
            continue
        if (knob * total) // 256 == len(issuer):
            exact += 1
        (out / f"{made:04d}-{src.stem}.pair").write_bytes(
            bytes([knob]) + issuer + subject
        )
        made += 1
    return (made, exact)


def main() -> int:
    for target, patterns in COPIED.items():
        print(f"  {target:12} {seed_copies(target, patterns):4} seeds")

    print(f"  {'cert_parse':12} {seed_chains():4} concatenated chains")

    made, exact = seed_name_pairs()
    if made < 0:
        print(
            "  names_match     no seeds: install `cryptography` to build the "
            "name pairs, or fuzz it from an empty corpus",
            file=sys.stderr,
        )
        return 0
    print(f"  {'names_match':12} {made:4} seeds, {exact} splitting exactly")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
