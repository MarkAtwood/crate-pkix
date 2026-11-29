#!/usr/bin/env python3
"""Generate leaf-p256-365d-cn-matches-san.der.

A TLS server leaf that satisfies the *whole* CA/B Forum TLS BR bundle in
`pkix_lint_cabf::cabf_tls_br`, including BR 7.1.4.3: its `commonName` is
a character-for-character copy of its one `dNSName` SAN.

Why this exists as its own fixture rather than as an edit to gen.py.
Until PKIX-9kag the bundle had no CN rule, so every leaf in this
directory was written with a descriptive `commonName` naming the fixture
(`CN=PKIX-policy-checks-leaf-p256-365d-san-eku` beside
`DNS:test.example.com`). That is a genuine BR 7.1.4.3 violation, which
`cabf.br.tls.cn.matches_san` now reports -- correctly, and it means no
pre-existing fixture here can serve as the bundle's happy path any more.
Regenerating gen.py's output to fix the CNs would re-key and re-serial
every fixture in the directory, and tests across four crates pin their
contents; a new file is the smaller change. This directory already
carries three generators for the same reason.

Run from the workspace root:

    python3 pkix-path/tests/fixtures/policy-checks/gen-cn-matches-san-fixture.py

Oracle: openssl x509 -in leaf-p256-365d-cn-matches-san.der -inform DER \
    -noout -text  ->  Subject CN equals the single dNSName SAN, SAN not
    marked critical, CA:FALSE, serverAuth EKU, 2026-01-01 + 365 days.
"""

import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

OUT = Path(__file__).parent

#: The one name, used as both the commonName and the dNSName SAN. That
#: identity is the entire point of the fixture.
NAME = "test.example.com"

#: 2026-01-01, matching gen.py, and before the SC-081 200-day phase, so
#: 365 days is inside the 398-day cap `cabf.br.tls.validity.max` applies.
NOT_BEFORE = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
NOT_AFTER = NOT_BEFORE + datetime.timedelta(days=365)


def main() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, NAME)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        # Non-critical, because the subject is not empty: BR 7.1.2.7.12.
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(NAME)]), critical=False
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    path = OUT / "leaf-p256-365d-cn-matches-san.der"
    path.write_bytes(cert.public_bytes(serialization.Encoding.DER))
    print(f"wrote {path.name}")


if __name__ == "__main__":
    main()
