#!/usr/bin/env python3
"""Build a leaf whose caIssuers AIA names one file under two spellings.

WHAT THIS IS FOR

`is_http_scheme` in pkix-chain/src/aia_extract.rs accepts `HTTP://` as
readily as `http://`, which RFC 3986 §6.2.2.1 requires of it: the scheme
and host are case-insensitive. The sans-io builder then remembered which
URIs it had already asked for in a `HashSet<String>` keyed on the raw
string, so these two

    http://ca.example/Issuer.p7c
    HTTP://CA.EXAMPLE/Issuer.p7c

arrived as two distinct entries and spent two of `max_total_fetches`
retrieving one file. This certificate is the input that distinguishes a
builder that folds the key from one that does not.

The path case is deliberately preserved as `Issuer.p7c` in both, because
the fix must NOT fold it -- RFC 3986 §6.2.2.1 leaves everything after
the authority case-sensitive, and a server is within its rights to serve
different bytes for `/issuer.p7c`.

WHY IT IS AN ORPHAN

The leaf names an issuer that no fixture supplies, which is what makes
the builder collect its caIssuers URIs at all. Nothing here needs to
validate: the test asserts on which URIs were requested, not on a built
chain.

DETERMINISTIC, UNLIKE ITS NEIGHBOURS

pkix-chain/tests/fixtures/gen.py calls ec.generate_private_key six times
and write_der overwrites unconditionally, so running it rewrites every
fixture with fresh keys. This script derives its key from a fixed scalar
and pins the serial and both validity bounds, so re-running it produces
the same bytes and the diff stays empty.
"""

import pathlib
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
import datetime

OUT = pathlib.Path(__file__).resolve().parent

# Any fixed scalar in [1, n-1] works; this one is arbitrary and public.
KEY_SCALAR = 0x5EC0_1CA5_E7EA_51AB_1D0F_0F1C_A5E5_0A1B_2C3D_4E5F_6071_8293_A4B5_C6D7_E8F9_0A1B
VALID_FROM = datetime.datetime(2024, 1, 1, tzinfo=datetime.timezone.utc)
VALID_TO = datetime.datetime(2034, 1, 1, tzinfo=datetime.timezone.utc)

# One resource, two RFC 3986 §6.2.2.1-equivalent spellings. The path case
# is identical in both; only scheme and host differ.
URIS = [
    "http://ca.example/Issuer.p7c",
    "HTTP://CA.EXAMPLE/Issuer.p7c",
]


def main() -> None:
    key = ec.derive_private_key(KEY_SCALAR, ec.SECP256R1())
    subject = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "pkix-chain case-variant AIA leaf")]
    )
    # An issuer nothing supplies, so the builder treats this as an orphan
    # and reaches for its caIssuers URIs.
    issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "pkix-chain absent issuer")]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(0x0CA5_E7A1)
        .not_valid_before(VALID_FROM)
        .not_valid_after(VALID_TO)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("case-variant.example")]),
            critical=False,
        )
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=True
        )
        .add_extension(
            x509.AuthorityInformationAccess(
                [
                    x509.AccessDescription(
                        access_method=x509.AuthorityInformationAccessOID.CA_ISSUERS,
                        access_location=x509.UniformResourceIdentifier(u),
                    )
                    for u in URIS
                ]
            ),
            critical=False,
        )
        # Self-signed over a mismatched issuer DN: the signature is never
        # checked here, and signing with the subject key keeps the script
        # free of any other private key.
        .sign(key, hashes.SHA256())
    )
    path = OUT / "leaf-case-variant-aia.der"
    path.write_bytes(cert.public_bytes(serialization.Encoding.DER))
    print(f"wrote {path.relative_to(OUT.parent.parent.parent)}")


if __name__ == "__main__":
    main()
