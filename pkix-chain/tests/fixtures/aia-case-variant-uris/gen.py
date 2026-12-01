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

DETERMINISTIC, UNLIKE ITS NEIGHBOURS, AND NOT BY ACCIDENT

pkix-chain/tests/fixtures/gen.py calls ec.generate_private_key six times
and write_der overwrites unconditionally, so running it rewrites every
fixture with fresh keys. This script pins the key, the serial and both
validity bounds so that re-running it leaves an empty diff.

A fixed key is NOT sufficient for that, which cost one wrong claim in a
commit message before it was noticed. ECDSA draws a random nonce per
signature, so an earlier version of this script -- deriving a P-256 key
from a fixed scalar -- produced a byte-identical tbsCertificate and a
different signature on every run.

Ed25519 is used instead because RFC 8032 §5.1.6 derives the per-signature
nonce from the private key and the message by hashing, with no randomness
anywhere, so the whole certificate is a pure function of this file. The
signature is never verified by the tests that consume these fixtures --
the leaf names an issuer nothing supplies -- so the algorithm is free to
be chosen for reproducibility alone.
"""

import pathlib
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import NameOID
import datetime

OUT = pathlib.Path(__file__).resolve().parent

# A fixed 32-byte Ed25519 seed. Arbitrary, public, and the only source of
# key material here.
KEY_SEED = bytes(range(32))
VALID_FROM = datetime.datetime(2024, 1, 1, tzinfo=datetime.timezone.utc)
VALID_TO = datetime.datetime(2034, 1, 1, tzinfo=datetime.timezone.utc)

# One resource, two RFC 3986 §6.2.2.1-equivalent spellings. The path case
# is identical in both; only scheme and host differ.
URIS = [
    "http://ca.example/Issuer.p7c",
    "HTTP://CA.EXAMPLE/Issuer.p7c",
]

# A second leaf, for the interaction between folding and the per-cert cap.
#
# `max_uris_per_cert` documents itself as the number of URIs FOLLOWED. It
# used to be imposed as `.take(n)` on the URI iterator, which counts URIs
# EXAMINED instead, so a spelling skipped as a duplicate still spent a
# slot. With the default cap of 2 this list followed only the first entry:
# the second took the remaining slot and was then discarded, and the third
# was never looked at.
CAP_URIS = [
    "http://ca.example/First.p7c",
    "HTTP://CA.EXAMPLE/First.p7c",
    "http://ca.example/Second.p7c",
]


def build(key, *, subject, issuer, serial, dns, uris):
    """One leaf carrying `uris` as its caIssuers AIA, in list order.

    Self-signed over a mismatched issuer DN: the signature is never
    checked by the tests that use these, and signing with the subject key
    keeps this script free of any other private key.
    """
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(VALID_FROM)
        .not_valid_after(VALID_TO)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(dns)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.AuthorityInformationAccess(
                [
                    x509.AccessDescription(
                        access_method=x509.AuthorityInformationAccessOID.CA_ISSUERS,
                        access_location=x509.UniformResourceIdentifier(u),
                    )
                    for u in uris
                ]
            ),
            critical=False,
        )
        # Ed25519 takes no hash argument: RFC 8032 fixes SHA-512 internally.
        .sign(key, None)
    )


def main() -> None:
    key = ed25519.Ed25519PrivateKey.from_private_bytes(KEY_SEED)
    subject = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "pkix-chain case-variant AIA leaf")]
    )
    # An issuer nothing supplies, so the builder treats this as an orphan
    # and reaches for its caIssuers URIs.
    issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "pkix-chain absent issuer")]
    )
    cert = build(
        key,
        subject=subject,
        issuer=issuer,
        serial=0x0CA5_E7A1,
        dns="case-variant.example",
        uris=URIS,
    )
    path = OUT / "leaf-case-variant-aia.der"
    path.write_bytes(cert.public_bytes(serialization.Encoding.DER))
    print(f"wrote {path.relative_to(OUT.parent.parent.parent)}")

    cap_cert = build(
        key,
        subject=x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "pkix-chain cap-vs-dedup leaf")]
        ),
        issuer=issuer,
        serial=0x0CA5_E7A2,
        dns="cap-vs-dedup.example",
        uris=CAP_URIS,
    )
    cap_path = OUT / "leaf-dup-and-distinct-aia.der"
    cap_path.write_bytes(cap_cert.public_bytes(serialization.Encoding.DER))
    print(f"wrote {cap_path.relative_to(OUT.parent.parent.parent)}")


if __name__ == "__main__":
    main()
