#!/usr/bin/env python3
"""Build a Precertificate Signing Certificate, for the error it should cause.

WHAT THIS IS FOR

RFC 6962 §3.1 lets a CA delegate precertificate signing to a
special-purpose certificate carrying `CA:true` and the extended key
usage 1.3.6.1.4.1.11129.2.4.4. That delegate signs submissions only;
the CA itself signs the end-entity certificate. So an embedded SCT's
`issuer_key_hash` commits to the CA's key and never the delegate's.

Hand the delegate to a verifier as the issuer and the reconstruction is
wrong, so the signature does not match -- and before this fixture
existed, the verifier said `InvalidSignature`. That is a lie worth
hours: the signature is intact, and it is the input that is wrong. This
certificate is what distinguishes a verifier that says so from one that
blames the crypto.

WHY IT NEED NOT BE CRYPTOGRAPHICALLY REAL

The check runs before any signature work, on the EKU alone. Nothing
signs with this key and nothing verifies against it, so the only field
under test is the extendedKeyUsage extension. Making it a real
delegate of a real CA would add moving parts the test does not read.

DETERMINISTIC

Ed25519 from a fixed seed, with the serial and both validity bounds
pinned. RFC 8032 §5.1.6 derives the per-signature nonce by hashing the
key and message, with no randomness, so the certificate is a pure
function of this file -- unlike ECDSA, which draws a fresh nonce per
signature and would make every run a diff.
"""

import datetime
import pathlib

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import NameOID, ObjectIdentifier

OUT = pathlib.Path(__file__).resolve().parent
KEY_SEED = bytes(range(32, 64))
VALID_FROM = datetime.datetime(2024, 1, 1, tzinfo=datetime.timezone.utc)
VALID_TO = datetime.datetime(2034, 1, 1, tzinfo=datetime.timezone.utc)

# RFC 6962 §3.1.
OID_PRECERT_SIGNING = ObjectIdentifier("1.3.6.1.4.1.11129.2.4.4")


def main() -> None:
    key = ed25519.Ed25519PrivateKey.from_private_bytes(KEY_SEED)
    name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "pkix-ct precert signing delegate")]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(0x0C7_5161)
        .not_valid_before(VALID_FROM)
        .not_valid_after(VALID_TO)
        # §3.1 requires CA:true on the delegate.
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        # The field actually under test.
        .add_extension(
            x509.ExtendedKeyUsage([OID_PRECERT_SIGNING]),
            critical=False,
        )
        # Ed25519 takes no hash argument; RFC 8032 fixes SHA-512 internally.
        .sign(key, None)
    )
    path = OUT / "precert-signing-cert.der"
    path.write_bytes(cert.public_bytes(serialization.Encoding.DER))
    print(f"wrote {path.relative_to(OUT.parent.parent.parent)}")


if __name__ == "__main__":
    main()
