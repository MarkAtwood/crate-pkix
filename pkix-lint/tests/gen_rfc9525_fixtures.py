#!/usr/bin/env python3
"""Generate RFC 9525 scoped-identity leaf fixtures.

Oracle: pyca/cryptography (external to the Rust code under test).
Run once; output is committed as binary fixtures.

These exist because the lint they test used to get them wrong. RFC 9525
section 4.1 rule 2 makes a DNS-ID a SHOULD and says why:

  This is not mandatory because it is legitimate for a certificate to
  include only an SRV-ID or URI-ID so as to scope its use to a
  particular application type.

The retired `rfc6125.cert.san.dns_or_ip` lint reported Error on exactly
those certificates. Nothing in the fixture tree had one, which is part of
why the over-claim survived: every leaf on hand carried a dNSName, so the
false positive had nothing to fire on.

  leaf-srv-id-only.der   subjectAltName = otherName id-on-dnsSRV
                         (1.3.6.1.5.5.7.8.7) "_xmpp-server.example.com".
                         The XMPP shape RFC 9525 section 4.1 rule 3 names.
                         Conforming. identifier_required must Pass;
                         dns_id_baseline must Warn.

  leaf-uri-id-only.der   subjectAltName = uniformResourceIdentifier
                         "sip:example.com". The SIP shape rule 4 names.
                         Conforming, same two verdicts.

  leaf-ip-id-only.der    subjectAltName = iPAddress 192.0.2.1. An IP-ID
                         is an identifier (rule 1 satisfied) but is not a
                         DNS-ID, and section 7.4 treats it as its own
                         case. Pass then Warn.

  leaf-registered-id-only.der
                         subjectAltName = registeredID 1.3.6.1.4.1.99999.
                         A GeneralName that is not one of RFC 9525's four
                         identifier types -- section 4.1 rule 6's
                         "other application-specific identifiers", which
                         the document puts out of scope. The SAN is
                         present and non-empty, so this is the fixture
                         that distinguishes "has no identifier" from "has
                         no SAN". identifier_required must Error.

The SRVName value is a plain IA5String per RFC 4985 section 2, wrapped by
cryptography's OtherName as a pre-encoded DER value.

See tests/rfc9525.rs. Written under PKIX-vmur.
"""

import datetime
import pathlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

OUT = pathlib.Path(__file__).resolve().parent / "fixtures"
SRV_NAME_OID = x509.ObjectIdentifier("1.3.6.1.5.5.7.8.7")

# IA5String, tag 0x16, for "_xmpp-server.example.com".
_SRV_VALUE = b"_xmpp-server.example.com"
SRV_DER = bytes([0x16, len(_SRV_VALUE)]) + _SRV_VALUE

NOT_BEFORE = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
NOT_AFTER = datetime.datetime(2027, 1, 1, tzinfo=datetime.timezone.utc)


def leaf(filename: str, san: x509.SubjectAlternativeName) -> None:
    """Write a self-signed P-256 leaf whose only interesting part is its SAN.

    Self-signed so the fixture needs no issuer and no chain: these feed
    `check_cert`, which looks at one certificate's extensions and nothing
    else.
    """
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "rfc9525 scoped identity fixture")]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(san, critical=False)
        .sign(key, hashes.SHA256())
    )
    path = OUT / filename
    path.write_bytes(cert.public_bytes(serialization.Encoding.DER))
    print(f"wrote {path}")


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    leaf(
        "leaf-srv-id-only.der",
        x509.SubjectAlternativeName([x509.OtherName(SRV_NAME_OID, SRV_DER)]),
    )
    leaf(
        "leaf-uri-id-only.der",
        x509.SubjectAlternativeName([x509.UniformResourceIdentifier("sip:example.com")]),
    )
    leaf(
        "leaf-ip-id-only.der",
        x509.SubjectAlternativeName(
            [x509.IPAddress(__import__("ipaddress").ip_address("192.0.2.1"))]
        ),
    )
    leaf(
        "leaf-registered-id-only.der",
        x509.SubjectAlternativeName(
            [x509.RegisteredID(x509.ObjectIdentifier("1.3.6.1.4.1.99999"))]
        ),
    )


if __name__ == "__main__":
    main()
