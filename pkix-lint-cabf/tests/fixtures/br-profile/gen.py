#!/usr/bin/env python3
"""Fixtures for the CA/B Forum TLS BR profile lints added under PKIX-9kag.

Two halves, for two different jobs.

EXTRACTED, from the vendored x509-limbo corpus at
third_party/x509-limbo/limbo.json. These are the certificates whose
ground-truth disagreements PKIX-x2gx classified as belonging to a lint
layer and then measured as belonging to a lint that did not exist. They
are the reason the lints were written, so the negative paths are driven
by their real bytes rather than by a reconstruction of them: a
hand-built cert can accidentally be built to the lint's own idea of the
defect.

    cn-*                     the nine webpki::cn::* peers. One rule --
                             BR 7.1.4.3 -- and nine ways a spelling
                             drifts from the canonical one.
    aki-root-*               the five webpki::aki::root-with-aki-*
                             trust roots, which are BR 7.1.2.1.3's
                             field table violated one field at a time
                             and then all at once.
    san-critical-nonempty    webpki::san::san-critical-with-nonempty-subject
    rsa-2052-root            webpki::forbidden-rsa-not-divisible-by-8-in-root,
                             an RSA-2052 key: over the 2048-bit floor
                             and not a multiple of 8.

GENERATED. The corpus is a corpus of defects, so it has no positive
controls, and a lint that only ever sees the failing shape is a lint
whose Pass arm is untested. These are the shapes that must NOT fire:

    cn-matches-dnsname       CN == a dNSName SAN, byte for byte
    cn-matches-ipv4          CN == RFC 3986 dotted-decimal of an IP SAN
    cn-matches-ipv6          CN == RFC 5952 §4 text form of an IP SAN
    cn-absent                no CN at all; the rule's own precondition
    cn-two                   two CN attributes; "exactly one entry"
    aki-root-good            self-issued CA, AKI keyIdentifier == SKI
    aki-root-no-ski          self-issued CA with an AKI and no SKI, so
                             the required identity cannot hold
    aki-subordinate-aci      a CA that is NOT self-issued carrying the
                             forbidden authorityCertIssuer -- the lint
                             must stay silent, because BR 7.1.2.11.1
                             needs the issuer's certificate
    san-critical-empty-subject      empty subject, critical SAN
    san-noncritical-empty-subject   empty subject, non-critical SAN

Fixtures already in pkix-path/tests/fixtures/policy-checks are reused
rather than duplicated here: root-p256.der (self-issued CA, SKI, no
AKI), int-p256.der, leaf-p256-365d-no-san.der (a CN and no SAN),
leaf-rsa1024/2047/2048-365d-san-eku.der.

Run from the workspace root:

    python3 pkix-lint-cabf/tests/fixtures/br-profile/gen.py
"""

import datetime
import ipaddress
import json
import pathlib
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[3]
LIMBO = ROOT / "third_party" / "x509-limbo" / "limbo.json"

#: Extracted fixtures: output stem -> (limbo testcase id, which cert).
#: "peer" is the end-entity certificate; "trusted0" the first trusted
#: cert, which for all of these is the root the testcase is about.
EXTRACT = {
    "cn-case-mismatch": ("webpki::cn::case-mismatch", "peer"),
    "cn-not-in-san": ("webpki::cn::not-in-san", "peer"),
    "cn-punycode-not-in-san": ("webpki::cn::punycode-not-in-san", "peer"),
    "cn-utf8-vs-punycode": ("webpki::cn::utf8-vs-punycode-mismatch", "peer"),
    "cn-ipv4-hex": ("webpki::cn::ipv4-hex-mismatch", "peer"),
    "cn-ipv4-leading-zeros": ("webpki::cn::ipv4-leading-zeros-mismatch", "peer"),
    "cn-ipv6-uppercase": ("webpki::cn::ipv6-uppercase-mismatch", "peer"),
    "cn-ipv6-uncompressed": ("webpki::cn::ipv6-uncompressed-mismatch", "peer"),
    "cn-ipv6-non-rfc5952": ("webpki::cn::ipv6-non-rfc5952-mismatch", "peer"),
    "aki-root-all-fields": ("webpki::aki::root-with-aki-all-fields", "trusted0"),
    "aki-root-authoritycertissuer": (
        "webpki::aki::root-with-aki-authoritycertissuer",
        "trusted0",
    ),
    "aki-root-authoritycertserialnumber": (
        "webpki::aki::root-with-aki-authoritycertserialnumber",
        "trusted0",
    ),
    "aki-root-missing-keyidentifier": (
        "webpki::aki::root-with-aki-missing-keyidentifier",
        "trusted0",
    ),
    "aki-root-ski-mismatch": ("webpki::aki::root-with-aki-ski-mismatch", "trusted0"),
    "san-critical-nonempty-subject": (
        "webpki::san::san-critical-with-nonempty-subject",
        "peer",
    ),
    "rsa-2052-root": ("webpki::forbidden-rsa-not-divisible-by-8-in-root", "trusted0"),
}

NOT_BEFORE = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
NOT_AFTER = datetime.datetime(2027, 1, 1, tzinfo=datetime.timezone.utc)


def extract() -> None:
    cases = {tc["id"]: tc for tc in json.loads(LIMBO.read_text())["testcases"]}
    for stem, (tc_id, which) in EXTRACT.items():
        tc = cases.get(tc_id)
        if tc is None:
            sys.exit(f"limbo.json has no testcase {tc_id}")
        if which == "peer":
            pem = tc["peer_certificate"]
        else:
            index = int(which.removeprefix("trusted"))
            pem = tc["trusted_certs"][index]
        cert = x509.load_pem_x509_certificate(pem.encode())
        (HERE / f"{stem}.der").write_bytes(cert.public_bytes(serialization.Encoding.DER))
        print(f"  {stem}.der  <- {tc_id} [{which}]")


def key():
    return ec.generate_private_key(ec.SECP256R1())


def sign(builder, signer):
    return builder.sign(signer, hashes.SHA256())


def leaf(stem, subject_attrs, sans, *, san_critical=False):
    """A self-signed end-entity certificate: cA absent, SAN as given."""
    k = key()
    subject = x509.Name(subject_attrs)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "br-profile-issuer")]))
        .public_key(k.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    )
    if sans is not None:
        builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=san_critical)
    cert = sign(builder, k)
    (HERE / f"{stem}.der").write_bytes(cert.public_bytes(serialization.Encoding.DER))
    print(f"  {stem}.der  (generated)")


def ca(stem, *, self_issued, ski, aki):
    """A CA certificate, with the SKI and AKI shapes asked for.

    `aki` is None for no extension, or a dict with `key_identifier`
    (bytes or None), `authority_cert_issuer` (bool) and
    `authority_cert_serial_number` (bool).
    """
    k = key()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"br-profile-{stem}")])
    issuer = subject if self_issued else x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "br-profile-parent")]
    )
    key_id = x509.SubjectKeyIdentifier.from_public_key(k.public_key()).digest
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(k.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )
    if ski:
        builder = builder.add_extension(
            x509.SubjectKeyIdentifier(key_id), critical=False
        )
    if aki is not None:
        ki = aki["key_identifier"]
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier(
                key_identifier=key_id if ki == "own-ski" else ki,
                authority_cert_issuer=(
                    [x509.DirectoryName(issuer)] if aki["authority_cert_issuer"] else None
                ),
                authority_cert_serial_number=(
                    1234 if aki["authority_cert_serial_number"] else None
                ),
            ),
            critical=False,
        )
    cert = sign(builder, k)
    (HERE / f"{stem}.der").write_bytes(cert.public_bytes(serialization.Encoding.DER))
    print(f"  {stem}.der  (generated)")


def generate() -> None:
    cn = lambda v: x509.NameAttribute(NameOID.COMMON_NAME, v)

    leaf("cn-matches-dnsname", [cn("example.com")], [x509.DNSName("example.com")])
    leaf(
        "cn-matches-ipv4",
        [cn("192.168.1.1")],
        [x509.IPAddress(ipaddress.ip_address("192.168.1.1"))],
    )
    leaf(
        "cn-matches-ipv6",
        [cn("2001:db8::1")],
        [x509.IPAddress(ipaddress.ip_address("2001:db8::1"))],
    )
    leaf(
        "cn-absent",
        [x509.NameAttribute(NameOID.ORGANIZATION_NAME, "br-profile")],
        [x509.DNSName("example.com")],
    )
    leaf("cn-two", [cn("example.com"), cn("other.example.com")], [x509.DNSName("example.com")])
    leaf("san-critical-empty-subject", [], [x509.DNSName("example.com")], san_critical=True)
    leaf("san-noncritical-empty-subject", [], [x509.DNSName("example.com")])

    ca(
        "aki-root-good",
        self_issued=True,
        ski=True,
        aki={
            "key_identifier": "own-ski",
            "authority_cert_issuer": False,
            "authority_cert_serial_number": False,
        },
    )
    ca(
        "aki-root-no-ski",
        self_issued=True,
        ski=False,
        aki={
            "key_identifier": "own-ski",
            "authority_cert_issuer": False,
            "authority_cert_serial_number": False,
        },
    )
    ca(
        "aki-subordinate-aci",
        self_issued=False,
        ski=True,
        aki={
            "key_identifier": "own-ski",
            "authority_cert_issuer": True,
            "authority_cert_serial_number": True,
        },
    )


if __name__ == "__main__":
    print("extracting from x509-limbo:")
    extract()
    print("generating positive controls:")
    generate()
