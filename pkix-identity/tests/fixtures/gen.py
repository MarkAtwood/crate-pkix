#!/usr/bin/env python3
"""
Generate DER fixtures for pkix-identity verify_dns_name integration tests.

Each fixture is a self-signed leaf certificate with a Subject Alternative
Name extension containing a curated set of identities. The tests do not
validate any chain — `pkix-identity` is a pure-function library over a
single `Certificate` — so self-signed certs are sufficient.

Validity 2000-01-01 to 2050-01-01; key material is Ed25519 so the
fixtures can be regenerated quickly. The signature is not exercised by
the consumer tests.

Oracle: pyca/cryptography 48.0.0. The Rust verifier under test never
participates in fixture creation, so the test corpus is independent of
the code being verified.

Run from this directory:

    /home/mark/PROJECT/PKIX/pkix-difftest/python/.venv/bin/python3 gen.py

(or any other Python environment with cryptography installed).
"""

import datetime
import hashlib
from pathlib import Path
from cryptography import x509
from cryptography.x509.oid import NameOID, ObjectIdentifier
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519
import ipaddress

# RFC 8398 §3 id-on-SmtpUTF8Mailbox
OID_SMTP_UTF8_MAILBOX = ObjectIdentifier("1.3.6.1.5.5.7.8.9")


def utf8_string_der(s: str) -> bytes:
    """DER-encode a UTF8String (tag 0x0c)."""
    data = s.encode("utf-8")
    if len(data) < 128:
        return bytes([0x0C, len(data)]) + data
    if len(data) < 256:
        return bytes([0x0C, 0x81, len(data)]) + data
    raise NotImplementedError("UTF8String longer than 255 bytes not supported in fixtures")

OUT = Path(__file__).parent
NOT_BEFORE = datetime.datetime(2000, 1, 1, tzinfo=datetime.timezone.utc)
NOT_AFTER = datetime.datetime(2050, 1, 1, tzinfo=datetime.timezone.utc)


def build_leaf(sans, *, common_name="leaf", omit_san=False, dn_email=None):
    """Build a self-signed leaf.

    `common_name=None` produces a subject with no commonName attribute at
    all, which RFC 7672 §3.2.3 matching needs: a certificate presenting no
    DNS-ID *and* no CN presents no identity, and must be distinguishable
    from one whose CN simply fails to match.
    """
    # Keyed on what the fixture IS, so re-running this script rewrites
    # nothing. It used to call ec.generate_private_key per fixture and
    # x509.random_serial_number below, which meant every run produced 22
    # new files and any real change arrived buried in 22 spurious ones.
    #
    # Ed25519 rather than a derived P-256 scalar because RFC 8032 §5.1.6
    # derives the per-signature nonce by hashing the key and message,
    # with no randomness anywhere -- a fixed ECDSA key still signs
    # differently on every run. Nothing here verifies a signature:
    # pkix-identity matches names, and `find_san` does not check one, so
    # the algorithm is free to be chosen for reproducibility.
    #
    # Derived from the arguments rather than a counter so the output does
    # not depend on the order of the `fixtures` dict below.
    label = f"{sans!r}|{common_name!r}|{omit_san!r}|{dn_email!r}"
    seed = hashlib.sha256(b"pkix-identity fixture v1 " + label.encode()).digest()
    key = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
    serial = int.from_bytes(seed[:8], "big") | 1
    if common_name is None:
        attrs = [x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Org")]
    else:
        attrs = [x509.NameAttribute(NameOID.COMMON_NAME, common_name)]
    # `dn_email` puts a legacy PKCS#9 emailAddress in the subject DN. Used
    # only to prove it is NOT consulted: see the note on the fixture below.
    if dn_email is not None:
        attrs.append(x509.NameAttribute(NameOID.EMAIL_ADDRESS, dn_email))
    subject = x509.Name(attrs)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    )
    if not omit_san:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(sans),
            critical=False,
        )
    # Ed25519 takes no hash argument; RFC 8032 fixes SHA-512 internally.
    return builder.sign(key, None)


fixtures = {
    # ----- DNS / IP SAN fixtures (PKIX-fmtv.11.1) -----
    # Exact DNS name only.
    # NOTE: san-duplicate-ext.der is NOT generated here. pyca/cryptography
    # refuses to emit two instances of one extension, which is correct of
    # it and unhelpful for a fixture whose whole point is a certificate no
    # conforming builder would produce. It was derived from
    # san-exact-dns.der by appending a copy of the SubjectAltName
    # extension and recomputing the four enclosing DER lengths; openssl
    # reports two SAN extensions on the result.
    #
    # THAT DERIVATION NO LONGER REPRODUCES, and the file is now
    # independent of its parent. It was cut from the san-exact-dns.der
    # of the era when this script generated a fresh P-256 key per run;
    # the switch to content-derived Ed25519 keys changed every generated
    # fixture's bytes, so re-running the surgery on today's
    # san-exact-dns.der produces a different certificate. The committed
    # file is the one the tests use and is left alone.
    #
    # Nothing depends on the two sharing a subject or a key: its
    # signature was already invalid by construction, `find_san` does not
    # verify one, and the certificate is rejected before any identity
    # comparison. Checked after the key change -- it still carries two
    # SAN extensions and the suite still passes. Its signature is therefore
    # invalid, which does not matter — find_san does not verify
    # signatures, and the certificate is rejected before any identity
    # comparison happens.
    "san-exact-dns.der": build_leaf([x509.DNSName("www.example.com")]),
    # Single-label leftmost wildcard.
    "san-wildcard-dns.der": build_leaf([x509.DNSName("*.example.com")]),
    # Multiple DNS entries.
    "san-multi-dns.der": build_leaf([
        x509.DNSName("www.example.com"),
        x509.DNSName("api.example.com"),
        x509.DNSName("*.cdn.example.com"),
    ]),
    # IPv4 SAN.
    "san-ipv4.der": build_leaf([x509.IPAddress(ipaddress.IPv4Address("192.0.2.5"))]),
    # IPv6 SAN.
    "san-ipv6.der": build_leaf([x509.IPAddress(ipaddress.IPv6Address("2001:db8::1"))]),
    # Mixed DNS + IPv4.
    "san-mixed.der": build_leaf([
        x509.DNSName("host.example.com"),
        x509.IPAddress(ipaddress.IPv4Address("203.0.113.10")),
    ]),
    # IDN: A-label SAN entry (real-world CAs only put A-labels in SANs).
    "san-idn-alabel.der": build_leaf([x509.DNSName("xn--bcher-kva.example")]),
    # Mixed-case SAN: matching must be case-insensitive.
    "san-mixed-case.der": build_leaf([x509.DNSName("Host.Example.COM")]),
    # No SAN extension at all.
    "san-missing.der": build_leaf([], omit_san=True),
    # CN-only cert (no SAN). Identity in CN should NOT be honored.
    "cn-only.der": build_leaf([], omit_san=True),

    # ----- RFC 7672 §3.2.3 CN-ID fixtures (SMTP DANE, PKIX-rgc6) -----
    # No SAN, CN holds a hostname. The CN-ID rule applies.
    "cn-hostname.der": build_leaf([], omit_san=True, common_name="mx.example.com"),
    # No SAN, CN holds a leftmost wildcard. RFC 7672 §3.2.3: "Wildcards are
    # valid in either DNS-IDs or the CN-ID when applicable."
    "cn-wildcard.der": build_leaf([], omit_san=True, common_name="*.example.com"),
    # SAN carries a DNS-ID *and* the CN names a different host. RFC 7672
    # §3.2.3: when a DNS-ID is present, "only the DNS-IDs are matched" — so
    # the CN must be ignored even though it would otherwise match.
    "san-dns-plus-cn.der": build_leaf(
        [x509.DNSName("www.example.com")], common_name="mx.example.com"
    ),
    # SAN present but carries no DNS-ID (IP only), CN holds a hostname. The
    # CN-ID rule turns on the absence of a DNS-ID, not the absence of a SAN.
    "san-ip-plus-cn.der": build_leaf(
        [x509.IPAddress(ipaddress.IPv4Address("192.0.2.9"))],
        common_name="mx.example.com",
    ),
    # Neither a SAN nor a CN: no presented identity at all.
    "no-san-no-cn.der": build_leaf([], omit_san=True, common_name=None),
    # A legacy PKCS#9 emailAddress in the subject DN, and no SAN at all.
    #
    # Exists to pin a negative: `verify_mailbox` must NOT fall back to the
    # DN. RFC 5280 §4.2.1.10 applies rfc822Name name constraints "only to
    # the corresponding name type in subjectAltName", so a DN-email
    # fallback would be unconstrainable the same way the CN fallback is for
    # dNSName -- which is the bug PKIX-skxt fixed in the SMTP DANE path.
    # This crate already has a CN fallback for DNS names, so the precedent
    # for adding the mail equivalent is right here; this fixture is what
    # would catch it.
    "dn-email-no-san.der": build_leaf(
        [], omit_san=True, common_name="Alice", dn_email="alice@example.com"
    ),

    # ----- Mailbox SAN fixtures (PKIX-fmtv.12.1) -----
    # Plain rfc822Name.
    "san-rfc822.der": build_leaf([x509.RFC822Name("alice@example.com")]),
    # rfc822Name with mixed-case domain (must still match lowercase target).
    "san-rfc822-mixedcase.der": build_leaf([x509.RFC822Name("alice@Example.COM")]),
    # otherName SmtpUTF8Mailbox with internationalized local-part.
    "san-smtputf8.der": build_leaf([
        x509.OtherName(
            OID_SMTP_UTF8_MAILBOX,
            utf8_string_der("用户@example.com"),
        )
    ]),
    # otherName SmtpUTF8Mailbox with U-label domain (RFC 8398 §3 form).
    "san-smtputf8-u-label-domain.der": build_leaf([
        x509.OtherName(
            OID_SMTP_UTF8_MAILBOX,
            utf8_string_der("user@bücher.example"),
        )
    ]),
    # Mixed: rfc822Name AND otherName SmtpUTF8Mailbox.
    "san-mailbox-mixed.der": build_leaf([
        x509.RFC822Name("alice@example.com"),
        x509.OtherName(
            OID_SMTP_UTF8_MAILBOX,
            utf8_string_der("用户@example.com"),
        ),
    ]),
}

for name, cert in fixtures.items():
    path = OUT / name
    path.write_bytes(cert.public_bytes(__import__("cryptography").hazmat.primitives.serialization.Encoding.DER))
    print(f"wrote {path.relative_to(OUT.parent.parent)}")
