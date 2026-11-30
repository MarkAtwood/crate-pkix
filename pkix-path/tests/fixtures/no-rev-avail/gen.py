#!/usr/bin/env python3
"""
Chains exercising RFC 9608 section 3's four prohibitions on noRevAvail.

WHAT THE RULE IS
----------------
RFC 9608 (2024) lets a CA state that no revocation information will ever
be published for a certificate. Section 3 then forbids four things
alongside the extension and ends:

  "If any of the above are violated in a certificate, then the relying
  party MUST consider the certificate invalid."

That sentence is addressed to a relying party, not to an issuer, which is
why pkix-path enforces it and not only the lint layer.

WHY IT MATTERS HERE
-------------------
Section 4 skips RFC 5280 section 6.1.3 step (a)(3) -- "the certificate is
not revoked" -- for a noRevAvail certificate, and pkix-chain implements
that by dropping it from revocation_targets. So the certificate tells a
relying party not to check its revocation status and the relying party
complies.

Section 3 is the whole of what keeps that from being an escape hatch. A
conforming noRevAvail certificate names nowhere revocation information
could be published, so skipping costs nothing. One that names a CRL or an
OCSP responder asserts two incompatible things, and accepting it while
honouring section 4 would let anyone who can get the extension into a
certificate escape revocation permanently.

WHY THESE ARE SIGNED FIXTURES AND NOT EDITED CERTIFICATES
---------------------------------------------------------
The sibling lint tests build their cases with raw_cert::edit_cert, which
rewrites the TBSCertificate and so invalidates the signature. Lints do not
verify signatures, so that is free for them. validate_path does, and
correctly rejects an edited certificate with SignatureInvalid before any
extension check runs -- so an edited certificate cannot test this at all.

  root                  self-signed anchor
  int                   intermediate CA, no noRevAvail
  int-no-rev-avail      intermediate CA WITH noRevAvail -- section 3's
                        first and most serious prohibition: a CA whose
                        revocation status can never be published cannot
                        be withdrawn once issued
  leaf                  conforming: noRevAvail and nothing it forbids
  leaf-cdp              + cRLDistributionPoints
  leaf-freshest-crl     + freshestCRL
  leaf-aia-ocsp         + authorityInfoAccess with id-ad-ocsp
  leaf-aia-ca-issuers   + authorityInfoAccess with id-ad-caIssuers only;
                        section 3 forbids the accessMethod, NOT the
                        extension, so this one must VALIDATE
  leaf-aia-malformed    + authorityInfoAccess that does not decode; the
                        prohibition cannot be shown to hold, so
                        fail-closed
  leaf-critical         noRevAvail marked critical, which RFC 9608
                        section 2 forbids; refused by the older and more
                        general RFC 5280 section 6.1.3(a)(4) rule since
                        noRevAvail is not in pkix-path's handled-critical
                        set

Oracle: pyca/cryptography. Keys are generated per run and every artifact
is written together, so the set stays internally consistent; there are no
OCSP responses here, so nothing is unpinnable.
"""

import datetime
import pathlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID, ObjectIdentifier

HERE = pathlib.Path(__file__).resolve().parent
UTC = datetime.timezone.utc
NOT_BEFORE = datetime.datetime(2020, 1, 1, tzinfo=UTC)
NOT_AFTER = datetime.datetime(2040, 1, 1, tzinfo=UTC)

OID_NO_REV_AVAIL = ObjectIdentifier("2.5.29.56")
# RFC 9608 section 2: "syntax NULL (i.e. '0500'H is the DER encoding)".
NULL_DER = b"\x05\x00"

CA_KU = x509.KeyUsage(
    digital_signature=True,
    content_commitment=False,
    key_encipherment=False,
    data_encipherment=False,
    key_agreement=False,
    key_cert_sign=True,
    crl_sign=True,
    encipher_only=False,
    decipher_only=False,
)

root_key = ec.generate_private_key(ec.SECP256R1())
int_key = ec.generate_private_key(ec.SECP256R1())
leaf_key = ec.generate_private_key(ec.SECP256R1())


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


ROOT = name("no-rev-avail root")
INT = name("no-rev-avail int")


def write(stem, cert):
    path = HERE / f"{stem}.der"
    path.write_bytes(cert.public_bytes(serialization.Encoding.DER))
    print(f"{path.name}: {len(path.read_bytes())} bytes")


def no_rev_avail(critical=False):
    return x509.UnrecognizedExtension(OID_NO_REV_AVAIL, NULL_DER), critical


def base(subject, issuer, public_key, serial):
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(serial)
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
    )


# ----- anchor -----
root = (
    base(ROOT, ROOT, root_key.public_key(), 1)
    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    .add_extension(CA_KU, critical=True)
    .sign(root_key, hashes.SHA256())
)
write("root", root)


# ----- intermediates -----
def build_int(*, stem, serial, with_no_rev_avail):
    b = (
        base(INT, ROOT, int_key.public_key(), serial)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(CA_KU, critical=True)
    )
    if with_no_rev_avail:
        ext, crit = no_rev_avail()
        b = b.add_extension(ext, critical=crit)
    write(stem, b.sign(root_key, hashes.SHA256()))


build_int(stem="int", serial=2, with_no_rev_avail=False)
build_int(stem="int-no-rev-avail", serial=3, with_no_rev_avail=True)


# ----- leaves -----
LEAF_KU = x509.KeyUsage(
    digital_signature=True,
    content_commitment=False,
    key_encipherment=False,
    data_encipherment=False,
    key_agreement=False,
    key_cert_sign=False,
    crl_sign=False,
    encipher_only=False,
    decipher_only=False,
)


def build_leaf(*, stem, serial, extra=None, critical_nra=False):
    b = (
        base(name(f"no-rev-avail {stem}"), INT, leaf_key.public_key(), serial)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(LEAF_KU, critical=True)
    )
    ext, _ = no_rev_avail()
    b = b.add_extension(ext, critical=critical_nra)
    for e, crit in extra or []:
        b = b.add_extension(e, critical=crit)
    write(stem, b.sign(int_key, hashes.SHA256()))


def uri(u):
    return x509.UniformResourceIdentifier(u)


CDP = x509.CRLDistributionPoints(
    [
        x509.DistributionPoint(
            full_name=[uri("http://crl.example.com/a.crl")],
            relative_name=None,
            reasons=None,
            crl_issuer=None,
        )
    ]
)
FRESHEST = x509.FreshestCRL(
    [
        x509.DistributionPoint(
            full_name=[uri("http://crl.example.com/delta.crl")],
            relative_name=None,
            reasons=None,
            crl_issuer=None,
        )
    ]
)
AIA_OCSP = x509.AuthorityInformationAccess(
    [
        x509.AccessDescription(
            AuthorityInformationAccessOID.OCSP, uri("http://ocsp.example.com/")
        )
    ]
)
AIA_CA_ISSUERS = x509.AuthorityInformationAccess(
    [
        x509.AccessDescription(
            AuthorityInformationAccessOID.CA_ISSUERS,
            uri("http://ca.example.com/ca.cer"),
        )
    ]
)
# Not a valid AuthorityInfoAccessSyntax: two octets that are not a
# SEQUENCE. The prohibition on an id-ad-ocsp accessMethod cannot be
# evaluated, which section 3 makes a reason to refuse rather than shrug.
AIA_MALFORMED = x509.UnrecognizedExtension(
    ObjectIdentifier("1.3.6.1.5.5.7.1.1"), b"\xff\xfe"
)

build_leaf(stem="leaf", serial=10)
build_leaf(stem="leaf-cdp", serial=11, extra=[(CDP, False)])
build_leaf(stem="leaf-freshest-crl", serial=12, extra=[(FRESHEST, False)])
build_leaf(stem="leaf-aia-ocsp", serial=13, extra=[(AIA_OCSP, False)])
build_leaf(stem="leaf-aia-ca-issuers", serial=14, extra=[(AIA_CA_ISSUERS, False)])
build_leaf(stem="leaf-aia-malformed", serial=15, extra=[(AIA_MALFORMED, False)])
build_leaf(stem="leaf-critical", serial=16, critical_nra=True)

print("\nAsymmetry assertions -- each fixture must differ from `leaf` in")
print("exactly the extension it is named for, or the tests prove nothing.")
leaf_exts = {
    e.oid.dotted_string
    for e in x509.load_der_x509_certificate((HERE / "leaf.der").read_bytes()).extensions
}
assert leaf_exts == {"2.5.29.19", "2.5.29.15", "2.5.29.56"}, leaf_exts
for stem, added in [
    ("leaf-cdp", "2.5.29.31"),
    ("leaf-freshest-crl", "2.5.29.46"),
    ("leaf-aia-ocsp", "1.3.6.1.5.5.7.1.1"),
    ("leaf-aia-ca-issuers", "1.3.6.1.5.5.7.1.1"),
]:
    got = {
        e.oid.dotted_string
        for e in x509.load_der_x509_certificate(
            (HERE / f"{stem}.der").read_bytes()
        ).extensions
    }
    assert got == leaf_exts | {added}, (stem, got)
    print(f"  {stem}: adds only {added}")

# leaf-aia-malformed cannot be checked the same way, and that is the
# assertion: `cryptography` refuses to enumerate its extensions at all,
# which is independent confirmation that the AIA value is not a
# decodable AuthorityInfoAccessSyntax rather than merely unusual.
malformed = x509.load_der_x509_certificate((HERE / "leaf-aia-malformed.der").read_bytes())
try:
    list(malformed.extensions)
except ValueError as e:
    print(f"  leaf-aia-malformed: cryptography cannot parse it either ({type(e).__name__})")
else:
    raise AssertionError(
        "leaf-aia-malformed's AIA parsed, so it is not malformed and the "
        "fail-closed test would pass for the wrong reason"
    )

crit = x509.load_der_x509_certificate((HERE / "leaf-critical.der").read_bytes())
nra = crit.extensions.get_extension_for_oid(OID_NO_REV_AVAIL)
assert nra.critical, "leaf-critical must mark noRevAvail critical"
print("  leaf-critical: noRevAvail is critical")
print("all assertions hold")
