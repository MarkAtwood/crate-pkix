#!/usr/bin/env python3
"""
A chain whose anchor has expired, and a cross-certificate that repairs it.

WHAT THIS IS FOR
----------------
PKIX-2mof.3 tried admitting `TrustAnchorRejected` to
`is_aia_recoverable`, on the reasoning already written for
`NoTrustedPath`: the matching anchor is unusable at this time, but a
parent fetched for the topmost certificate may chain to a DIFFERENT
anchor in the set that is usable. The change was reverted because the
repair could not be demonstrated -- the only fixture to hand,
`intermediate.der`, carries no id-ad-caIssuers URI, so there was
nothing above the intermediate to fetch and zero fetches was the correct
outcome. The change cost the directness of every expired-root diagnosis
and bought nothing measurable.

PKIX-2mof.7 is the prerequisite: build the fixture set, show the repair
working, and only then revisit the decision. This is that set.

THE SHAPE, and why each piece is load-bearing
---------------------------------------------
Two roots with DIFFERENT subject DNs. That matters: if they shared a DN
the path builder could reach the second by name alone and the AIA fetch
would never be the thing that repaired anything.

  old-root     "AIA Repair Old Root", valid 2020-01-01 .. 2024-01-01.
               EXPIRED at the test clock.
  new-root     "AIA Repair New Root", valid 2020-01-01 .. 2050-01-01.
               Usable at the test clock. A different key and a different
               DN.

  int          "AIA Repair Int", issued by old-root. Carries an
               id-ad-caIssuers URI pointing at the cross-certificate
               below -- this is the URI whose absence made the earlier
               attempt untestable.
  int-cross    The SAME subject DN and the SAME public key as `int`,
               issued by NEW-ROOT instead. This is what a CA's
               cross-signed replacement for an expiring root actually
               looks like: the intermediate's identity and key are
               unchanged, only the signature over it is different.
  leaf         "aia-repair.example", issued by int.

So at the test clock:

  leaf -> int -> old-root          anchor expired, path unusable
  leaf -> int-cross -> new-root    usable, reachable ONLY by fetching
                                   int-cross from int's caIssuers URI

The repair is therefore attributable: without the fetch there is no
usable path, and the fetch is only attempted if TrustAnchorRejected is
treated as recoverable.

A NOTE ON WHAT IS NOT HERE
--------------------------
No HTTP server. `pkix-chain`'s AIA tests drive the fetch seam with a
caller-supplied fetcher, so the URI only has to be present and
recognisable -- the test maps it to these bytes itself. The URI below is
deliberately not resolvable.

Oracle: pyca/cryptography. Keys are generated per run and every artifact
is written together, so the set stays internally consistent.
"""

import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID

UTC = datetime.timezone.utc

# old-root is expired at the test clock; everything else spans it.
EPOCH = datetime.datetime(2020, 1, 1, tzinfo=UTC)
OLD_ROOT_EXPIRY = datetime.datetime(2024, 1, 1, tzinfo=UTC)
FAR_FUTURE = datetime.datetime(2050, 1, 1, tzinfo=UTC)

# The URI the test maps to int-cross. Not resolvable on purpose.
CROSS_URI = "http://aia.invalid/aia-repair/int-cross.cer"

CA_KEY_USAGE = x509.KeyUsage(
    digital_signature=False,
    content_commitment=False,
    key_encipherment=False,
    data_encipherment=False,
    key_agreement=False,
    key_cert_sign=True,
    crl_sign=True,
    encipher_only=False,
    decipher_only=False,
)
LEAF_KEY_USAGE = x509.KeyUsage(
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


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def write(fname, cert):
    path = Path(__file__).resolve().parent / fname
    path.write_bytes(cert.public_bytes(serialization.Encoding.DER))
    print(f"wrote {path.name} ({path.stat().st_size} bytes)")


def base(subject, issuer_name, pubkey, serial, not_after):
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(pubkey)
        .serial_number(serial)
        .not_valid_before(EPOCH)
        .not_valid_after(not_after)
    )


old_root_key = ec.generate_private_key(ec.SECP256R1())
new_root_key = ec.generate_private_key(ec.SECP256R1())
int_key = ec.generate_private_key(ec.SECP256R1())
leaf_key = ec.generate_private_key(ec.SECP256R1())

OLD_ROOT = name("AIA Repair Old Root")
NEW_ROOT = name("AIA Repair New Root")
INT = name("AIA Repair Int")
LEAF = name("aia-repair.example")

# ----- the two roots -----
old_root = (
    base(OLD_ROOT, OLD_ROOT, old_root_key.public_key(), 0x9001, OLD_ROOT_EXPIRY)
    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    .add_extension(CA_KEY_USAGE, critical=True)
    .sign(old_root_key, hashes.SHA256())
)
write("old-root.der", old_root)

new_root = (
    base(NEW_ROOT, NEW_ROOT, new_root_key.public_key(), 0x9002, FAR_FUTURE)
    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    .add_extension(CA_KEY_USAGE, critical=True)
    .sign(new_root_key, hashes.SHA256())
)
write("new-root.der", new_root)


# ----- the intermediate, twice: once per root -----
def build_int(*, issuer_name, signer, serial, with_aia):
    b = (
        base(INT, issuer_name, int_key.public_key(), serial, FAR_FUTURE)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(CA_KEY_USAGE, critical=True)
    )
    if with_aia:
        b = b.add_extension(
            x509.AuthorityInformationAccess(
                [
                    x509.AccessDescription(
                        AuthorityInformationAccessOID.CA_ISSUERS,
                        x509.UniformResourceIdentifier(CROSS_URI),
                    )
                ]
            ),
            critical=False,
        )
    return b.sign(signer, hashes.SHA256())


# Issued by the expired root, and carrying the URI that points at its
# own cross-signed replacement.
write(
    "int.der",
    build_int(issuer_name=OLD_ROOT, signer=old_root_key, serial=0x9003, with_aia=True),
)
# The same subject and key, issued by the usable root. No AIA: it is
# already one hop from an anchor.
write(
    "int-cross.der",
    build_int(issuer_name=NEW_ROOT, signer=new_root_key, serial=0x9004, with_aia=False),
)

# ----- the leaf -----
leaf = (
    base(LEAF, INT, leaf_key.public_key(), 0x9005, FAR_FUTURE)
    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    .add_extension(LEAF_KEY_USAGE, critical=True)
    .add_extension(
        x509.SubjectAlternativeName([x509.DNSName("aia-repair.example")]),
        critical=False,
    )
    .sign(int_key, hashes.SHA256())
)
write("leaf.der", leaf)


# ----- assertions: the properties the tests depend on -----
print("\nAsserting the shape the tests rely on.")

here = Path(__file__).resolve().parent
load = lambda n: x509.load_der_x509_certificate((here / n).read_bytes())
o, nr, i, ic, lf = (
    load("old-root.der"),
    load("new-root.der"),
    load("int.der"),
    load("int-cross.der"),
    load("leaf.der"),
)

assert o.subject != nr.subject, "the two roots must have different DNs"
print(f"  roots differ: {o.subject.rfc4514_string()} vs {nr.subject.rfc4514_string()}")

assert o.not_valid_after.replace(tzinfo=UTC) < FAR_FUTURE, "old-root must expire before the test clock"
assert nr.not_valid_after.replace(tzinfo=UTC) == FAR_FUTURE
print(f"  old-root expires {o.not_valid_after.date()}, new-root {nr.not_valid_after.date()}")

assert i.subject == ic.subject, "the cross-certificate must share the intermediate's DN"
assert i.public_key().public_numbers() == ic.public_key().public_numbers(), (
    "and its key -- a different key would be a different intermediate, and the "
    "leaf's signature would not verify under it"
)
print("  int and int-cross share subject and public key")

assert i.issuer == o.subject and ic.issuer == nr.subject
print("  int is issued by old-root; int-cross by new-root")

aia = i.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
uris = [
    d.access_location.value
    for d in aia
    if d.access_method == AuthorityInformationAccessOID.CA_ISSUERS
]
assert uris == [CROSS_URI], uris
print(f"  int carries exactly one caIssuers URI: {uris[0]}")

try:
    ic.extensions.get_extension_for_class(x509.AuthorityInformationAccess)
    raise AssertionError("int-cross must carry no AIA: it is one hop from an anchor")
except x509.ExtensionNotFound:
    print("  int-cross carries no AIA, as intended")

assert lf.issuer == i.subject
print("  leaf is issued by the intermediate")
print("all assertions hold")
