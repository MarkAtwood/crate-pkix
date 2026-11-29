#!/usr/bin/env python3
"""Fixtures for EKU nesting: what a CA's ExtendedKeyUsage constrains.

One chain comes from the vendored x509-limbo corpus, properly signed and
not hand-edited, so the central case is driven by real bytes:

    bettertls::pathbuilding::tc44  the only path to the trusted root runs
                                   through a CA whose EKU is
                                   emailProtection, under a serverAuth
                                   leaf. Two certificates share the
                                   subject CN=ICA *and* the same key --
                                   genuine cross-certification -- and the
                                   sibling chains to an untrusted root,
                                   which is what made OpenSSL fail this
                                   for an unrelated reason. Only the
                                   trusted-root arm is extracted here.

The rest have to be generated, because real CAs do not exercise them:
of 2,872 CA certificates in third_party/trust-stores, 245 carry an EKU
and *none* uses anyExtendedKeyUsage, so that branch has no real data at
all, and nothing in the corpus has two CAs with disjoint EKUs.

    none        CA with no EKU extension          -> constrains nothing
    any         CA with anyExtendedKeyUsage       -> constrains nothing
    wider-leaf  CA serverAuth, leaf server+client -> accepted
                (intersection, not containment)
    wrong-leaf  CA serverAuth, leaf clientAuth    -> refused
    narrowing   root server+client, ICA clientAuth, leaf serverAuth
                                                  -> refused, and the
                reported index must be the ICA that narrowed it, not the
                root and not the leaf
    disjoint    root serverAuth, ICA emailProtection
                                                  -> refused at the ICA:
                nothing is issuable below it at all
    bare-leaf   CA emailProtection, leaf with NO EKU
                                                  -> accepted by the
                nesting rule alone (no claim to contradict), refused once
                required_leaf_eku demands serverAuth
    demanded    CA clientAuth, leaf server+client -> accepted by the
                nesting rule (clientAuth intersects), refused once
                required_leaf_eku demands serverAuth, which the CA
                forbids. This is the only shape where the
                required-against-permitted check fires on its own.

Validity is pinned to 2020-01-01..2040-01-01 so tests can name a fixed
validation time rather than depend on the clock.

Run from the repository root, with the harness venv:

    pkix-difftest/python/.venv/bin/python -I \
        pkix-path/tests/fixtures/ca-eku/gen.py
"""

import datetime
import json
import pathlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID as EKU

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[3]
CORPUS = ROOT / "third_party" / "x509-limbo" / "limbo.json"
DER = Encoding.DER

NOT_BEFORE = datetime.datetime(2020, 1, 1, tzinfo=datetime.timezone.utc)
NOT_AFTER = datetime.datetime(2040, 1, 1, tzinfo=datetime.timezone.utc)
ANY_EKU = x509.ObjectIdentifier("2.5.29.37.0")


def key():
    return ec.generate_private_key(ec.SECP256R1())


def dn(cn):
    return x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)])


def build(subject, issuer, pub, signer, *, ca, ekus=None, san=None):
    b = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(pub)
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=not ca,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=ca,
                crl_sign=ca,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )
    if ekus is not None:
        b = b.add_extension(x509.ExtendedKeyUsage(ekus), critical=False)
    if san is not None:
        b = b.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False
        )
    return b.sign(signer, hashes.SHA256())


def write(name, cert):
    (HERE / f"{name}.der").write_bytes(cert.public_bytes(DER))


def from_corpus():
    tc = {t["id"]: t for t in json.loads(CORPUS.read_text())["testcases"]}[
        "bettertls::pathbuilding::tc44"
    ]
    leaf = x509.load_pem_x509_certificate(tc["peer_certificate"].encode())
    root = x509.load_pem_x509_certificate(tc["trusted_certs"][0].encode())
    write("tc44-leaf", leaf)
    write("tc44-root", root)
    # Of the two cross-certified CN=ICA certificates, keep the one the
    # trusted root issued: that is the arm with a valid signature path and
    # the emailProtection EKU, and the one the test is about.
    for pem in tc["untrusted_intermediates"]:
        c = x509.load_pem_x509_certificate(pem.encode())
        if c.issuer == root.subject:
            write("tc44-ica", c)
            break
    else:  # pragma: no cover - the corpus would have changed
        raise SystemExit("tc44: no intermediate issued by the trusted root")
    print("  tc44: from bettertls::pathbuilding::tc44")


def generated():
    cases = {
        # name: (root ekus, ica ekus or None for a 2-cert chain, leaf ekus)
        "none": (None, None, [EKU.SERVER_AUTH]),
        "any": ([ANY_EKU], None, [EKU.SERVER_AUTH]),
        "wider-leaf": ([EKU.SERVER_AUTH], None, [EKU.SERVER_AUTH, EKU.CLIENT_AUTH]),
        "wrong-leaf": ([EKU.SERVER_AUTH], None, [EKU.CLIENT_AUTH]),
        "narrowing": (
            [EKU.SERVER_AUTH, EKU.CLIENT_AUTH],
            [EKU.CLIENT_AUTH],
            [EKU.SERVER_AUTH],
        ),
        "disjoint": ([EKU.SERVER_AUTH], [EKU.EMAIL_PROTECTION], [EKU.SERVER_AUTH]),
        "bare-leaf": ([EKU.EMAIL_PROTECTION], None, None),
        "demanded": ([EKU.CLIENT_AUTH], None, [EKU.SERVER_AUTH, EKU.CLIENT_AUTH]),
    }
    for name, (root_ekus, ica_ekus, leaf_ekus) in cases.items():
        rk = key()
        root = build(dn(f"{name} root"), dn(f"{name} root"), rk.public_key(), rk,
                     ca=True, ekus=root_ekus)
        write(f"{name}-root", root)
        signer, issuer = rk, root.subject
        if ica_ekus is not None:
            ik = key()
            ica = build(dn(f"{name} ica"), root.subject, ik.public_key(), rk,
                        ca=True, ekus=ica_ekus)
            write(f"{name}-ica", ica)
            signer, issuer = ik, ica.subject
        lk = key()
        leaf = build(dn(f"{name} leaf"), issuer, lk.public_key(), signer,
                     ca=False, ekus=leaf_ekus, san="leaf.example.com")
        write(f"{name}-leaf", leaf)
        print(f"  {name}: generated")


if __name__ == "__main__":
    from_corpus()
    generated()
    print(f"wrote into {HERE.relative_to(ROOT)}")
