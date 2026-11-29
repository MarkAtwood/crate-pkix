#!/usr/bin/env python3
"""Fixtures for RFC 5280 4.1.2.6: who may have an empty subject, and who may not.

Two chains come from the vendored x509-limbo corpus, properly signed and
not hand-edited, so a test can drive real signature verification:

    rfc5280::ca-empty-subject       a CA:TRUE certificate whose subject is
                                    an empty SEQUENCE, with the leaf it
                                    issued -- whose issuer field is
                                    therefore also empty
    rfc5280::san::noncritical-with-empty-subject
                                    an end entity with an empty subject
                                    and a NON-critical SAN. Non-conforming
                                    per 4.2.1.6, but 6.1 has no step that
                                    rejects it, and pkix-path accepts it by
                                    the same reasoning that makes it
                                    `scope` in disagreement-classification.md.
                                    Here to pin that the CA rule did not
                                    quietly take this case with it.

Two more have to be generated, because a corpus of invalid chains does not
contain the conforming shapes this rule has to leave alone:

    san-identity                    a named CA issuing an end entity with
                                    an empty subject and a CRITICAL SAN.
                                    This is exactly what 4.1.2.6 permits
                                    and it must keep validating.
    ca-empty-subject-with-san       a CA:TRUE certificate with an empty
                                    subject AND a critical SAN, to pin that
                                    the end-entity exception does not
                                    extend to a CA. 4.1.2.6 grants it only
                                    where "subject naming information is
                                    present only in the subjectAltName";
                                    the CA sentence has no such clause, and
                                    6.1.3(a)(4) never reads a SAN as the
                                    working issuer name.

Validity is pinned to 2020-01-01..2040-01-01 so the test can name a fixed
validation time rather than depend on the clock.

Run from the repository root, with the harness venv that already has
pyca/cryptography:

    pkix-difftest/python/.venv/bin/python -I \
        pkix-path/tests/fixtures/empty-subject/gen.py
"""

import datetime
import json
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[3]
CORPUS = ROOT / "third_party" / "x509-limbo" / "limbo.json"

NOT_BEFORE = datetime.datetime(2020, 1, 1, tzinfo=datetime.timezone.utc)
NOT_AFTER = datetime.datetime(2040, 1, 1, tzinfo=datetime.timezone.utc)


def from_corpus() -> None:
    from cryptography import x509

    cases = {
        "rfc5280::ca-empty-subject": "ca-empty-subject",
        "rfc5280::san::noncritical-with-empty-subject": "noncritical-san",
    }
    corpus = {t["id"]: t for t in json.loads(CORPUS.read_text())["testcases"]}
    for tid, stem in cases.items():
        tc = corpus[tid]
        leaf = x509.load_pem_x509_certificate(tc["peer_certificate"].encode())
        (HERE / f"{stem}-leaf.der").write_bytes(leaf.public_bytes(_DER))
        for i, pem in enumerate(tc["trusted_certs"]):
            root = x509.load_pem_x509_certificate(pem.encode())
            suffix = "" if i == 0 else f"{i}"
            (HERE / f"{stem}-root{suffix}.der").write_bytes(root.public_bytes(_DER))
        print(f"  {stem}: from {tid}")


def generated() -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    def key():
        return ec.generate_private_key(ec.SECP256R1())

    def name(cn: str | None) -> x509.Name:
        if cn is None:
            return x509.Name([])
        return x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)])

    def build(subject, issuer, pub, signer, *, ca, san=None, san_critical=False):
        b = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(pub)
            .serial_number(x509.random_serial_number())
            .not_valid_before(NOT_BEFORE)
            .not_valid_after(NOT_AFTER)
            .add_extension(
                x509.BasicConstraints(ca=ca, path_length=None), critical=True
            )
        )
        b = b.add_extension(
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
        if san is not None:
            b = b.add_extension(
                x509.SubjectAlternativeName([x509.DNSName(san)]),
                critical=san_critical,
            )
        return b.sign(signer, hashes.SHA256())

    # 1. The conforming shape: a named CA, and an end entity named only by
    #    its critical SAN. Must keep validating.
    rk = key()
    root = build(name("empty-subject-test-root"), name("empty-subject-test-root"),
                 rk.public_key(), rk, ca=True)
    lk = key()
    leaf = build(name(None), root.subject, lk.public_key(), rk,
                 ca=False, san="leaf.example.com", san_critical=True)
    (HERE / "san-identity-root.der").write_bytes(root.public_bytes(_DER))
    (HERE / "san-identity-leaf.der").write_bytes(leaf.public_bytes(_DER))
    print("  san-identity: generated (conforming; must validate)")

    # 2. A CA with an empty subject AND a critical SAN. Self-issued, so its
    #    own issuer is empty too -- which is what an unnamed CA forces.
    ck = key()
    ca = build(name(None), name(None), ck.public_key(), ck,
               ca=True, san="ca.example.com", san_critical=True)
    ek = key()
    ee = build(name("ee.example.com"), name(None), ek.public_key(), ck,
               ca=False, san="ee.example.com", san_critical=False)
    (HERE / "ca-empty-subject-with-san-root.der").write_bytes(ca.public_bytes(_DER))
    (HERE / "ca-empty-subject-with-san-leaf.der").write_bytes(ee.public_bytes(_DER))
    print("  ca-empty-subject-with-san: generated (must be refused)")

    # 3. An unnamed CA as an INTERMEDIATE, under a properly named root.
    #    This is the only way to reach the in-path check: with the unnamed
    #    CA as the anchor, TrustAnchor::from_cert_ref refuses it before
    #    validate_path sees anything, and the corpus's own empty-subject CA
    #    is not self-issued so it cannot stand as its own anchor either.
    ik = key()
    inter = build(name(None), root.subject, ik.public_key(), rk, ca=True)
    jk = key()
    under = build(name("under.example.com"), name(None), jk.public_key(), ik,
                  ca=False, san="under.example.com", san_critical=False)
    (HERE / "unnamed-intermediate-root.der").write_bytes(root.public_bytes(_DER))
    (HERE / "unnamed-intermediate-ca.der").write_bytes(inter.public_bytes(_DER))
    (HERE / "unnamed-intermediate-leaf.der").write_bytes(under.public_bytes(_DER))
    print("  unnamed-intermediate: generated (named root -> unnamed CA -> leaf)")


if __name__ == "__main__":
    from cryptography.hazmat.primitives.serialization import Encoding

    _DER = Encoding.DER
    globals()["_DER"] = _DER
    from_corpus()
    generated()
    print(f"wrote into {HERE.relative_to(ROOT)}")
