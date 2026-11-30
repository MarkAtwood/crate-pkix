#!/usr/bin/env python3
"""Vendor the whole live ICP-Brasil CA hierarchy as a national-PKI corpus.

WHAT THIS IS

ICP-Brasil (Infraestrutura de Chaves Publicas Brasileira) is Brazil's
national PKI, established by Medida Provisoria 2.200-2/2001 and operated
by ITI, the Instituto Nacional de Tecnologia da Informacao. Its AC Raiz
is the only trust anchor Brazilian law recognises for qualified
signatures, and essentially every Brazilian tax filing, notarial act and
court submission validates against it. Unlike a browser root program it
is one organisation's tree, published in full, by the operator.

WHERE IT COMES FROM, AND HOW THAT WAS ESTABLISHED

ITI's repository index is

  https://www.gov.br/iti/pt-br/assuntos/repositorio/repositorio-ac-raiz

and from it a page named "Certificados das ACs da ICP-Brasil - Arquivo
Unico Compactado" publishes the entire accredited hierarchy as a single
archive, with a companion SHA-512:

  https://acraiz.icpbrasil.gov.br/credenciadas/CertificadosAC-ICP-Brasil/ACcompactado.zip
  https://acraiz.icpbrasil.gov.br/credenciadas/CertificadosAC-ICP-Brasil/hashsha512.txt

That archive is ITI's own "Cadeia Vigente" -- the chain it considers
current. A second pair of files, ACcompactadox.zip and hashsha512x.txt,
is the "Cadeia Completa" and additionally carries expired CA
certificates; this generator takes the Cadeia Vigente, because the
current chain is the set ITI asks relying parties to trust and is
already large enough to be interesting.

The archive is not quite the same set as ITI's own root list, and the
difference is worth knowing before a test treats it as complete. The
repository page offers eight AC Raiz certificates for download -- v4,
v5, v6, v7, v10, v11, v12 and v13 -- and the Cadeia Vigente contains
six of them. v4 (valid to April 2035) and v13 (issued February 2025,
valid to February 2045) both fetch with HTTP 200 from
.../credenciadas/RAIZ/ICP-Brasilv4.crt and ...v13.crt, and neither is
in the archive. So the archive is the set of roots ITI ships for chain
building, not the set it publishes; a test that needs v4 or v13 must go
to those two URLs, which this generator deliberately does not, because
mixing a curated archive with hand-picked extras would make --check a
comparison against two different editorial decisions.

Do not infer paths under acraiz.icpbrasil.gov.br. A guessed
/credenciadas/CertificadoACRaiz.crt returns 404 while the archive above
returns 200, so a 404 there says nothing about what ITI publishes. Every
URL in this file was read off an ITI page, not constructed.

INTEGRITY, WHICH IS UNUSUAL AND WORTH USING

ITI publishes the SHA-512 of the archive beside it, so this generator
verifies the download against the published digest before unpacking and
refuses to write fixtures if it does not match. Few CA repositories give
you that; when one does, a fixture generator should use it.

THE BOUND

None is needed, and that is the point of preferring this archive to an
SIA crawl. ITI hand-curates the archive, so its size is ITI's editorial
decision rather than a crawl depth: at the time of writing, 186 CA
certificates, 364 KB compressed. The archive is also closed under
issuance -- every issuer DN in it appears as a subject DN in it -- so
depth is computed locally and every certificate chains to a root that is
present. The generator asserts that closure and fails if ITI ever ships
an archive that breaks it, because a store with a dangling issuer cannot
have its depth column trusted.

DEPTH

Depth 0 is a self-signed AC Raiz. Depth n+1 is a certificate whose
issuer is the subject of something at depth n, by breadth-first search
over OpenSSL's canonical name hashes (-subject_hash / -issuer_hash),
which is the same RFC 5280 name canonicalisation OpenSSL uses for its
own hashed certificate directories. A certificate reachable by several
paths gets its shortest depth. ICP-Brasil is a two-level tree in
practice: six roots at depth 0 and everything else at depth 1 and 2.

WHAT THIS EXERCISES THAT THE WEB PKI DOES NOT

Every one of the 186 certificates carries certificatePolicies, under the
2.16.76.1 arc that ICP-Brasil's DOC-ICP-04 assigns -- policy OIDs are
how ICP-Brasil distinguishes its certificate types (A1/A3/A4 signature,
S1/S3 secrecy, T3 timestamping), so policy processing here is not
decorative.

It also exercises algorithm agility harder than any browser root
program -- it is the only store here that needs TWO different EdDSA
curves, one of which no crate implements:

  - Four certificates, the AC Raiz v6 among them, are signed with Ed448
    (RFC 8032/8410). No browser root program ships an Ed448 CA.
  - AC Raiz v7 has signatureAlgorithm and subjectPublicKeyInfo algorithm
    1.3.6.1.4.1.44588.2.1. That is **Ed521** -- EdDSA over curve E-521 --
    specified by DOC-ICP-01.01 ("Padroes e Algoritmos Criptograficos da
    ICP-Brasil") in its section "Parametros para a curva E521", which
    gives the complete RFC 8032 parameter table (p = 2^521 - 1, a = 1,
    d = -376014, b = 528, cofactor 4, H = SHAKE256(dom5 || x, 132),
    phflag 0, base point Y = 12) and states the construction is
    "PureEdDSA e HashEdDSA, conforme RFC 8032".

    So a 66-byte key and a 132-byte signature are not a curiosity: b =
    528 gives 66 octets for a compressed Edwards point and 132 for
    R || S. The AlgorithmIdentifier carries no parameters because the
    curve is fixed by the OID.

    TWO THINGS TO BE CAREFUL ABOUT, both of which an earlier version of
    this comment got wrong.

    The OID is NOT stated in DOC-ICP-01.01. That document names the
    algorithm only symbolically, as id-Ed521, and never gives a number.
    The numeric binding appears in third-party code -- the edgetk tool
    and the kya-icp monitor -- which is weak ground for a normative
    claim. What settles it is the artifact: this certificate declares
    1.3.6.1.4.1.44588.2.1 and its signature verifies as Ed521 under the
    parameters above, which a wrong algorithm would not.

    And the holder of the 1.3.6.1.4.1.44588 arc is not published. An
    earlier version of this comment attributed it to Kryptus
    Information Security S/A; no source supports that. oidref lists the
    node with a creation date of 2014-10-14 and no owner. Kryptus
    appears in the published material as the vendor whose kNET HSMs the
    ITI operates -- their own writeup says the first official root CA on
    those HSMs adopted E-521 -- which makes them the likely originator
    and not a documented one.

    OpenSSL 3.0 still parses the certificate and cannot decode the key
    ("X509_PUBKEY_get0: decode error"), so the TSV's sigalg column
    carries the bare OID: that column records what the oracle reports,
    not what we have since worked out.

    This root used to be the best available test of whether an
    unknown-algorithm path is distinguished from a verification failure.
    It is not any more, because pkix-path/src/ed521.rs implements the
    curve and the certificate verifies. That module's own docs warn
    against using it for anything else: there are no published test
    vectors for Ed521, no second Rust implementation to compare
    against, and this one certificate is the only real signature
    exercising it.
  - The remaining 181 are sha512WithRSAEncryption. ICP-Brasil moved to
    SHA-512 across the board; SHA-256 does not appear.

And it carries non-conformant CA certificates, which is the other reason
to vendor real data: nine certificates under AC SAFEWEB have a
basicConstraints extension that is not marked critical, contrary to RFC
5280 section 4.2.1.9 ("Conforming CAs MUST include this extension ...
and MUST mark it as critical"). They are live, accredited, issuing CAs.
A conformant-CA profile check should flag them, and a path validator
must still accept them, since section 6.1.4(k) tests only that cA is
asserted.

WHAT IT DOES NOT EXERCISE

No certificate in the archive carries policyMappings,
policyConstraints, nameConstraints or inhibitAnyPolicy. ICP-Brasil is a
single-operator tree with no cross-certification and no delegation to
other national PKIs, so it never needed them. For those, see the
Federal PKI corpus in pkix-path/tests/fixtures/fpki, which is a
cross-certified mesh and carries all four.

ENCODING

Subject and issuer are rendered with -nameopt oneline,-esc_msb,utf8, so
non-ASCII attribute values come out as real UTF-8 rather than RFC 2253
\\XX escapes, and the TSV is decoded as strict UTF-8 -- a cert that did
not decode would raise here rather than reach the fixture as
replacement characters. As it happens ICP-Brasil needs none of it: all
186 subjects are pure ASCII, with Portuguese diacritics transliterated
away by the CAs themselves ("Informacao", not "Informacao" with the
cedilla and tilde). The names are UTF8String and PrintableString; no
TeletexString or BMPString appears.

A VENDORED CORPUS OF REAL CERTIFICATES EXPIRES

Every certificate here has a real validity window and some will fall out
of it while the fixture stays committed. A test that validated against
the system clock would start failing on a date nobody chose, for a
reason unrelated to the code. So the TSV carries not_before and
not_after as Unix seconds and a test pins its own clock, partitioning
the corpus by what is in window at that clock.

DETERMINISM

Output is sorted by (depth, SHA-256 fingerprint), never by archive or
fetch order, so an unchanged ICP-Brasil regenerates byte-identically.

USAGE

  gen.py            fetch and rewrite the fixtures
  gen.py --check    fetch and compare against the committed fixtures,
                    exiting 1 on any difference and printing it

--check exists so a drift job and the generator cannot disagree about
where the data comes from. ITI accredits and retires CAs continuously,
so drift is a reviewed diff rather than a failure to paper over: re-run
without --check, read what moved, commit.
"""

import argparse
import base64
import collections
import hashlib
import io
import pathlib
import re
import subprocess
import time
import sys
import urllib.error
import urllib.request
import zipfile

# Shared with the other stores under this directory: a reader addresses
# these columns by name across stores, so what is derived from OpenSSL's
# text output has to mean the same thing in every one of them. Isolated
# mode drops this script's own directory from sys.path, hence the parent.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from tsvcommon import has_policy_mappings, policy_oids_from_der


HERE = pathlib.Path(__file__).resolve().parent
STORE = "br-icpbrasil"
ZIP_URL = "https://acraiz.icpbrasil.gov.br/credenciadas/CertificadosAC-ICP-Brasil/ACcompactado.zip"
HASH_URL = "https://acraiz.icpbrasil.gov.br/credenciadas/CertificadosAC-ICP-Brasil/hashsha512.txt"
AGENT = "pkix-fixture-fetch"
# A corpus that silently shrinks because one request failed would make
# --check report drift that is not drift. Retry before giving up.
ATTEMPTS = 3
BACKOFF_SECONDS = 2.0
NAMEOPT = "oneline,-esc_msb,utf8"


def fetch(url: str) -> bytes | None:
    req = urllib.request.Request(url, headers={"User-Agent": AGENT})
    for attempt in range(1, ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            # A 4xx is an answer, not a glitch; retrying will not change it.
            if 400 <= e.code < 500:
                print(f"  warn: {url}: HTTP {e.code}", file=sys.stderr)
                return None
            last = f"HTTP {e.code}"
        except (urllib.error.URLError, OSError) as e:
            last = f"{type(e).__name__}: {str(e)[:70]}"
        if attempt < ATTEMPTS:
            time.sleep(BACKOFF_SECONDS * attempt)
    print(f"  warn: {url}: gave up after {ATTEMPTS} attempts: {last}", file=sys.stderr)
    return None


def openssl(args: list[str], data: bytes) -> bytes:
    r = subprocess.run(["openssl", *args], input=data, capture_output=True)
    if r.returncode != 0:
        raise RuntimeError(f"openssl {' '.join(args)}: {r.stderr.decode()[:200]}")
    return r.stdout


def text(der: bytes) -> str:
    """The -text dump. AC Raiz v7's key does not decode; -text still exits 0
    and prints every extension, with the key complaint on stderr."""
    return openssl(["x509", "-inform", "DER", "-noout", "-text"], der).decode("utf-8")


def field(der: bytes, flag: str) -> str:
    out = openssl(
        ["x509", "-inform", "DER", "-noout", "-nameopt", NAMEOPT, flag], der
    ).decode("utf-8")
    return " ".join(out.split("=", 1)[1].split()) if "=" in out else ""


def name_hash(der: bytes, flag: str) -> str:
    return openssl(["x509", "-inform", "DER", "-noout", flag], der).decode().strip()


def validity_unix(der: bytes) -> tuple[int, int]:
    """notBefore and notAfter as Unix seconds, via OpenSSL's own parser."""
    import calendar
    import datetime

    out = openssl(["x509", "-inform", "DER", "-noout", "-dates"], der).decode()
    stamps = []
    for line in out.splitlines():
        _, _, value = line.partition("=")
        dt = datetime.datetime.strptime(value.strip(), "%b %d %H:%M:%S %Y %Z")
        stamps.append(calendar.timegm(dt.timetuple()))
    return stamps[0], stamps[1]


def pem_to_der(blob: bytes) -> bytes:
    """ICP-Brasil ships every .crt as PEM; accept DER too rather than guess."""
    if blob[:1] == b"\x30":
        return blob

    body = blob.decode("ascii", "ignore")
    m = re.search(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", body, re.S)
    if not m:
        raise RuntimeError("neither DER nor PEM")
    return base64.b64decode("".join(m.group(1).split()))



def to_pem(der: bytes) -> str:
    b = base64.b64encode(der).decode()
    body = "\n".join(b[i : i + 64] for i in range(0, len(b), 64))
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----"


def download() -> bytes:
    """The archive, verified against the SHA-512 ITI publishes beside it."""
    blob = fetch(ZIP_URL)
    if blob is None:
        raise SystemExit(f"error: the ICP-Brasil archive could not be fetched: {ZIP_URL}")
    published = fetch(HASH_URL)
    if published is None:
        raise SystemExit(f"error: the published SHA-512 could not be fetched: {HASH_URL}")
    want = published.decode("ascii", "replace").split()[0].lower()
    got = hashlib.sha512(blob).hexdigest()
    if want != got:
        raise SystemExit(
            "error: the archive does not match the SHA-512 ITI publishes beside it\n"
            f"  published {want}\n  computed  {got}\n"
            "Refusing to vendor an archive that fails its own integrity check."
        )
    return blob


def assign_depths(certs: dict[str, dict]) -> None:
    """Breadth-first over issuer/subject canonical name hashes.

    The archive is closed under issuance, so this terminates with every
    certificate assigned. If ITI ever ships one that is not closed, say so
    loudly: a dangling issuer makes the depth column a lie.
    """
    by_issuer: dict[str, list[dict]] = collections.defaultdict(list)
    for c in certs.values():
        by_issuer[c["issuer_hash"]].append(c)

    frontier = []
    for c in certs.values():
        if c["subject_hash"] == c["issuer_hash"]:
            c["depth"] = 0
            frontier.append(c)
    if not frontier:
        raise SystemExit("error: the archive contains no self-signed root")

    while frontier:
        nxt = []
        for parent in frontier:
            for child in by_issuer[parent["subject_hash"]]:
                if child["depth"] is None:
                    child["depth"] = parent["depth"] + 1
                    nxt.append(child)
        frontier = nxt

    orphans = [c for c in certs.values() if c.get("depth") is None]
    if orphans:
        lines = "\n".join(f"  {c['subject']}\n    issued by {c['issuer']}" for c in orphans)
        raise SystemExit(
            "error: the archive is no longer closed under issuance; these "
            f"certificates have no issuer in it:\n{lines}\n"
            "Re-read the ITI repository page: the Cadeia Vigente may have been "
            "split, or a root may now be published separately."
        )


def collect() -> list[dict]:
    archive = download()
    found: dict[str, dict] = {}
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        for name in z.namelist():
            if name.endswith("/"):
                continue
            der = pem_to_der(z.read(name))
            digest = hashlib.sha256(der).hexdigest()
            if digest in found:
                continue
            t = text(der)
            not_before, not_after = validity_unix(der)
            sigalg = re.search(r"Signature Algorithm:\s*(\S+)", t)
            found[digest] = {
                "der": der,
                "sha256": digest,
                "depth": None,
                "subject": field(der, "-subject"),
                "issuer": field(der, "-issuer"),
                "subject_hash": name_hash(der, "-subject_hash"),
                "issuer_hash": name_hash(der, "-issuer_hash"),
                "mappings": has_policy_mappings(t),
                "policies": policy_oids_from_der(der),
                "not_before": not_before,
                "not_after": not_after,
                "sigalg": sigalg.group(1) if sigalg else "",
                "text": t,
            }
    if not found:
        raise SystemExit("error: the archive held no certificates")
    assign_depths(found)
    return sorted(found.values(), key=lambda c: (c["depth"], c["sha256"]))


def render(certs: list[dict]) -> tuple[str, str]:
    pem = "\n".join(to_pem(c["der"]) for c in certs) + "\n"
    cols = [
        "index",
        "sha256",
        "depth",
        "not_before",
        "not_after",
        "sigalg",
        "policy_mappings",
        "policy_oids",
        "subject",
        "issuer",
    ]
    lines = ["\t".join(cols)]
    for i, c in enumerate(certs):
        lines.append(
            "\t".join(
                [
                    str(i),
                    c["sha256"],
                    str(c["depth"]),
                    str(c["not_before"]),
                    str(c["not_after"]),
                    c["sigalg"],
                    c["mappings"],
                    c["policies"],
                    c["subject"],
                    c["issuer"],
                ]
            )
        )
    return pem, "\n".join(lines) + "\n"



def census(certs: list[dict]) -> None:
    """Print what a profile check should know, so the docstring stays checkable."""
    by_depth: dict[int, int] = {}
    for c in certs:
        by_depth[c["depth"]] = by_depth.get(c["depth"], 0) + 1
    print(
        f"{len(certs)} CA certificates: "
        + ", ".join(f"depth {d}: {n}" for d, n in sorted(by_depth.items()))
    )
    for label, marker in (
        ("policyMappings", "X509v3 Policy Mappings"),
        ("policyConstraints", "X509v3 Policy Constraints"),
        ("nameConstraints", "X509v3 Name Constraints"),
        ("inhibitAnyPolicy", "X509v3 Inhibit Any Policy"),
        ("certificatePolicies", "X509v3 Certificate Policies"),
    ):
        print(f"{sum(1 for c in certs if marker in c['text'])} of {len(certs)} carry {label}")

    sigalgs: dict[str, int] = {}
    for c in certs:
        sigalgs[c["sigalg"]] = sigalgs.get(c["sigalg"], 0) + 1
    print("signature algorithms: " + ", ".join(f"{k}: {v}" for k, v in sorted(sigalgs.items())))

    non_ascii = [c for c in certs if not c["subject"].isascii()]
    print(f"{len(non_ascii)} of {len(certs)} have non-ASCII in the subject DN")

    no_bc = [c for c in certs if "X509v3 Basic Constraints" not in c["text"]]
    soft_bc = [c for c in certs if re.search(r"Basic Constraints: *\n", c["text"])]
    not_ca = [c for c in certs if "CA:FALSE" in c["text"]]
    no_ku = [c for c in certs if "X509v3 Key Usage" not in c["text"]]
    no_sign = [
        c
        for c in certs
        if (m := re.search(r"Key Usage:.*\n\s*(.+)", c["text"]))
        and "Certificate Sign" not in m.group(1)
    ]
    flagged = False
    for label, group in (
        ("no basicConstraints at all", no_bc),
        ("basicConstraints not critical", soft_bc),
        ("cA=FALSE", not_ca),
        ("no keyUsage at all", no_ku),
        ("keyUsage without keyCertSign", no_sign),
    ):
        if group:
            flagged = True
            print(f"profile: {len(group)} with {label}:")
            for c in group:
                print(f"  [{c['depth']}] {c['subject']}")
    if not flagged:
        print("profile: nothing flagged")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="compare against the committed fixtures")
    args = ap.parse_args()

    certs = collect()
    pem, tsv = render(certs)
    files = {
        f"{STORE}-cas.pem": pem.encode("utf-8"),
        f"{STORE}-cas.tsv": tsv.encode("utf-8"),
    }

    if args.check:
        drifted = []
        for name, want in files.items():
            path = HERE / name
            if not path.exists():
                drifted.append(f"{name}: not committed")
            elif path.read_bytes() != want:
                drifted.append(f"{name}: differs from the published data")
        if drifted:
            print(f"{STORE} has drifted from the committed fixtures:", file=sys.stderr)
            for d in drifted:
                print(f"  {d}", file=sys.stderr)
            print(
                f"\nRe-run this script without --check, read the {STORE}-cas.tsv diff,\n"
                "and commit it. ITI accrediting or retiring a CA is a reviewed\n"
                "change, not a failure.",
                file=sys.stderr,
            )
            return 1
        print(f"{STORE} matches the committed fixtures ({len(certs)} CA certificates)")
        return 0

    for name, data in files.items():
        (HERE / name).write_bytes(data)
    census(certs)
    return 0


if __name__ == "__main__":
    sys.exit(main())
