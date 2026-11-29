#!/usr/bin/env python3
"""Vendor the US ECA PKI CA bundle as a validation corpus.

WHAT THIS PUBLISHER IS

The External Certification Authority programme is the DoD-approved PKI
for people and systems outside the Department: contractors, vendors and
other partners who need to interoperate with DoD relying parties but
cannot hold a Common Access Card. Unlike the DoD PKI, the ECA is not run
by the government. Commercial vendors operate the issuing CAs under
government policy and audit -- currently IdenTrust and WidePoint -- while
the roots, ECA Root CA 4 and ECA Root CA 5, are US Government roots.

Its CA certificates are published by the same DoD PKE team, in the same
DoD Cyber Exchange library and with the same integrity artifact as the
DoD PKI bundle.

PUBLICATION POINT

The DoD Cyber Exchange PKI-PKE document library lists this bundle as

  "PKI CA Certificate Bundles: PKCS#7 for ECA PKI Only"

and links it at the unversioned URL in BUNDLE_URL below. The URL is
stable across releases; the version appears only in the names of the
members inside the zip (v5.12 at the time of writing, dated 2025-02-28,
superseding the v5.11 that the library listed in January 2025). So this
script discovers the member names from the archive rather than encoding
a version, and a routine release is picked up without editing it.

Note on finding it: as of late 2026 the Cyber Exchange HTML pages
redirect to a SAML login at sts1.auth.nduf.deas.mil, so the library page
itself cannot be read unauthenticated. The download host
dl.dod.cyber.mil serves the artifacts with no authentication. The label
above and the URL were read off an archived copy of the library page;
they are the publisher's own, not inferred from the URL shape.

The programme is also fronted by its operators' own sites, which carry
enrolment and support material rather than bundled CA certificates. The
Cyber Exchange copy is the one that ships a machine-checkable archive
with a signature over it, so it is the one used here.

WHY THIS STORE IS WORTH VENDORING ALONGSIDE THE DoD PKI

It is small -- ten certificates -- and it is the DoD policy framework
rendered by somebody else's CA software. That makes it a cheap control
on the DoD corpus next to it:

  - Multiple independent operators under one government root. The
    subject DNs put a commercial operator's name inside the government
    namespace (CN=IdenTrust ECA S23 and CN=WidePoint ECA 8 both under
    O=U.S. Government, OU=ECA), and the two roots have overlapping but
    non-identical operator sets. The DoD hierarchy has a single operator,
    so name-chaining and issuer-selection logic that happens to work
    when one operator issues everything is tested differently here.
  - The same §6.1 shapes as the DoD store, independently produced: all
    eight subordinates assert policyConstraints with
    requireExplicitPolicy:0 and pathLenConstraint:0, over fourteen
    distinct ECA policy OIDs under 2.16.840.1.101.3.2.1.12. Agreement
    between two operator populations is evidence the shape is the
    programme's policy rather than one vendor's CA software.
  - RSA only, at two hash strengths (sha256 and sha384 with RSA), where
    the DoD store mixes in ECDSA P-384. A pair of corpora that differ in
    exactly one axis is more useful than either alone.

Like the DoD store it carries no policyMappings and no inhibitAnyPolicy:
these are single-rooted hierarchies with nothing to map onto. The
Federal PKI corpus covers mapping.

A CONFORMANCE NOTE WORTH KEEPING

Every subordinate here marks policyConstraints NON-critical, exactly as
the DoD subordinates do. RFC 5280 §4.2.1.11 says "Conforming CAs MUST
mark this extension as critical". So two separate commercial operators,
under government audit, both emit certificates that violate that MUST.
They are retained rather than filtered: a validator has to process
policyConstraints whether or not the criticality bit is what the RFC
demands, and two independent populations agreeing is stronger evidence
that the lenient reading is the one matching deployed reality than one
population would be.

WHAT IS COLLECTED

The all-CA DER PKCS#7 member of the bundle, which holds both roots and
all eight subordinates. The per-root members carry subsets of the same
certificates and add nothing. End-entity certificates are issued to
people and systems and are not published, so a path here ends at a CA.

Depth is computed from issuer/subject linkage, not from the member file
a certificate came in: 0 for a self-signed root, otherwise one more than
its issuer's depth. The ECA hierarchy is currently flat -- every
subordinate is issued directly by a root -- so the column is 0 or 1
today, but the computation generalises if a tier is added.

A VENDORED CORPUS OF REAL CERTIFICATES EXPIRES

Every certificate here has a real validity window and some have already
fallen out of it while staying in the published bundle: IdenTrust ECA S22
and S22C expired in May 2025 and the programme still ships them. A test
that validated against the system clock would therefore pass or fail on
a date nobody chose. So the TSV carries `not_before` and `not_after` as
Unix seconds and a test pins its own clock and partitions the corpus by
what is in window at that clock. It also carries `sigalg`, so a
certificate signed with an algorithm this workspace does not implement
is distinguished from one that fails to verify.

INTEGRITY

The bundle ships `<name>.sha256`, which despite the extension is a DER
CMS object: a signed payload listing the SHA-256 of each member,
countersigned by the DoD PKE code-signing credential -- the same DoD
credential that signs the DoD PKI bundle, not an ECA one. The
publisher's own README documents verifying it with `openssl smime
-verify`.

Verifying it with the shipped chain file as the trust anchor, as the
README's command literally does, is circular -- the chain travels inside
the archive being checked. The README closes that loop with a manual
step: confirm the root's SHA-1 fingerprint against the value DISA
publishes at crl.disa.mil. This script closes it mechanically instead,
by pinning the signing root's SHA-256 (PINNED_SIGNING_ROOT_SHA256) and
making that pinned certificate the only trust anchor, with anything else
in the shipped chain supplied as an untrusted intermediate. A substituted
chain then fails rather than verifying against itself.

The ECA archive's chain file holds only the root, so the intermediate
that issued the signer is taken from the CMS object's own certificate
set -- which is sound precisely because the root above it is pinned.

Exit statuses are distinct on purpose:

  0  the committed fixtures match the publisher
  1  ordinary drift -- a CA was added, rotated or removed
  2  integrity failure -- the pinned signing root changed, the CMS
     signature did not verify, or a member's hash did not match
  3  the payload is authentic but the signing certificate is outside its
     validity window

2 is separated from 1 because a bad hash means tampering or a changed
signing key, not a CA rotation, and wants investigating rather than
regenerating. 3 is separated from 2 because it is neither: the DoD PKE
signing credentials in use at the time of writing expire 2026-12-03, and
a signer expiring is a predictable publisher-side event that says nothing
about whether the bytes are intact.

DETERMINISM

Output is sorted by (depth, SHA-256 fingerprint), never by the order
certificates appear in the bundle, so an unchanged ECA PKI produces a
byte-identical file and `--check` can treat any difference as real drift.

USAGE

  gen.py            fetch, verify and rewrite the fixtures
  gen.py --check    fetch, verify and compare against the committed
                    fixtures, exiting non-zero on any difference

`--check` exists so the drift job and the generator cannot disagree
about where the data comes from. A certificate authority rotating a CA
is not a repository bug, so drift is a reviewed diff rather than a
failure to paper over: re-run without --check, read what moved, commit.
"""


import argparse
import base64
import calendar
import datetime
import hashlib
import io
import pathlib
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

# Shared with the other stores under this directory: a reader addresses
# these columns by name across stores, so what is derived from OpenSSL's
# text output has to mean the same thing in every one of them. Isolated
# mode drops this script's own directory from sys.path, hence the parent.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from tsvcommon import COLUMNS, has_policy_mappings, policy_oids_from_der

HERE = pathlib.Path(__file__).resolve().parent
STORE = "eca"

# The DoD Cyber Exchange PKI-PKE document library entry "PKI CA Certificate
# Bundles: PKCS#7 for ECA PKI Only". Unversioned by the publisher's choice.
BUNDLE_URL = "https://dl.dod.cyber.mil/wp-content/uploads/pki-pke/zip/unclass-certificates_pkcs7_ECA.zip"

# DoD Root CA 6, the anchor of the DoD PKE code-signing credential that signs
# the bundle's .sha256 payload -- the ECA bundle is signed by a DoD
# credential, not an ECA one. Pinned so the signature check does not rest on
# the chain file shipped inside the archive it is checking. The publisher
# prints this certificate's SHA-1 in the README of both the DoD and ECA
# bundles, as the value to confirm against DISA's own repository:
#   SHA1 D3:7E:CF:61:C0:B4:ED:88:68:1E:F3:63:0C:4E:2F:C7:87:B3:7A:EF
# If this constant stops matching, the DoD PKE signing root has changed.
# Confirm the new one against crl.disa.mil before touching this line.
PINNED_SIGNING_ROOT_SHA256 = "2a5e41aca93df7cc496d2369b7a0a037045d502f1abaaf76975fc07c6660cf93"

AGENT = "pkix-fixture-fetch"
# A corpus that silently shrinks because one request failed would make
# --check report drift that is not drift. Retry before giving up.
ATTEMPTS = 3
BACKOFF_SECONDS = 2.0

# Exit statuses; see the module docstring.
EXIT_OK, EXIT_DRIFT, EXIT_INTEGRITY, EXIT_SIGNER_VALIDITY = 0, 1, 2, 3


class Integrity(Exception):
    """The bundle's own integrity artifact did not check out."""


class SignerValidity(Exception):
    """The payload is authentic but the signing certificate is out of window."""


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": AGENT})
    for attempt in range(1, ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(req, timeout=180) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            # A 4xx is an answer, not a glitch; retrying will not change it.
            if 400 <= e.code < 500:
                raise SystemExit(f"error: {url}: HTTP {e.code}")
            last = f"HTTP {e.code}"
        except (urllib.error.URLError, OSError) as e:
            last = f"{type(e).__name__}: {str(e)[:120]}"
        if attempt < ATTEMPTS:
            time.sleep(BACKOFF_SECONDS * attempt)
    raise SystemExit(f"error: {url}: gave up after {ATTEMPTS} attempts: {last}")


def openssl(args: list[str], data: bytes | None = None) -> bytes:
    r = subprocess.run(["openssl", *args], input=data, capture_output=True)
    if r.returncode != 0:
        raise RuntimeError(f"openssl {' '.join(args)}: {r.stderr.decode()[:200]}")
    return r.stdout


def members(zf: zipfile.ZipFile) -> dict[str, bytes]:
    """Every regular file in the archive, keyed by basename.

    The archive wraps its files in a single version-named directory, so the
    basename is what the signed payload lists and what callers want.
    """
    out = {}
    for info in zf.infolist():
        if info.is_dir():
            continue
        out[info.filename.rsplit("/", 1)[-1]] = zf.read(info)
    return out


def find_all_ca_bundle(files: dict[str, bytes]) -> tuple[str, bytes]:
    """The DER PKCS#7 member holding every CA, found by shape not by name.

    The publisher's naming has changed case and separators between releases
    (`...DoD.der.p7b` here, `..._eca_der.p7b` in the sibling ECA bundle), so
    selection is by content: a `.p7b` that is DER (starts with a SEQUENCE tag)
    and is not one of the per-root subsets.
    """
    cands = [
        (n, b)
        for n, b in files.items()
        if n.lower().endswith(".p7b") and "root_ca" not in n.lower() and b[:1] == b"\x30"
    ]
    if len(cands) != 1:
        raise Integrity(
            f"expected exactly one DER all-CA .p7b member, found {len(cands)}: "
            + ", ".join(sorted(n for n, _ in cands))
        )
    return cands[0]


def verify_integrity(files: dict[str, bytes], bundle_name: str) -> str:
    """Check the signed .sha256 payload, anchored on the pinned signing root.

    Returns the payload text. Raises Integrity or SignerValidity.
    """
    sigs = [n for n in files if n.lower().endswith(".sha256")]
    chains = [n for n in files if n.lower().endswith(".pem") and "chain" in n.lower()]
    if len(sigs) != 1 or len(chains) != 1:
        raise Integrity(
            f"expected one .sha256 and one chain .pem member, found {sigs} and {chains}"
        )
    signed, chain = files[sigs[0]], files[chains[0]]

    # Split the shipped chain: its first certificate must be the pinned root,
    # and only that one is trusted. Any further certificates are offered as
    # untrusted intermediates, so a substituted chain cannot vouch for itself.
    blocks = re.findall(
        rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", chain, re.S
    )
    if not blocks:
        raise Integrity(f"{chains[0]} holds no certificates")
    root_der = openssl(["x509", "-outform", "DER"], blocks[0])
    got = hashlib.sha256(root_der).hexdigest()
    if got != PINNED_SIGNING_ROOT_SHA256:
        subject = openssl(["x509", "-noout", "-subject"], blocks[0]).decode().strip()
        raise Integrity(
            "the bundle's signing root is not the pinned one.\n"
            f"    pinned:  {PINNED_SIGNING_ROOT_SHA256}\n"
            f"    shipped: {got}  ({subject})\n"
            "    This is a changed signing key or a tampered archive, not a CA\n"
            "    rotation. Confirm the new root against crl.disa.mil before\n"
            "    updating PINNED_SIGNING_ROOT_SHA256."
        )

    with tempfile.TemporaryDirectory() as td:
        anchor = pathlib.Path(td) / "anchor.pem"
        anchor.write_bytes(blocks[0] + b"\n")
        cmd = ["smime", "-verify", "-inform", "DER", "-CAfile", str(anchor)]
        # Only when the shipped chain carries more than the root. OpenSSL
        # rejects an empty -certfile, and the ECA archive ships the root alone:
        # there the signer's intermediate comes from the CMS object's own
        # certificate set, which is sound because the root above it is pinned.
        if len(blocks) > 1:
            inter = pathlib.Path(td) / "inter.pem"
            inter.write_bytes(b"\n".join(blocks[1:]) + b"\n")
            cmd += ["-certfile", str(inter)]
        r = subprocess.run(["openssl", *cmd], input=signed, capture_output=True)
        if r.returncode != 0:
            # Distinguish an expired or not-yet-valid signer, which is a
            # predictable publisher-side event, from a real signature failure.
            lax = subprocess.run(
                ["openssl", *cmd, "-no_check_time"], input=signed, capture_output=True
            )
            if lax.returncode == 0:
                raise SignerValidity(
                    "the signed payload is authentic, but the signing certificate\n"
                    "    is outside its validity window:\n"
                    f"    {r.stderr.decode()[:300].strip()}"
                )
            raise Integrity(
                "the CMS signature on the bundle's .sha256 did not verify against\n"
                "    the pinned DoD signing root:\n"
                f"    {r.stderr.decode()[:300].strip()}"
            )
        payload = r.stdout

    # The payload is CRLF-terminated; the publisher's README pipes it through
    # dos2unix before sha256sum for exactly this reason.
    listed: dict[str, str] = {}
    for line in payload.decode("utf-8", "replace").replace("\r", "").splitlines():
        parts = line.split()
        if len(parts) == 2:
            listed[parts[1].lstrip("*")] = parts[0].lower()
    if not listed:
        raise Integrity("the signed payload listed no file hashes")

    bad = []
    for name, want in listed.items():
        if name not in files:
            bad.append(f"{name}: signed for but absent from the archive")
        elif hashlib.sha256(files[name]).hexdigest() != want:
            bad.append(f"{name}: hash does not match the signed payload")
    if bad:
        raise Integrity("members do not match their signed hashes:\n    " + "\n    ".join(bad))

    # The signature is worthless here unless it actually covers the data this
    # script turns into a fixture.
    if bundle_name not in listed:
        raise Integrity(
            f"{bundle_name} is not covered by the signed payload, so its integrity\n"
            f"    is unverified. Signed members: {', '.join(sorted(listed))}"
        )
    return payload.decode("utf-8", "replace")


def p7_to_ders(blob: bytes) -> list[bytes]:
    """Split a PKCS#7 bundle into DER certificates via OpenSSL."""
    pem = openssl(["pkcs7", "-inform", "DER", "-print_certs"], blob).decode("utf-8", "replace")
    out = []
    for block in re.findall(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem, re.S
    ):
        b64 = "".join(l for l in block.splitlines() if not l.startswith("-----"))
        out.append(base64.b64decode(b64))
    return out


def text(der: bytes) -> str:
    return openssl(["x509", "-inform", "DER", "-noout", "-text"], der).decode("utf-8", "replace")


def field(der: bytes, flag: str) -> str:
    v = openssl(["x509", "-inform", "DER", "-noout", flag], der).decode("utf-8", "replace")
    return " ".join(v.split("=", 1)[1].split()) if "=" in v else ""


def validity_unix(der: bytes) -> tuple[int, int]:
    """notBefore and notAfter as Unix seconds, via OpenSSL's own parser."""
    out = openssl(["x509", "-inform", "DER", "-noout", "-dates"], der).decode()
    stamps = []
    for line in out.splitlines():
        _, _, value = line.partition("=")
        dt = datetime.datetime.strptime(value.strip(), "%b %d %H:%M:%S %Y %Z")
        stamps.append(calendar.timegm(dt.timetuple()))
    return stamps[0], stamps[1]


def depths(certs: list[dict]) -> None:
    """Set each certificate's `depth` from issuer/subject linkage.

    0 for a self-signed certificate, otherwise one more than its issuer's.
    Certificates whose issuer is not in the bundle keep depth 0; the docstring
    records that, and for this publisher it does not arise.
    """
    by_subject = {c["subject"]: c for c in certs}
    for c in certs:
        c["depth"] = 0 if c["subject"] == c["issuer"] else None
    for _ in range(len(certs)):
        for c in certs:
            if c["depth"] is None:
                parent = by_subject.get(c["issuer"])
                if parent is not None and parent["depth"] is not None:
                    c["depth"] = parent["depth"] + 1
    for c in certs:
        if c["depth"] is None:
            c["depth"] = 0


def collect() -> tuple[list[dict], str, str]:
    blob = fetch(BUNDLE_URL)
    try:
        zf = zipfile.ZipFile(io.BytesIO(blob))
    except zipfile.BadZipFile as e:
        raise SystemExit(f"error: {BUNDLE_URL} is not a zip archive: {e}")
    files = members(zf)
    bundle_name, bundle = find_all_ca_bundle(files)
    payload = verify_integrity(files, bundle_name)

    found: dict[str, dict] = {}
    for der in p7_to_ders(bundle):
        digest = hashlib.sha256(der).hexdigest()
        if digest in found:
            continue
        t = text(der)
        not_before, not_after = validity_unix(der)
        sigalg = re.search(r"Signature Algorithm:\s*(\S+)", t)
        found[digest] = {
            "der": der,
            "sha256": digest,
            "subject": field(der, "-subject"),
            "issuer": field(der, "-issuer"),
            "mappings": has_policy_mappings(t),
            "policies": policy_oids_from_der(der),
            "not_before": not_before,
            "not_after": not_after,
            "sigalg": sigalg.group(1) if sigalg else "",
        }
    certs = list(found.values())
    depths(certs)
    certs.sort(key=lambda c: (c["depth"], c["sha256"]))
    return certs, bundle_name, payload


def to_pem(der: bytes) -> str:
    b = base64.b64encode(der).decode()
    body = "\n".join(b[i : i + 64] for i in range(0, len(b), 64))
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----"


def render(certs: list[dict]) -> tuple[str, str]:
    pem = "\n".join(to_pem(c["der"]) for c in certs) + "\n"
    lines = ["\t".join(COLUMNS)]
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


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="compare against the committed fixtures")
    args = ap.parse_args()

    try:
        certs, bundle_name, _payload = collect()
    except Integrity as e:
        print(f"INTEGRITY FAILURE: {e}", file=sys.stderr)
        return EXIT_INTEGRITY
    except SignerValidity as e:
        print(f"SIGNER VALIDITY: {e}", file=sys.stderr)
        return EXIT_SIGNER_VALIDITY

    pem, tsv = render(certs)
    files = {f"{STORE}-cas.pem": pem.encode(), f"{STORE}-cas.tsv": tsv.encode()}

    if args.check:
        drifted = []
        for name, want in files.items():
            path = HERE / name
            if not path.exists():
                drifted.append(f"{name}: not committed")
            elif path.read_bytes() != want:
                drifted.append(f"{name}: differs from the published data")
        if drifted:
            print(
                f"ECA PKI data has drifted from the committed fixtures "
                f"(published bundle: {bundle_name}):",
                file=sys.stderr,
            )
            for d in drifted:
                print(f"  {d}", file=sys.stderr)
            print(
                f"\nRe-run this script without --check, read the {STORE}-cas.tsv diff,\n"
                "and commit it. A CA rotation is a reviewed change, not a failure.\n"
                "The bundle's signature verified, so the data is authentic.",
                file=sys.stderr,
            )
            return EXIT_DRIFT
        print(f"ECA PKI matches the committed fixtures ({len(certs)} CA certificates)")
        print(f"signed bundle member verified: {bundle_name}")
        return EXIT_OK

    for name, data in files.items():
        (HERE / name).write_bytes(data)
    by_depth: dict[int, int] = {}
    for c in certs:
        by_depth[c["depth"]] = by_depth.get(c["depth"], 0) + 1
    mapped = sum(1 for c in certs if c["mappings"] == "yes")
    print(f"verified and wrote {len(certs)} CA certificates from {bundle_name}")
    print("  " + ", ".join(f"depth {d}: {n}" for d, n in sorted(by_depth.items())))
    print(f"  {mapped} of {len(certs)} carry policyMappings")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
