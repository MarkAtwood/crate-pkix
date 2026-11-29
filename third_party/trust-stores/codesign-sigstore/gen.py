#!/usr/bin/env python3
"""Vendor Sigstore's public-good CA certificates as a keyless-signing corpus.

WHO PUBLISHES THIS

Sigstore is a Linux Foundation project running a free, public signing
service for software artifacts. Its model is unlike every other
publisher in this directory: there are no long-lived signing
certificates and no enrolment. A signer authenticates to an OIDC
provider -- GitHub Actions, Google, GitLab -- and Fulcio, the CA, issues
a certificate valid for minutes that binds the ephemeral key to the
identity the OIDC token asserted. The signature is logged to Rekor, a
transparency log, and countersigned by a timestamp authority, so a
verifier can establish that the signature existed while the certificate
was valid without the certificate outliving the act of signing.

Two CA hierarchies carry that: Fulcio's, which issues the signing
certificates, and the timestamp authority's.

PUBLICATION POINTS

Both services serve their own chain, unauthenticated, as PEM:

  https://fulcio.sigstore.dev/api/v1/rootCert
  https://timestamp.sigstore.dev/api/v1/timestamp/certchain

Confirmed live at the time of writing: Fulcio answered 200,
`application/pem-certificate-chain`, 1531 bytes, two certificates
(`O=sigstore.dev, CN=sigstore` and `CN=sigstore-intermediate`); the TSA
answered 200, `application/pem-certificate-chain`, 1519 bytes, two
certificates (`CN=sigstore-tsa` and `CN=sigstore-tsa-selfsigned`).

WHAT WAS LOOKED FOR AND NOT FOUND

Sigstore's canonical distribution for all of this is a TUF repository,
whose `trusted_root.json` target bundles the Fulcio, Rekor, CTFE and
TSA material in one signed document. That would be the right thing to
fetch, and it could not be fetched. Measured, from this egress:

  https://tuf-repo-cdn.sigstore.dev/targets/trusted_root.json
      404, `application/xml`, 127 bytes
  https://tuf-repo-cdn.sigstore.dev/targets/13.trusted_root.json
      404, `application/xml`, 127 bytes
  https://tuf-repo-cdn.sigstore.dev/root.json
      404, `application/xml`, 127 bytes

TUF targets are addressed by a hash- or version-prefixed name that a
client learns by walking the signed metadata chain from a pinned root,
and guessing the prefix is not walking it. Writing a TUF client is out
of scope for a fixture generator, so this store uses the two service
endpoints above, which serve the same certificates without the signed
wrapper, and says so rather than implying a provenance it does not
have.

Two other endpoints were probed and are not usable here:

  https://rekor.sigstore.dev/api/v1/log/publicKey
      200, `application/x-pem-file`, 178 bytes -- a bare
      SubjectPublicKeyInfo, not a certificate. Rekor's log key is not
      certified, so there is nothing for a certificate corpus to hold.
  https://fulcio.sigstore.dev/api/v1/log/publicKey
      404, `application/json`, 45 bytes.

`https://fulcio.sigstore.dev/api/v2/trustBundle` answers 200 with the
same two Fulcio certificates wrapped in JSON; the v1 PEM endpoint is
used because it needs no format assumption.

INTEGRITY

There is no publisher signature over either chain -- that is what the
TUF repository would have provided. What this script can check, it
does, and the checks are not weak:

  1. Each chain is required to be internally complete and to verify
     with `openssl verify` against the self-signed certificate it ends
     at. A substituted intermediate fails.
  2. Both roots are pinned by SHA-256 (PINNED_ROOTS). With no signed
     manifest, the pins are the only thing standing between this store
     and an endpoint that starts serving something else, and they are
     cheap because a root rotation is rare and reviewable: the Fulcio
     root in hand runs 2021-10-07 to 2031-10-05 and the TSA root
     2025-04-08 to 2035-04-06, both read off the certificates. A
     changed root is an integrity failure, not drift: exit 2, and the
     operator reads what Sigstore published before touching the
     constant.

Exit statuses:

  0  the committed fixtures match the publisher
  1  ordinary drift -- an intermediate rotated
  2  integrity failure -- a pinned root changed, or a chain did not
     verify against its own root

WHAT IS COLLECTED

Four certificates: the two Fulcio and the two TSA. Deduplicated by
SHA-256, sorted by (depth, SHA-256).

Three are CAs. One is not: `CN=sigstore-tsa` carries no
basicConstraints at all, `keyUsage` of digitalSignature only, and a
*critical* extendedKeyUsage of id-kp-timeStamping. It is the TSA's
signing certificate, an end-entity served from an endpoint named
`certchain`, and it is kept rather than filtered because a corpus whose
whole purpose is to exercise a trust-anchor profile check should
contain the certificate that profile must refuse. It is the only
non-CA certificate in this store; the TSV's `depth` of 1 and the
absence of basicConstraints are both visible in the data.

WHAT IS NOT HERE, AND THIS IS THE IMPORTANT PARAGRAPH

The Fulcio leaf certificates are not here, and they are where
everything distinctive about Sigstore's X.509 usage lives. The list
below is from Sigstore's own OID documentation rather than from
anything this script fetched -- it could not fetch a leaf, which is the
point of the paragraph -- so read it as the reason the store stops
where it does, not as a measurement:

  - the OIDC identity extensions on the 1.3.6.1.4.1.57264.1.*
    arc -- issuer, workflow trigger, repository, commit SHA, runner
    environment -- Sigstore's own private arc, for which no other
    publisher in this directory has an analogue;
  - subjectAltName as an rfc822Name or a URI rather than a dNSName,
    carrying an email address or a workflow identity;
  - the SCT embedded by Fulcio's certificate transparency log;
  - a ten-minute validity window.

None of that is reachable as a fixture. Fulcio issues those
certificates on demand to an authenticated caller and publishes no
archive of them; they survive only inside Rekor log entries and inside
signature bundles attached to artifacts. A Rekor entry could be
fetched, but the only ways to name one are by log index or UUID, and
either choice makes the corpus a snapshot of whatever happened to be in
the log that day -- which is exactly the non-determinism `--check`
exists to detect. So this store holds the CAs and this paragraph holds
the explanation. None of the four certificates here carries a
1.3.6.1.4.1.57264.* extension; checked, not assumed.

If a leaf corpus is ever wanted, the honest way to get one is a
committed fixture captured once by hand with its provenance recorded,
not a generator pretending to a reproducible fetch.

WHY THIS STORE IS WORTH VENDORING

It is four certificates, and three of the four are findings:

  - `CN=sigstore-intermediate` asserts extendedKeyUsage of
    id-kp-codeSigning, *non-critical*, on a CA certificate with
    pathLenConstraint 0. So this is the EKU-chaining case in its
    cleanest published form: a CA that names the single purpose its
    subordinates may be used for, in an extension RFC 5280 §4.2.1.12
    describes only for end-entity certificates and says nothing
    normative about for CAs.
  - `CN=sigstore-tsa` asserts id-kp-timeStamping *critically* on a
    certificate with no basicConstraints. A profile check that reads
    criticality has to handle both that and the non-critical EKU above
    in the same four-certificate file.
  - Every DN in the store has exactly two attributes -- `O` and `CN` --
    with no country, no locality and no organizational unit. A path
    builder that assumes name ordering or a populated `C` meets the
    minimal case here.
  - All four are ECDSA P-384 with ecdsa-with-SHA384, which makes this
    the only store in this directory with no RSA in it at all.

PROFILE NONCONFORMANCE TO EXPECT

Measured over all four, at a pinned clock of 2026-11-28:

  - `CN=sigstore-tsa` carries no basicConstraints extension. Everything
    else carries it critical.
  - keyUsage is present on all four, critical on all four.
  - No weak hash: all four are ecdsa-with-SHA384, all four in window.
  - Subject DN attribute string types: PrintableString throughout, 8
    attributes over 4 certificates. Pure ASCII.
  - `CN=sigstore` (the Fulcio root) asserts CA:TRUE with no
    pathLenConstraint; `CN=sigstore-tsa-selfsigned` asserts
    pathLenConstraint 0 on a root, so the TSA hierarchy forbids a tier
    it does not have.
  - No certificatePolicies anywhere, so `policy_oids` is empty on every
    row -- which for this store is a fact about Sigstore, not an
    artifact of the scan. Sigstore expresses what a certificate means
    through the OIDC identity extensions on the leaf, not through
    policy OIDs on the CA.

A VENDORED CORPUS OF REAL CERTIFICATES EXPIRES

The Fulcio pair runs to 2031 and the TSA pair to 2035, so nothing here
is close to expiry. The TSV still carries `not_before` and `not_after`
as Unix seconds and `sigalg`, because every store in this directory
does and a test that pins its own clock has to be able to partition
this one the same way.

DETERMINISM

Output is sorted by (depth, SHA-256 fingerprint), never by the order the
endpoints serve the chains in, so unchanged services produce a
byte-identical file and `--check` can treat any difference as real
drift. Which endpoint a certificate came from is not recorded, because
it is derivable -- the two hierarchies share no DN -- and because a
service that starts serving its chain from a different path should not
change the data file.

USAGE

  gen.py            fetch, verify and rewrite the fixtures
  gen.py --check    fetch, verify and compare against the committed
                    fixtures, exiting non-zero on any difference

`--check` exists so the drift job and the generator cannot disagree
about where the data comes from. Sigstore rotating an intermediate is
not a repository bug, so drift is a reviewed diff rather than a failure
to paper over: re-run without --check, read what moved, commit.

Standard library plus the `openssl` CLI only.
"""

import argparse
import base64
import calendar
import datetime
import hashlib
import pathlib
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

# Shared with the other stores under this directory: a reader addresses
# these columns by name across stores, so what is derived from OpenSSL's
# text output has to mean the same thing in every one of them. Isolated
# mode drops this script's own directory from sys.path, hence the parent.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from tsvcommon import COLUMNS, has_policy_mappings, policy_oids_from_der

HERE = pathlib.Path(__file__).resolve().parent
STORE = "codesign-sigstore"

#: The two chains, each served as PEM by the service that uses it.
CHAIN_URLS = [
    "https://fulcio.sigstore.dev/api/v1/rootCert",
    "https://timestamp.sigstore.dev/api/v1/timestamp/certchain",
]

#: The self-signed certificate each chain must terminate at, by SHA-256.
#: There is no publisher signature over either chain, so these are the whole
#: of this store's external integrity. A mismatch is exit 2, not drift: read
#: what the endpoint is now serving before changing a line of this.
#:
#:   O=sigstore.dev, CN=sigstore              -- Fulcio root, 2021-2031
#:   O=sigstore.dev, CN=sigstore-tsa-selfsigned -- TSA root, 2025-2035
PINNED_ROOTS = {
    "3ba7b6cc4e95469d4d334b49cb257ad8537076fa84b0ca87ff4ecfe6a54680c1": "CN=sigstore",
    "2aca8fea5d3ce48b01cc77076293c280e6c23ffe44034757ee7833ca9f45d633": "CN=sigstore-tsa-selfsigned",
}

#: Sigstore's private arc, which carries the OIDC identity on Fulcio leaves.
#: Checked for here so that WHAT IS NOT HERE stays a measured claim: if an
#: extension on this arc ever turns up on a CA certificate, the run says so.
SIGSTORE_ARC = "1.3.6.1.4.1.57264."

AGENT = "pkix-fixture-fetch"
# A corpus that silently shrinks because one request failed would make
# --check report drift that is not drift. Retry before giving up.
ATTEMPTS = 3
BACKOFF_SECONDS = 2.0

EXIT_OK, EXIT_DRIFT, EXIT_INTEGRITY = 0, 1, 2


class Integrity(Exception):
    """A pinned root changed, or a chain did not verify against its own root."""


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": AGENT})
    for attempt in range(1, ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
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


def pem_ders(blob: bytes, url: str) -> list[bytes]:
    """Every certificate in a PEM chain, as DER, in the order served."""
    out = []
    for block in re.findall(
        rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", blob, re.S
    ):
        b64 = b"".join(l for l in block.splitlines() if not l.startswith(b"-----"))
        out.append(base64.b64decode(b64))
    if not out:
        raise SystemExit(f"error: {url}: served no PEM certificates")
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


def verify_chain(ders: list[bytes], url: str) -> str:
    """Check one chain terminates at a pinned self-signed root and verifies.

    Returns the pinned root's SHA-256. Raises Integrity on either failure.
    """
    roots = [
        d
        for d in ders
        if field(d, "-subject") == field(d, "-issuer")
    ]
    if len(roots) != 1:
        raise Integrity(
            f"{url} served {len(roots)} self-signed certificates, expected exactly 1"
        )
    digest = hashlib.sha256(roots[0]).hexdigest()
    if digest not in PINNED_ROOTS:
        raise Integrity(
            f"{url} now terminates at an unpinned root:\n"
            f"    {digest}  ({field(roots[0], '-subject')})\n"
            f"    pinned: {', '.join(f'{k[:16]}... {v}' for k, v in PINNED_ROOTS.items())}\n"
            "    This is a rotated or substituted root, not an intermediate\n"
            "    rotation. Confirm what Sigstore has published before updating\n"
            "    PINNED_ROOTS."
        )
    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        (td / "root.pem").write_bytes(openssl(["x509", "-inform", "DER"], roots[0]))
        (td / "all.pem").write_bytes(
            b"".join(openssl(["x509", "-inform", "DER"], d) for d in ders)
        )
        for der in ders:
            if der == roots[0]:
                continue
            (td / "leaf.pem").write_bytes(openssl(["x509", "-inform", "DER"], der))
            r = subprocess.run(
                [
                    "openssl", "verify",
                    "-CAfile", str(td / "root.pem"),
                    "-untrusted", str(td / "all.pem"),
                    str(td / "leaf.pem"),
                ],
                capture_output=True,
            )
            if r.returncode != 0:
                raise Integrity(
                    f"{url}: {field(der, '-subject')} does not verify against the\n"
                    f"    chain's own root:\n"
                    f"    {r.stdout.decode()[:200].strip()} {r.stderr.decode()[:200].strip()}"
                )
    return digest


def assign_depths(certs: list[dict]) -> None:
    """0 for a self-signed certificate, otherwise one more than its issuer's."""
    by_subject = {c["subject"]: 0 for c in certs if c["subject"] == c["issuer"]}
    for c in certs:
        c["depth"] = 0 if c["subject"] == c["issuer"] else None
    changed = True
    while changed:
        changed = False
        for c in certs:
            if c["depth"] is not None or c["issuer"] not in by_subject:
                continue
            c["depth"] = by_subject[c["issuer"]] + 1
            by_subject.setdefault(c["subject"], c["depth"])
            changed = True
    for c in certs:
        if c["depth"] is None:
            c["depth"] = 0


def collect() -> tuple[list[dict], list[str]]:
    found: dict[str, dict] = {}
    anchors = []
    for url in CHAIN_URLS:
        ders = pem_ders(fetch(url), url)
        anchors.append(verify_chain(ders, url))
        for der in ders:
            digest = hashlib.sha256(der).hexdigest()
            if digest in found:
                continue
            t = text(der)
            if SIGSTORE_ARC in t:
                print(
                    f"note: {field(der, '-subject')} carries an extension on Sigstore's\n"
                    f"      private arc {SIGSTORE_ARC}*, which the header says does not\n"
                    "      occur on a CA certificate. Re-read WHAT IS NOT HERE.",
                    file=sys.stderr,
                )
            not_before, not_after = validity_unix(der)
            sigalg = re.search(r"Signature Algorithm:\s*(\S+)", t)
            found[digest] = {
                "der": der,
                "sha256": digest,
                "depth": None,
                "subject": field(der, "-subject"),
                "issuer": field(der, "-issuer"),
                "mappings": has_policy_mappings(t),
                "policies": policy_oids_from_der(der),
                "not_before": not_before,
                "not_after": not_after,
                "sigalg": sigalg.group(1) if sigalg else "",
            }
    if len(anchors) != len(PINNED_ROOTS) or set(anchors) != set(PINNED_ROOTS):
        raise Integrity(
            "the two chains did not between them terminate at both pinned roots:\n"
            f"    reached: {', '.join(sorted(anchors))}\n"
            f"    pinned:  {', '.join(sorted(PINNED_ROOTS))}"
        )
    certs = list(found.values())
    assign_depths(certs)
    certs.sort(key=lambda c: (c["depth"], c["sha256"]))
    return certs, anchors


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
        certs, _anchors = collect()
    except Integrity as e:
        print(f"INTEGRITY FAILURE: {e}", file=sys.stderr)
        return EXIT_INTEGRITY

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
                "Sigstore's published CA certificates have drifted from the committed "
                "fixtures:",
                file=sys.stderr,
            )
            for d in drifted:
                print(f"  {d}", file=sys.stderr)
            print(
                f"\nRe-run this script without --check, read the {STORE}-cas.tsv diff,\n"
                "and commit it. An intermediate rotation is a reviewed change, not a\n"
                "failure to paper over. Both pinned roots were reached and both chains\n"
                "verified, so the data is authentic.",
                file=sys.stderr,
            )
            return EXIT_DRIFT
        print(f"Sigstore's CAs match the committed fixtures ({len(certs)} certificates)")
        return EXIT_OK

    for name, data in files.items():
        (HERE / name).write_bytes(data)
    cas = sum(1 for c in certs if "X509v3 Basic Constraints" in text(c["der"]))
    print(f"verified and wrote {len(certs)} Sigstore certificates")
    print("  both chains verified against their pinned roots")
    print(f"  {cas} of {len(certs)} carry basicConstraints")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
