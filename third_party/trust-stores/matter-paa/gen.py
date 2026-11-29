#!/usr/bin/env python3
"""Vendor the Matter Product Attestation Authority roots as a non-TLS corpus.

WHO PUBLISHES THIS

The Connectivity Standards Alliance runs Matter's device-attestation PKI.
Its trust anchors are Product Attestation Authority (PAA) certificates,
and the authoritative register of them is the CSA Distributed Compliance
Ledger -- a Cosmos SDK chain whose `pki` module holds every root a
Matter commissioner will accept. A root enters the set by an on-chain
proposal that a quorum of CSA members approves, and leaves it by
revocation, so the ledger carries both an approved set and a revoked
set rather than one list.

WHERE THE ENDPOINTS COME FROM

Not guessed. The CSA's own Matter SDK fetches its vendored PAA store
from the DCL REST API, and the script that does it names the host and
the three paths:

  https://github.com/project-chip/connectedhomeip
  credentials/fetch_paa_certs_from_dcl.py
  pinned at commit ce41b8fe2e07ed65bf76cfb0bef8512a27627d2d

In that file `PRODUCTION_NODE_URL_REST = "https://on.dcl.csa-iot.org"`
is MainNet, and `fetch_paa_certs()` reads
`/dcl/pki/root-certificates` for the approved set and
`/dcl/pki/certificates/{subject}/{subjectKeyId}` for each member. The
revoked path, `/dcl/pki/revoked-root-certificates`, is the same module's
counterpart query and answers with the same shape.

`subject` is the base64 of the certificate's DER subject and `subjectKeyId`
is colon-separated hex; both go in the path percent-encoded, because the
base64 alphabet includes `/` and `+`.

This reads the ledger directly rather than copying the SDK's checked-in
mirror under `credentials/production/paa-root-certs/`. The mirror is a
periodic snapshot of the same data, lags the ledger by a release, and
does not record which roots were revoked.

HOW A REFRESH NOTICES A REVOCATION

Revocation is a first-class ledger state, not an absence. A revoked root
moves out of `approvedRootCertificates` and into
`revokedRootCertificates`, so a refresh sees it twice: the PEM loses a
block, and the revoked count this script prints goes up. Only approved
roots are written to the PEM. The count is reported rather than vendored
because a revoked anchor is not something a trust store should hold, but
the number moving is the signal that a `--check` failure is a revocation
and not a rotation.

WHY THIS STORE IS WORTH VENDORING

Every other trust store in this workspace anchors TLS or, in the FPKI
case, federal identity. Matter anchors device attestation, a profile
written by the Alliance rather than CA/Browser Forum, and the
certificates look like it:

  - Most subject DNs carry Matter's own `vid` attribute, OID
    1.3.6.1.4.1.37244.2.1, holding the vendor ID as four hex digits.
    Nothing in the web PKI puts a vendor identifier in the DN, and a
    parser that assumes the DN is drawn from the RFC 5280 recommended
    attribute set meets it here. Nearly all encode it UTF8String, but at
    least one uses PrintableString, so a comparison that normalises on
    the assumption of a single encoding gets it wrong.
  - The profile is minimal by specification: Matter 1.0 section 6.2.2
    requires only basicConstraints, keyUsage and subjectKeyIdentifier,
    and forbids extendedKeyUsage on a PAA. So these are CA certificates
    with no EKU at all, which is the opposite of the browser-root shape
    where an EKU is near-universal.
  - Most are P-256 with ecdsa-with-SHA256, because the specification
    requires that curve for attestation. A corpus of browser roots is
    mostly RSA; this one is mostly EC.
  - Several assert notAfter 99991231235959Z, the RFC 5280 section 4.1.2.5
    "no well-defined expiration" GeneralizedTime. Matter uses it
    deliberately for anchors that must outlive the device. A validator
    that parses notAfter into a 32-bit or even a naive 64-bit local time
    has to survive the year 9999.

What this corpus is not is a source of malformed CA certificates. These
are issued by device vendors rather than by audited commercial CAs, so
the expectation going in was a conformance spread -- and there is none
on the basics. Measured at the time of writing, all 74 carry
basicConstraints critical with cA TRUE, all 74 carry keyUsage critical
including keyCertSign, all 74 carry subjectKeyIdentifier, all are v3,
and none has a serial that is zero, negative or over 20 octets. The
Matter certification process evidently enforces its own profile.

The interesting deviations are smaller. Roughly half assert
digitalSignature in a trust anchor's keyUsage alongside keyCertSign and
cRLSign, which buys nothing for an anchor. Roughly a sixth omit
authorityKeyIdentifier, which RFC 5280 section 4.2.1.1 permits for a
self-signed certificate and which therefore tests the self-signed
exemption rather than breaking the rule. And about half carry
pathLenConstraint 1 while the rest carry none, so the corpus has both
the bounded and the unbounded anchor against the same three-tier
PAA/PAI/DAC chain shape.

DEPTH

Every certificate here is a trust anchor, so depth is 0 throughout, and
the generator checks self-signedness rather than assuming it: a member
of `approvedRootCertificates` whose subject and issuer differ is an
anomaly, and the script warns on stderr and still records depth 0.

A VENDORED CORPUS OF REAL CERTIFICATES EXPIRES

Every certificate here has a real validity window, and some will fall
out of it while the fixture stays committed. A test that validates
against the system clock would therefore start failing on a date nobody
chose, for a reason unrelated to the code. So the TSV carries
`not_before` and `not_after` as Unix seconds, and a test pins its own
clock and partitions the corpus by what is in window at that clock. It
also carries `sigalg`, so a certificate signed with an algorithm this
workspace does not implement is distinguished from one that fails to
verify.

DETERMINISM

Output is sorted by SHA-256 fingerprint, never by the order the ledger
answers in, so an unchanged DCL produces a byte-identical file and
`--check` can treat any difference as real drift.

USAGE

  gen.py            fetch and rewrite the fixtures
  gen.py --check    fetch and compare against the committed fixtures,
                    exiting 1 on any difference and printing it

`--check` exists so the drift job and the generator cannot disagree
about where the data comes from. The Alliance approving a new PAA is not
a repository bug, so drift is a reviewed diff rather than a failure to
paper over: re-run without --check, read what moved, commit.

Standard library plus the `openssl` CLI only.
"""

import argparse
import base64
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

# Shared with the other stores under this directory: a reader addresses
# these columns by name across stores, so what is derived from OpenSSL's
# text output has to mean the same thing in every one of them. Isolated
# mode drops this script's own directory from sys.path, hence the parent.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from tsvcommon import COLUMNS, has_policy_mappings, policy_oids_from_der

HERE = pathlib.Path(__file__).resolve().parent
NODE = "https://on.dcl.csa-iot.org"
APPROVED_URL = f"{NODE}/dcl/pki/root-certificates"
REVOKED_URL = f"{NODE}/dcl/pki/revoked-root-certificates"
AGENT = "pkix-fixture-fetch"
# A corpus that silently shrinks because one request failed would make
# --check report drift that is not drift. Retry before giving up.
ATTEMPTS = 3
BACKOFF_SECONDS = 2.0


def fetch(url: str) -> bytes | None:
    req = urllib.request.Request(url, headers={"User-Agent": AGENT})
    for attempt in range(1, ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(req, timeout=90) as r:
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


def fetch_json(url: str) -> dict:
    blob = fetch(url)
    if blob is None:
        raise SystemExit(f"error: the DCL did not answer {url}")
    try:
        return json.loads(blob)
    except json.JSONDecodeError as e:
        raise SystemExit(f"error: {url} did not answer JSON: {e}")


def cert_url(subject: str, skid: str) -> str:
    """The per-certificate query, with both keys percent-encoded.

    `subject` is base64, whose alphabet includes `/` and `+`, so it cannot
    go into a path segment raw.
    """
    s = urllib.parse.quote(subject, safe="")
    k = urllib.parse.quote(skid, safe="")
    return f"{NODE}/dcl/pki/certificates/{s}/{k}"


def openssl(args: list[str], data: bytes) -> bytes:
    r = subprocess.run(["openssl", *args], input=data, capture_output=True)
    if r.returncode != 0:
        raise RuntimeError(f"openssl {' '.join(args)}: {r.stderr.decode()[:200]}")
    return r.stdout


def pem_to_der(pem: str) -> bytes:
    b64 = "".join(l for l in pem.splitlines() if "-----" not in l)
    return base64.b64decode(b64)


def text(der: bytes) -> str:
    return openssl(["x509", "-inform", "DER", "-noout", "-text"], der).decode("utf-8", "replace")


def field(der: bytes, flag: str) -> str:
    v = openssl(["x509", "-inform", "DER", "-noout", flag], der).decode("utf-8", "replace")
    return " ".join(v.split("=", 1)[1].split()) if "=" in v else ""


def validity_unix(der: bytes) -> tuple[int, int]:
    """notBefore and notAfter as Unix seconds, via OpenSSL's own parser.

    Matter PAAs may carry notAfter 99991231235959Z, which is well past
    what `datetime` can hold as a POSIX timestamp on some platforms, so
    the conversion goes through `calendar.timegm` on the parsed fields
    rather than through `datetime.timestamp`.
    """
    import calendar
    import datetime

    out = openssl(["x509", "-inform", "DER", "-noout", "-dates"], der).decode()
    stamps = []
    for line in out.splitlines():
        _, _, value = line.partition("=")
        dt = datetime.datetime.strptime(value.strip(), "%b %d %H:%M:%S %Y %Z")
        stamps.append(calendar.timegm(dt.timetuple()))
    return stamps[0], stamps[1]


def to_pem(der: bytes) -> str:
    b = base64.b64encode(der).decode()
    body = "\n".join(b[i : i + 64] for i in range(0, len(b), 64))
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----"


def collect() -> tuple[list[dict], int]:
    approved = fetch_json(APPROVED_URL)["approvedRootCertificates"]["certs"]
    revoked = fetch_json(REVOKED_URL)["revokedRootCertificates"]["certs"]
    revoked_keys = {(c["subject"], c["subjectKeyId"]) for c in revoked}

    found: dict[str, dict] = {}
    for entry in approved:
        key = (entry["subject"], entry["subjectKeyId"])
        if key in revoked_keys:
            # The ledger should never hold a root in both sets. If it does,
            # revocation wins: a commissioner must not anchor to it.
            print(f"  warn: {entry['subjectKeyId']} is both approved and revoked", file=sys.stderr)
            continue
        record = fetch_json(cert_url(*key))
        for cert in record["approvedCertificates"]["certs"]:
            der = pem_to_der(cert["pemCert"])
            digest = hashlib.sha256(der).hexdigest()
            if digest in found:
                continue
            t = text(der)
            not_before, not_after = validity_unix(der)
            sigalg = re.search(r"Signature Algorithm:\s*(\S+)", t)
            subject = field(der, "-subject")
            issuer = field(der, "-issuer")
            if subject != issuer:
                print(f"  warn: approved root is not self-signed: {subject}", file=sys.stderr)
            found[digest] = {
                "der": der,
                "sha256": digest,
                "depth": 0,
                "subject": subject,
                "issuer": issuer,
                "mappings": has_policy_mappings(t),
                "policies": policy_oids_from_der(der),
                "not_before": not_before,
                "not_after": not_after,
                "sigalg": sigalg.group(1) if sigalg else "",
            }

    certs = sorted(found.values(), key=lambda c: c["sha256"])
    return certs, len(revoked)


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

    certs, revoked = collect()
    if not certs:
        raise SystemExit("error: the DCL answered with no approved root certificates")
    pem, tsv = render(certs)
    files = {
        "matter-paa-cas.pem": pem.encode(),
        "matter-paa-cas.tsv": tsv.encode(),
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
            print("The DCL has drifted from the committed fixtures:", file=sys.stderr)
            for d in drifted:
                print(f"  {d}", file=sys.stderr)
            print(
                f"\nThe ledger now holds {len(certs)} approved and {revoked} revoked roots.\n"
                "Re-run this script without --check, read the matter-paa-cas.tsv diff,\n"
                "and commit it. A PAA approval or revocation is a reviewed change, not\n"
                "a failure. A revocation shows as a lost PEM block and a higher revoked\n"
                "count; an approval shows as a gained block at the same count.",
                file=sys.stderr,
            )
            return 1
        print(f"The DCL matches the committed fixtures ({len(certs)} approved PAA roots)")
        return 0

    for name, data in files.items():
        (HERE / name).write_bytes(data)
    print(f"{len(certs)} approved PAA root certificates, {revoked} revoked and not vendored")
    return 0


if __name__ == "__main__":
    sys.exit(main())
