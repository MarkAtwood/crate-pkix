#!/usr/bin/env python3
"""Vendor the eIDAS trust-anchor set from the EU List of Trusted Lists.

WHY THIS STORE

Under Regulation (EU) 910/2014 each member state publishes a trusted
list of its qualified trust service providers, and the Commission
publishes a list of those lists (the LOTL). The services listed are not
TLS: they are qualified certificate issuers, qualified timestamp
authorities, and validation services. So this store exercises shapes the
public web PKI does not produce -- in particular real
timestamp-authority anchors, which nothing else in this workspace's
corpora provides, and subject names across 30-odd national naming
conventions.

The lists are ETSI TS 119 612 documents. That is one standard format for
every member state, not a format per state.

WHAT IS COLLECTED, AND THE BOUND

The lists together hold about 3,900 distinct certificates, which is
roughly 9 MB as PEM -- too much to vendor, and most of it is not an
anchor. So the bound is a principle rather than a cap:

  a certificate is kept if it is self-signed, and its service type is a
  certificate-issuing or timestamping one.

Self-signed, because an anchor is what a relying party configures and
what this workspace's `TrustAnchor` profile judges; a subordinate CA is
reached through a path instead. Issuing or timestamping, because those
are the services that sign certificates:

  CA/QC               qualified certificate issuers
  CA/PKC              public-key certificate issuers
  NationalRootCA-QC   national roots
  TSA/QTST, TSA/TSS-QC, TSA   timestamp authorities

`IdV` services are excluded: identity verification does not issue
certificates, and its 165 self-signed certificates would pad the corpus
without exercising anything. Of 672 self-signed certificates in the
lists, that leaves about 506.

FETCHING

Fetches run through the `curl` binary rather than `urllib`. The member
states host their lists on their own infrastructure with widely varying
TLS configuration, and at least one list that `curl` retrieves cleanly
makes Python's default SSL context fail. Using `curl` means what this
script fetches is what can be verified by hand with one command.

A member state's list can be unreachable for reasons that are not drift:
an outage, a TLS misconfiguration, or geoblocking. So an unreachable
list exits 2 rather than 1 -- it means the comparison could not be made,
not that the data changed. `fetch-status.tsv` records which territories
answered, so a state dropping off the network is visible rather than
silently shrinking the corpus.

DETERMINISM

Output is sorted by SHA-256 fingerprint, never by fetch order, so an
unchanged set of lists regenerates byte-identically.

USAGE

  gen.py            fetch and rewrite the fixtures
  gen.py --check    fetch and compare, exit 1 on drift, 2 if a list
                    could not be fetched at all
"""

import argparse
import base64
import hashlib
import pathlib
import re
import subprocess
import sys

# Shared with the other stores under this directory: a reader addresses
# these columns by name across stores, so what is derived from OpenSSL's
# text output has to mean the same thing in every one of them. Isolated
# mode drops this script's own directory from sys.path, hence the parent.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from tsvcommon import COLUMNS, has_policy_mappings, policy_oids_from_der

HERE = pathlib.Path(__file__).resolve().parent
LOTL = "https://ec.europa.eu/tools/lotl/eu-lotl.xml"
AGENT = "pkix-fixture-fetch"
# A corpus that silently shrinks because one request failed would make
# --check report drift that is not drift. Retry before giving up.
ATTEMPTS = 3
BACKOFF_SECONDS = 2.0

KEEP_SERVICE_PREFIXES = ("CA/", "TSA/")
KEEP_SERVICE_EXACT = ("NationalRootCA-QC", "TSA")


def curl(url: str) -> bytes | None:
    # curl does the retrying, to the same bound as the sibling stores:
    # --retry counts the attempts after the first, and it retries the
    # transport and 5xx but not a 4xx, which is the publisher's answer.
    # A list that stays unreachable still comes back as None.
    r = subprocess.run(
        ["curl", "-sSL", "-A", AGENT, "--max-time", "90"]
        + ["--retry", str(ATTEMPTS - 1), "--retry-delay", str(int(BACKOFF_SECONDS))]
        + ["--retry-connrefused", url],
        capture_output=True,
    )
    if r.returncode != 0 or not r.stdout:
        return None
    return r.stdout


def openssl(args: list[str], data: bytes) -> bytes | None:
    r = subprocess.run(["openssl", *args], input=data, capture_output=True)
    return r.stdout if r.returncode == 0 else None


def strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].rsplit(":", 1)[-1]


def pointers(lotl: str) -> list[tuple[str, str]]:
    """(territory, XML list URL) for each member state, in LOTL order.

    Each pointer block may name both a PDF and an XML rendering of the
    same list; only the XML is machine-readable. A URL is taken from the
    LOTL and never constructed, because the publication paths do not
    follow a pattern -- one member state serves its list from a Lotus
    Notes attachment URL.
    """
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for block in re.findall(r"<OtherTSLPointer>.*?</OtherTSLPointer>", lotl, re.S):
        terr = re.search(r"<SchemeTerritory>([A-Z]{2})</SchemeTerritory>", block)
        if not terr:
            continue
        for loc in re.findall(r"<TSLLocation>([^<]+)</TSLLocation>", block):
            if not loc.lower().endswith(".xml") or loc in seen:
                continue
            seen.add(loc)
            out.append((terr.group(1), loc))
    return out


def services(tsl: str) -> list[tuple[str, str]]:
    """(service type, base64 certificate) for every service in one list."""
    out = []
    for block in re.findall(r"<(?:\w+:)?TSPService>.*?</(?:\w+:)?TSPService>", tsl, re.S):
        st = re.search(r"<(?:\w+:)?ServiceTypeIdentifier>([^<]+)", block)
        if not st:
            continue
        kind = st.group(1).replace("http://uri.etsi.org/TrstSvc/Svctype/", "")
        for c in re.findall(
            r"<(?:\w+:)?X509Certificate>([^<]+)</(?:\w+:)?X509Certificate>", block
        ):
            out.append((kind, c))
    return out


def keep(kind: str) -> bool:
    return kind.startswith(KEEP_SERVICE_PREFIXES) or kind in KEEP_SERVICE_EXACT


def is_self_signed(der: bytes) -> bool:
    out = openssl(["x509", "-inform", "DER", "-noout", "-subject", "-issuer"], der)
    if out is None:
        return False
    lines = out.decode("utf-8", "replace").splitlines()
    if len(lines) != 2:
        return False
    a = lines[0].partition("=")[2].strip()
    b = lines[1].partition("=")[2].strip()
    return a == b and a != ""


def describe(der: bytes) -> dict | None:
    import calendar
    import datetime

    text = openssl(["x509", "-inform", "DER", "-noout", "-text"], der)
    dates = openssl(["x509", "-inform", "DER", "-noout", "-dates"], der)
    subj = openssl(["x509", "-inform", "DER", "-noout", "-subject"], der)
    issu = openssl(["x509", "-inform", "DER", "-noout", "-issuer"], der)
    if None in (text, dates, subj, issu):
        return None
    t = text.decode("utf-8", "replace")
    stamps = []
    for line in dates.decode().splitlines():
        value = line.partition("=")[2].strip()
        dt = datetime.datetime.strptime(value, "%b %d %H:%M:%S %Y %Z")
        stamps.append(calendar.timegm(dt.timetuple()))
    sigalg = re.search(r"Signature Algorithm:\s*(\S+)", t)
    return {
        "not_before": stamps[0],
        "not_after": stamps[1],
        "sigalg": sigalg.group(1) if sigalg else "",
        "mappings": has_policy_mappings(t),
        "policies": policy_oids_from_der(der),
        "subject": " ".join(subj.decode("utf-8", "replace").partition("=")[2].split()),
        "issuer": " ".join(issu.decode("utf-8", "replace").partition("=")[2].split()),
    }


def to_pem(der: bytes) -> str:
    b = base64.b64encode(der).decode()
    body = "\n".join(b[i : i + 64] for i in range(0, len(b), 64))
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----"


def collect() -> tuple[list[dict], list[tuple[str, str]]]:
    raw = curl(LOTL)
    if raw is None:
        raise SystemExit("error: the LOTL could not be fetched")
    lotl = raw.decode("utf-8", "replace")

    found: dict[str, dict] = {}
    status: list[tuple[str, str]] = []
    for territory, url in pointers(lotl):
        blob = curl(url)
        if blob is None:
            status.append((territory, "unreachable"))
            print(f"  warn: {territory}: {url} unreachable", file=sys.stderr)
            continue
        tsl = blob.decode("utf-8", "replace")
        kept = 0
        for kind, b64 in services(tsl):
            if not keep(kind):
                continue
            try:
                der = base64.b64decode("".join(b64.split()))
            except Exception:
                continue
            digest = hashlib.sha256(der).hexdigest()
            if digest in found or not is_self_signed(der):
                continue
            info = describe(der)
            if info is None:
                continue
            info.update(
                {"der": der, "sha256": digest, "territory": territory, "service": kind}
            )
            found[digest] = info
            kept += 1
        status.append((territory, f"ok:{kept}"))

    return sorted(found.values(), key=lambda c: c["sha256"]), status


def render(certs: list[dict], status: list[tuple[str, str]]) -> dict[str, bytes]:
    pem = "\n".join(to_pem(c["der"]) for c in certs) + "\n"
    # `territory` and `service_type` are this store's own trailing columns.
    rows = ["\t".join(COLUMNS + ["territory", "service_type"])]
    for i, c in enumerate(certs):
        rows.append(
            "\t".join(
                [
                    str(i),
                    c["sha256"],
                    "0",
                    str(c["not_before"]),
                    str(c["not_after"]),
                    c["sigalg"],
                    c["mappings"],
                    c["policies"],
                    c["subject"],
                    c["issuer"],
                    c["territory"],
                    c["service"],
                ]
            )
        )
    fetch = ["territory\tstatus"] + [f"{t}\t{s}" for t, s in sorted(status)]
    return {
        "eu-eidas-cas.pem": pem.encode(),
        "eu-eidas-cas.tsv": ("\n".join(rows) + "\n").encode(),
        "fetch-status.tsv": ("\n".join(fetch) + "\n").encode(),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="compare against the committed fixtures")
    args = ap.parse_args()

    certs, status = collect()
    unreachable = [t for t, s in status if s == "unreachable"]
    files = render(certs, status)

    if args.check:
        if unreachable:
            print(
                "could not compare: no answer from " + ", ".join(sorted(unreachable)),
                file=sys.stderr,
            )
            print(
                "A member state's list being unreachable is an outage, a TLS\n"
                "misconfiguration or geoblocking, not a change in the data.",
                file=sys.stderr,
            )
            return 2
        # `fetch-status.tsv` is excluded from the comparison. It records
        # which territories answered *this* run, which is a property of
        # the network rather than of the publishers' data: a list that
        # was down when the fixtures were written and is up now would
        # otherwise report drift with no certificate change behind it,
        # which is the same false alarm the retry logic exists to
        # prevent. It is still rewritten, because a state dropping off
        # the network is worth seeing in a diff.
        drift = [
            name
            for name, want in files.items()
            if name != "fetch-status.tsv"
            and (not (HERE / name).exists() or (HERE / name).read_bytes() != want)
        ]
        if drift:
            print("eIDAS data has drifted from the committed fixtures:", file=sys.stderr)
            for d in drift:
                print(f"  {d}", file=sys.stderr)
            print(
                "\nRe-run without --check, read the eu-eidas-cas.tsv diff, and commit it.",
                file=sys.stderr,
            )
            return 1
        print(f"eIDAS matches the committed fixtures ({len(certs)} anchors)")
        return 0

    for name, data in files.items():
        (HERE / name).write_bytes(data)

    import collections

    by_service = collections.Counter(c["service"] for c in certs)
    print(f"{len(certs)} anchors from {sum(1 for _, s in status if s != 'unreachable')} lists")
    for s, n in by_service.most_common():
        print(f"  {n:>4}  {s}")
    if unreachable:
        print("no answer from: " + ", ".join(sorted(unreachable)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
