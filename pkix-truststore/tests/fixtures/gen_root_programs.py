#!/usr/bin/env python3
"""Fetch the root-program trust stores the anchor-profile tests measure.

The three distro bundles beside these files -- Debian, Alpine and Fedora
ca-certificates -- are all repackagings of Mozilla NSS, so on their own
they measure the anchor profile against one root program seen three
ways. These fixtures add the other programs, and a government PKI whose
roots are shaped differently from any browser root.

Sources, each the operator of the store rather than a mirror:

  CCADB `RootCACertificatesIncludedByRSReportCSV` is the Common CA
  Database's cross-program report. It carries one row per root with a
  PEM column and an inclusion status for Apple, Google Chrome, Microsoft
  and Mozilla, which is what makes a per-program accounting possible
  from a single file instead of four downloads that disagree about when
  they were taken.

  `repo.fpki.gov/fcpca/fcpcag2.crt` is the Federal Common Policy CA G2,
  the single anchor of the US Federal PKI. Everything else in that PKI
  cross-certifies to it. It is worth testing out of proportion to its
  size: FPKI is the canonical heavy user of certificate policies, policy
  mapping, policy constraints and cross-certification, and NIST wrote
  PKITS for it. A browser root exercises almost none of that.

Writes, next to this script:

  ccadb-included-roots.pem  Every root the report marks Included in at
                            least one of the four programs, in report
                            row order.
  ccadb-included-roots.tsv  One line per PEM block, same order: index,
                            SHA-256 fingerprint, the four statuses, and
                            the subject. Kept out of the PEM so the
                            bundle stays a bundle, and used by the tests
                            to account for each program separately.
  fpki-common-policy-g2.der The FPKI anchor, DER as served.

Both CCADB and the FPKI repository serve live data, so a re-run will
differ from the committed fixtures whenever a program adds or removes a
root. That is the point of committing them: the tests measure a known
store, and a refresh is a reviewed change with a visible diff, not a
silent drift. Re-run, then read the TSV diff before committing.
"""

import csv
import hashlib
import io
import pathlib
import ssl
import sys
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent

CCADB_CSV = (
    "https://ccadb.my.salesforce-sites.com/ccadb/"
    "RootCACertificatesIncludedByRSReportCSV"
)
FPKI_ROOT = "http://repo.fpki.gov/fcpca/fcpcag2.crt"

PROGRAMS = [
    ("Apple", "Apple Status"),
    ("Chrome", "Google Chrome Status"),
    ("Microsoft", "Microsoft Status"),
    ("Mozilla", "Mozilla Status"),
]


def fetch(url: str) -> bytes:
    # A generic agent: these are public stores, and the request should not
    # carry anything about who is building the fixtures.
    req = urllib.request.Request(url, headers={"User-Agent": "pkix-fixture-fetch"})
    with urllib.request.urlopen(req, timeout=180, context=ssl.create_default_context()) as r:
        return r.read()


def pem_body(pem: str) -> bytes:
    lines = [l.strip() for l in pem.strip().splitlines()]
    b64 = "".join(l for l in lines if l and not l.startswith("-----"))
    import base64

    return base64.b64decode(b64)


def main() -> int:
    rows = list(csv.DictReader(io.StringIO(fetch(CCADB_CSV).decode("utf-8-sig"))))
    if not rows:
        print("error: CCADB report was empty", file=sys.stderr)
        return 1

    kept = [r for r in rows if any(r[col] == "Included" for _, col in PROGRAMS)]

    pem_out: list[str] = []
    tsv_out = ["\t".join(["index", "sha256"] + [n for n, _ in PROGRAMS] + ["subject"])]
    for i, r in enumerate(kept):
        pem = r["X.509 Certificate (PEM)"].strip().replace("\r\n", "\n")
        if "BEGIN CERTIFICATE" not in pem:
            print(f"error: row {i} has no PEM", file=sys.stderr)
            return 1
        pem_out.append(pem)
        digest = hashlib.sha256(pem_body(pem)).hexdigest()
        subject = " ".join(r["Subject"].split())
        tsv_out.append(
            "\t".join([str(i), digest] + [r[col] for _, col in PROGRAMS] + [subject])
        )

    (HERE / "ccadb-included-roots.pem").write_text("\n".join(pem_out) + "\n")
    (HERE / "ccadb-included-roots.tsv").write_text("\n".join(tsv_out) + "\n")

    fpki = fetch(FPKI_ROOT)
    if fpki[:1] != b"\x30":
        print("error: FPKI anchor is not DER", file=sys.stderr)
        return 1
    (HERE / "fpki-common-policy-g2.der").write_bytes(fpki)

    print(f"{len(rows)} rows in the report, {len(kept)} included in at least one program")
    for name, col in PROGRAMS:
        print(f"  {name:<10} {sum(1 for r in kept if r[col] == 'Included'):>4} included")
    print(f"fpki-common-policy-g2.der  {len(fpki)} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
