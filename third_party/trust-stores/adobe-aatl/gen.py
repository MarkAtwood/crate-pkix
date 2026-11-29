#!/usr/bin/env python3
"""Vendor the Adobe Approved Trust List as a document-signing corpus.

READ THIS FIRST: ADOBE SAYS THIS LIST IS NOT REDISTRIBUTABLE

The file this script fetches is served without authentication over plain
HTTPS and carries no licence notice of its own. But Adobe has been asked
directly, and said no. In PKI Consortium issue pkic/ltl#13, Jan Slabon
reports Adobe's answer to a request to consume the list from non-Adobe
software:

  "the AATL is not available for download from non-Adobe software",
  "Doing so would infringe Adobe's IP as it is copyrighted material",
  and the list is "a restricted service only intended to be distributed
  as part of the Adobe Acrobat and Acrobat Reader software."

  https://github.com/pkic/ltl/issues/13

That is a second-hand report of a private reply, not published terms,
and it is a claim over the compilation rather than over the member
certificates -- each of which its own CA publishes independently. But it
is the only statement of Adobe's position that exists, and it is a clear
one. Committing `adobe-aatl-cas.pem` redistributes Adobe's compilation.
Decide that before committing; the generator runs either way, and
deleting the two data files leaves a `gen.py` that fetches on demand.

WHO PUBLISHES THIS, AND WHERE

Adobe curates the Approved Trust List: the CA certificates that Acrobat
and Acrobat Reader will anchor a document signature to. A CA joins by
meeting the AATL technical requirements and signing an agreement with
Adobe; the list is then signed by Adobe and posted for Acrobat to pull.
Adobe's own page says Acrobat "reach[es] out to a web page to
periodically download a list of trusted 'root' digital certificates" and
that it posts the signed list "to a website hosted by Adobe", but names
neither:

  https://www.adobe.com/security/approved-trust-list.html

The Enterprise Toolkit preference reference documents the mechanism --
`tLoadSettingsFromURL` and `tLoadSettingsURL`, "the server URL where the
acrobatsecuritysettings file to import resides" -- but ships no default
value:

  https://www.adobe.com/devnet-docs/acrobatetk/tools/PrefRef/Windows/Security.html

So the URL itself is not documented by Adobe anywhere this author could
find. It comes from pkic/ltl#13 above, where it is reported as

  http://trustlist.adobe.com/tl12.acrobatsecuritysettings

and is confirmed live over HTTPS: it answers 200 with
`content-type: application/pdf`, a `last-modified` that tracks Adobe's
publication cadence, and content whose every member carries
`<Source>AATL</Source>`. That is as close to a documented publication
point as this store has. The sibling `eutl12.acrobatsecuritysettings` on
the same host answers 200 too and holds the EU Trusted Lists; it is a
separate store and is not collected here.

THE CONTAINER

Despite the extension, an `.acrobatsecuritysettings` file is a PDF: a
one-page, visually blank, Adobe-certified document with the real payload
as a single embedded file, `SecuritySettings.xml`. Adobe's
Security Setting Import-Export documentation describes the format as
"XML with elements for each security component" embedded in an empty
PDF:

  https://www.adobe.com/devnet-docs/acrobatetk/tools/DigSigDC/migrating.html

Pulling the XML out with only the standard library means not parsing the
PDF object graph. Instead this scans every `stream`/`endstream` span,
tries `zlib.decompress` on each, and keeps the one that decompresses to
a `<SecuritySettings>` document. Exactly one does. That is cruder than
walking /Names /EmbeddedFiles, and it is deliberately crude: it depends
on nothing about the PDF structure except that the attachment is Flate
compressed, which has held across Adobe's Acrobat producer versions.

The signature on the PDF is Adobe's, and this script does not verify it.
It is a certification signature over the container, chaining to an Adobe
root that is itself the first member of the list inside -- so verifying
it would be circular without an out-of-band Adobe anchor. The fixture's
integrity guarantee is the committed SHA-256 of each member, not Adobe's
signature.

WHAT IS COLLECTED

Every `<Identity>` under `<TrustedIdentities>`, deduplicated by SHA-256
of the certificate. Each identity holds the certificate as base64 plus
Acrobat-specific trust bits this corpus does not model: `<Trust>` flags
for `<Root>`, `<CertifiedDocuments>`, `<JavaScript>` and so on, and a
`<PolicyRestrictions>` block whose `<CertificatePolicies><OID>` entries
are the trust-list-level policy constraint -- Adobe restricting which of
the CA's policy OIDs it will honour, independently of what the
certificate's own certificatePolicies says. There is no RFC 5280
equivalent of that: it is a relying party narrowing a CA out of band.
The uniform TSV schema has no column for it, so it is not recorded;
re-read `SecuritySettings.xml` if it ever matters.

One field is deliberately ignored. `<ImportAction>` takes the values 1,
2 and 3, and Adobe publishes no schema for it. The obvious worry is that
one of them means "remove this identity", which would make including
those members wrong. The data says otherwise: all three values occur on
roots and non-roots alike, all three carry populated `<Trust>` flags,
all three mix in-window and expired certificates in similar proportion,
and every identity regardless of value carries `<Source>AATL</Source>`.
Nothing distinguishes one value as a deletion, so all identities are
kept. If Adobe ever documents the field and one value is a removal, the
fix is a filter here and a smaller PEM.

WHY THIS STORE IS WORTH VENDORING

It is the only large real-world trust store that anchors document
signing rather than TLS, and the certificates show it:

  - They assert Adobe's own document-signing EKU,
    1.2.840.113583.1.1.5 (adbe-pdfSigning), and in places other Adobe
    arc OIDs under 1.2.840.113583. No browser root asserts any of them,
    so an EKU implementation that only knows the five RFC 5280 section
    4.2.1.12 keyPurposeIds and id-kp-timeStamping meets unrecognised
    OIDs here in bulk -- which is the case RFC 5280 says to tolerate and
    which almost nothing in a web-PKI corpus exercises.
  - The list is non-flat. Unlike a browser root store, which is all
    self-signed anchors, the AATL admits intermediates: Adobe anchors
    some CAs at their issuing CA rather than at their root. So this
    corpus contains certificates that are not self-signed and in places
    both a root and its subordinate, which makes it the one vendored
    store here where chain building inside the trust store is a real
    operation.
  - Membership spans some forty countries with no single one past an
    eighth of the list, and the European members carry
    qualified-certificate shapes a US-centric corpus does not: the
    `organizationIdentifier` and `serialNumber` attributes in the
    subject DN, and the ETSI `qcStatements` extension. Every DN in the
    list is nonetheless pure ASCII, checked, so this corpus does not
    exercise non-ASCII DN handling.
  - Timestamping authorities are members alongside signing CAs, so
    id-kp-timeStamping appears as a CA EKU rather than only on a leaf,
    and RFC 9336's id-kp-documentSigning (1.3.6.1.5.5.7.3.36) appears
    too -- the standards-track counterpart to Adobe's own OID.
  - Microsoft's EKU arc (1.3.6.1.4.1.311.10.3.*) and `Netscape Cert
    Type` both survive here, so the corpus carries live non-standard
    extensions rather than only historical mentions of them.

DEPTH

Depth is computed inside the corpus, not assumed. A certificate whose
subject equals its issuer is depth 0. Otherwise, if its issuer's DN
matches some member's subject DN, its depth is that member's depth plus
one, resolved by fixpoint so order does not matter. A certificate whose
issuer is not in the corpus is not determinable -- Adobe anchored it
without its parent -- and is recorded as depth 0, which is also the
honest reading: Acrobat treats it as an anchor. The matching is on
OpenSSL's one-line DN rendering, so two members with DNs that differ
only in string encoding would be conflated; none currently do.

A VENDORED CORPUS OF REAL CERTIFICATES EXPIRES

Every certificate here has a real validity window, and the AATL in
particular keeps expired members: Adobe has to keep anchoring
signatures made while a CA was valid, so the list is an archive as much
as a trust store, and a large minority of it is out of window on any
given day. A test that validates against the system clock would
therefore partition differently every run. So the TSV carries
`not_before` and `not_after` as Unix seconds, and a test pins its own
clock and partitions the corpus by what is in window at that clock. It
also carries `sigalg`, so a certificate signed with an algorithm this
workspace does not implement is distinguished from one that fails to
verify.

DETERMINISM

Output is sorted by SHA-256 fingerprint, never by the order the XML
lists identities in, so an unchanged AATL produces a byte-identical file
and `--check` can treat any difference as real drift. The PDF container
itself is re-signed on every publication and its bytes change even when
membership does not, which is why nothing derived from the container --
no signature, no timestamp, no PDF hash -- reaches the committed files.

USAGE

  gen.py            fetch and rewrite the fixtures
  gen.py --check    fetch and compare against the committed fixtures,
                    exiting 1 on any difference and printing it

`--check` exists so the drift job and the generator cannot disagree
about where the data comes from. Adobe admitting a CA is not a
repository bug, so drift is a reviewed diff rather than a failure to
paper over: re-run without --check, read what moved, commit.

Standard library plus the `openssl` CLI only.
"""

import argparse
import base64
import hashlib
import pathlib
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
import zlib

# Shared with the other stores under this directory: a reader addresses
# these columns by name across stores, so what is derived from OpenSSL's
# text output has to mean the same thing in every one of them. Isolated
# mode drops this script's own directory from sys.path, hence the parent.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from tsvcommon import COLUMNS, has_policy_mappings, policy_oids_from_der

HERE = pathlib.Path(__file__).resolve().parent
LIST_URL = "https://trustlist.adobe.com/tl12.acrobatsecuritysettings"
AGENT = "pkix-fixture-fetch"
# A corpus that silently shrinks because one request failed would make
# --check report drift that is not drift. Retry before giving up.
ATTEMPTS = 3
BACKOFF_SECONDS = 2.0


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


def extract_settings_xml(pdf: bytes) -> bytes:
    """Pull `SecuritySettings.xml` out of the .acrobatsecuritysettings PDF.

    Scans every stream span and keeps the one that Flate-decompresses to a
    SecuritySettings document, rather than walking the PDF object graph --
    see the module docstring for why that trade is deliberate.
    """
    found = []
    for m in re.finditer(rb"stream\r?\n", pdf):
        start = m.end()
        end = pdf.find(b"endstream", start)
        if end < 0:
            continue
        raw = pdf[start:end]
        for candidate in (raw, raw.rstrip(b"\r\n")):
            try:
                plain = zlib.decompress(candidate)
            except zlib.error:
                continue
            if b"<SecuritySettings" in plain:
                found.append(plain)
            break
    if len(found) != 1:
        raise SystemExit(
            f"error: expected one SecuritySettings stream in the container, found {len(found)}"
        )
    return found[0]


def openssl(args: list[str], data: bytes) -> bytes:
    r = subprocess.run(["openssl", *args], input=data, capture_output=True)
    if r.returncode != 0:
        raise RuntimeError(f"openssl {' '.join(args)}: {r.stderr.decode()[:200]}")
    return r.stdout


def text(der: bytes) -> str:
    return openssl(["x509", "-inform", "DER", "-noout", "-text"], der).decode("utf-8", "replace")


def field(der: bytes, flag: str) -> str:
    v = openssl(["x509", "-inform", "DER", "-noout", flag], der).decode("utf-8", "replace")
    return " ".join(v.split("=", 1)[1].split()) if "=" in v else ""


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


def to_pem(der: bytes) -> str:
    b = base64.b64encode(der).decode()
    body = "\n".join(b[i : i + 64] for i in range(0, len(b), 64))
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----"


def assign_depths(certs: list[dict]) -> None:
    """Resolve depth inside the corpus by fixpoint; see the docstring."""
    by_subject: dict[str, int] = {}
    for c in certs:
        if c["subject"] == c["issuer"]:
            c["depth"] = 0
            by_subject.setdefault(c["subject"], 0)
        else:
            c["depth"] = None
    changed = True
    while changed:
        changed = False
        for c in certs:
            if c["depth"] is not None:
                continue
            parent = by_subject.get(c["issuer"])
            if parent is None:
                continue
            c["depth"] = parent + 1
            prior = by_subject.get(c["subject"])
            if prior is None or c["depth"] < prior:
                by_subject[c["subject"]] = c["depth"]
            changed = True
    for c in certs:
        if c["depth"] is None:
            # Adobe anchored this one without its parent, so Acrobat treats
            # it as an anchor and so does the TSV.
            c["depth"] = 0


def collect() -> list[dict]:
    container = fetch(LIST_URL)
    if container is None:
        raise SystemExit("error: the Adobe trust list could not be fetched")
    if container[:5] != b"%PDF-":
        raise SystemExit("error: the trust list endpoint did not answer a PDF container")

    root = ET.fromstring(extract_settings_xml(container))
    identities = root.find("TrustedIdentities")
    if identities is None:
        raise SystemExit("error: the settings document has no TrustedIdentities element")

    found: dict[str, dict] = {}
    for identity in identities.findall("Identity"):
        b64 = identity.findtext("Certificate")
        if not b64:
            continue
        der = base64.b64decode("".join(b64.split()))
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
            "mappings": has_policy_mappings(t),
            "policies": policy_oids_from_der(der),
            "not_before": not_before,
            "not_after": not_after,
            "sigalg": sigalg.group(1) if sigalg else "",
        }

    certs = sorted(found.values(), key=lambda c: c["sha256"])
    assign_depths(certs)
    return certs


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

    certs = collect()
    if not certs:
        raise SystemExit("error: the Adobe trust list held no certificates")
    pem, tsv = render(certs)
    files = {
        "adobe-aatl-cas.pem": pem.encode(),
        "adobe-aatl-cas.tsv": tsv.encode(),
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
            print("The AATL has drifted from the committed fixtures:", file=sys.stderr)
            for d in drifted:
                print(f"  {d}", file=sys.stderr)
            print(
                f"\nAdobe now publishes {len(certs)} trusted identities.\n"
                "Re-run this script without --check, read the adobe-aatl-cas.tsv diff,\n"
                "and commit it. Adobe admitting or dropping a CA is a reviewed change,\n"
                "not a failure.",
                file=sys.stderr,
            )
            return 1
        print(f"The AATL matches the committed fixtures ({len(certs)} certificates)")
        return 0

    for name, data in files.items():
        (HERE / name).write_bytes(data)
    by_depth: dict[int, int] = {}
    for c in certs:
        by_depth[c["depth"]] = by_depth.get(c["depth"], 0) + 1
    print(
        f"{len(certs)} AATL certificates: "
        + ", ".join(f"depth {d}: {n}" for d, n in sorted(by_depth.items()))
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
