#!/usr/bin/env python3
"""Vendor Apple's published CA certificates as a code-signing corpus.

WHO PUBLISHES THIS

Apple operates its own PKI and anchors it in its own roots. Every piece
of software that runs on a current Apple platform is signed under it:
App Store submissions and provisioning profiles under the Worldwide
Developer Relations CAs, software distributed outside the App Store
under Developer ID, macOS updates under the Software Update CA,
notarization tickets and receipts under the Application Integration
CAs, and the countersignatures that keep a signature valid after its
certificate expires under the Timestamp CAs. There is no external root
programme in it: Apple is both the CA and the only relying party that
matters.

PUBLICATION POINT

One page, with the certificates linked from it:

  https://www.apple.com/certificateauthority/

Confirmed live and unauthenticated: 200, `text/html; charset=utf-8`,
23361 bytes at the time of writing. It carries 24 `.cer` links under
two headings, and this script takes the headings as the publisher's own
classification:

  Apple Root Certificates          3
  Apple Intermediate Certificates  21

All 24 answered 200 with content-type `application/x-x509-ca-cert`.
Apple publishes no bundle, no manifest and no hash list, so there is no
single artifact to fetch; the page is the index and the links are the
store.

The headings are required, not assumed. If the page is redesigned so
that neither expected heading is found, or fewer than MINIMUM_CERTS
links turn up, the script fails and says what it saw rather than
writing a short corpus. A trust store that silently came back half the
size is the failure mode this directory most wants to avoid.

THE CONTAINER, SUCH AS IT IS

Nothing but HTML and DER -- except that two of the 24 files are not DER.
`AppleAAICA.cer` and `AppleISTCA8G1.cer` are PEM, served with the same
`.cer` extension and the same `application/x-x509-ca-cert`
content-type as the other 22. So the fetch sniffs the first byte rather
than trusting either the extension or the content-type: 0x30 is a DER
SEQUENCE, `-` is PEM armour. This is measured, and it is the kind of
thing a corpus assembled by hand gets wrong once and then silently
undercounts by two.

INTEGRITY

Apple signs nothing here, so there is no publisher signature to check
and none is claimed. What this script can check, it does: 23 of the 24
certificates verify as a chain to one of the three Apple roots fetched
in the same run, with `openssl verify`. That is a self-contained
cryptographic check -- a substituted intermediate would not verify --
and it fails the run if the number drops.

The 24th is `Apple IST CA 8 - G1`, which is issued by `GeoTrust Primary
Certification Authority - G2` and so cannot verify inside this corpus.
That is Apple publishing a CA of its own that chains to somebody else's
root, which is a fact about the store and not an error; it is named in
EXPECTED_FOREIGN_ISSUERS rather than tolerated silently, so a second
such certificate appearing would be noticed.

Validity is not checked during that verification (`-no_check_time`),
because Apple keeps expired CAs on the page -- `Apple IST CA 2 - G1`
ran out in May 2025 and is still linked -- and a corpus that quietly
shrank as certificates aged would make `--check` report drift that is
not drift. Expiry is recorded in the TSV instead and left to the test.

WHAT IS COLLECTED

All 24 certificates on the page. 21 of them are the code-signing,
software-update, notarization and timestamping hierarchy this store is
named for. The exceptions are the three `Apple IST CA` certificates,
which are TLS CAs for Apple's own services, and they are kept rather
than filtered: Apple publishes no per-certificate purpose designation,
and 21 of the 24 carry no extendedKeyUsage at all, so any split between
"code signing" and "not" would be this author's classification
masquerading as the publisher's. The TSV records which EKUs each
certificate actually asserts, which is the fact, and a test that wants
only the signing hierarchy can select on it.

One trailing column, `apple_section`, holds `root` or `intermediate`:
the heading the link sat under. It is not redundant with `depth` --
`Apple IST CA 8 - G1` is `intermediate` at depth 0, because its issuer
is not in the corpus, and the two columns disagreeing is how that shows
up.

WHAT IS NOT HERE

  - Leaf certificates. Developer ID application and installer
    certificates, provisioning profiles and notarization tickets are
    issued to named developers and are not published, so a path here
    ends at a CA. The Apple-arc EKUs that identify one specific signing
    product therefore do not appear: Apple puts those on leaves, and
    the only Apple-arc EKU in this corpus is the one the Software
    Update CA carries.
  - Apple's root certificates for other programmes it anchors
    elsewhere, and the Apple Root CA - G4 that later generations may
    bring. Whatever the page lists is what this store holds; nothing is
    hardcoded except the two heading names and the one known foreign
    issuer.
  - The CRLs and the CP/CPS PDFs the page also links. This is a
    certificate corpus.

WHY THIS STORE IS WORTH VENDORING

  - It is a complete small hierarchy from one publisher, with roots and
    subordinates in the same file and nothing in between missing. That
    makes chain building inside the trust store a real operation here,
    as in `adobe-aatl` and unlike every root-programme snapshot: 21 of
    the 24 are not self-signed, 20 of those resolve to a root inside
    the corpus, and the hierarchy is exactly two tiers deep -- every
    subordinate is issued directly by a root, so the `depth` column is
    0 or 1 today.
  - It carries a vendor EKU arc that no RFC enumerates. The Apple
    Software Update Certification Authority's *only* key purpose is
    1.2.840.113635.100.4.1 -- a CA whose extendedKeyUsage contains no
    RFC 5280 §4.2.1.12 keyPurposeId at all, which is the case the RFC's
    "MAY include ... other key purposes" sentence permits and which
    almost nothing in a web-PKI corpus exercises.
  - It carries 14 distinct private extensions on the
    1.2.840.113635.100.6.2.* arc across 28 occurrences: Apple's
    per-product markers, one or more per intermediate, all of them
    empty NULL-valued extensions whose presence rather than content is
    the signal. None of the 28 is marked critical -- checked, because a
    critical unrecognised extension would have to be rejected under RFC
    5280 §4.2 and a non-critical one must be tolerated, and which of
    those two a corpus exercises is worth knowing rather than guessing.
  - It is EC-heavy where most of this directory is RSA-heavy: 10 of the
    24 carry EC public keys, among them one of the three roots (Apple
    Root CA - G3, P-384). The other two roots are RSA, one of them
    SHA-1 signed, so all three generations of Apple's root practice sit
    in one 24-certificate file.

DEPTH

Depth is computed inside the corpus, not read off the page's headings.
A certificate whose subject equals its issuer is depth 0. Otherwise, if
its issuer's DN matches some member's subject DN, its depth is that
member's depth plus one, resolved by fixpoint so fetch order does not
matter. A certificate whose issuer is not in the corpus is recorded as
depth 0, which is the honest reading of an anchor this corpus cannot
chain; `apple_section` then says Apple called it an intermediate. The
matching is on OpenSSL's one-line DN rendering, so two members with DNs
differing only in string encoding would be conflated; none currently do.

PROFILE NONCONFORMANCE TO EXPECT

Measured over all 24, at a pinned clock of 2026-11-28:

  - basicConstraints is present and critical on all 24, and keyUsage is
    present on all 24. By the standards of this directory that is
    unusually clean, and it is worth having a conformant control next
    to the stores that are not.
  - Apple Root CA, the 2006 root, is signed with sha1WithRSAEncryption
    and runs to 2035, so it is a SHA-1 certificate inside its validity
    window and will be for another eight years. It is the only one.
  - Signature algorithms: sha256WithRSAEncryption 11,
    ecdsa-with-SHA384 8, sha384WithRSAEncryption 2,
    ecdsa-with-SHA256 2, sha1WithRSAEncryption 1.
  - Subject DN attribute string types: UTF8String 59, PrintableString
    36. No TeletexString, no BMPString, and every DN in the store is
    pure ASCII -- checked -- so this corpus does not exercise non-ASCII
    DN handling. The note is here so that nobody reaches for it
    expecting that.
  - pathLenConstraint:0 appears on 11 of the 21 intermediates, so this
    is a hierarchy that mostly forbids a further tier, which makes it a
    useful subject for path-length arithmetic next to the roots in
    `codesign-microsoft` that assert pathlen 12.

A VENDORED CORPUS OF REAL CERTIFICATES EXPIRES

Every certificate here has a real validity window and Apple keeps
expired CAs on the page, because a signature made while a CA was valid
has to keep validating. A test that validated against the system clock
would therefore pass or fail on a date nobody chose. So the TSV carries
`not_before` and `not_after` as Unix seconds and a test pins its own
clock and partitions the corpus by what is in window at that clock. It
also carries `sigalg`, so a certificate signed with an algorithm this
workspace does not implement is distinguished from one that fails to
verify.

DETERMINISM

Output is sorted by (depth, SHA-256 fingerprint), never by the order the
page links them in, so an unchanged page produces a byte-identical file
and `--check` can treat any difference as real drift. Nothing derived
from the HTML reaches the committed files: no link order, no file name,
no page bytes.

USAGE

  gen.py            fetch, verify and rewrite the fixtures
  gen.py --check    fetch, verify and compare against the committed
                    fixtures, exiting non-zero on any difference

`--check` exists so the drift job and the generator cannot disagree
about where the data comes from. Apple adding or retiring a CA is not a
repository bug, so drift is a reviewed diff rather than a failure to
paper over: re-run without --check, read what moved, commit.

Standard library plus the `openssl` CLI only.
"""

import argparse
import base64
import calendar
import datetime
import hashlib
import html
import pathlib
import re
import subprocess
import sys
import tempfile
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
STORE = "codesign-apple"

INDEX_URL = "https://www.apple.com/certificateauthority/"

#: The page's own two headings, lowercased, mapped to what the trailing
#: `apple_section` column records. Both must be found or the run fails.
SECTIONS = {
    "apple root certificates": "root",
    "apple intermediate certificates": "intermediate",
}

#: Below this the page is assumed to have been truncated or redesigned
#: rather than to have shed two thirds of Apple's PKI. 24 links at the
#: time of writing.
MINIMUM_CERTS = 20

#: Issuer DNs that are legitimately outside this corpus, so that a
#: certificate failing to chain to an Apple root is a known fact and not a
#: silent hole. See INTEGRITY.
EXPECTED_FOREIGN_ISSUERS = {
    "C = US, O = GeoTrust Inc., OU = (c) 2007 GeoTrust Inc. - For authorized use only, "
    "CN = GeoTrust Primary Certification Authority - G2",
}

AGENT = "pkix-fixture-fetch"
# A corpus that silently shrinks because one request failed would make
# --check report drift that is not drift. Retry before giving up.
ATTEMPTS = 3
BACKOFF_SECONDS = 2.0

EXIT_OK, EXIT_DRIFT, EXIT_INTEGRITY = 0, 1, 2


class Integrity(Exception):
    """The fetched corpus did not hold together cryptographically."""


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


def links(page: str) -> list[tuple[str, str]]:
    """Every `.cer` link on the page as (absolute URL, section), in page order.

    Headings and links are matched in one pass so that each link is attributed
    to the heading above it, which is the only classification Apple publishes.
    """
    pattern = re.compile(
        r"<h[1-6][^>]*>(?P<head>.*?)</h[1-6]>|href=\"(?P<href>[^\"]*\.cer)\"",
        re.S | re.I,
    )
    found: list[tuple[str, str]] = []
    section = None
    seen_sections = set()
    for m in pattern.finditer(page):
        if m.group("head") is not None:
            text = html.unescape(re.sub(r"<[^>]+>", "", m.group("head"))).strip().lower()
            section = SECTIONS.get(text)
            if section is not None:
                seen_sections.add(text)
            continue
        if section is None:
            # A `.cer` link before any heading this script knows: the page has
            # changed shape, and guessing is how a corpus goes wrong quietly.
            raise SystemExit(
                f"error: {INDEX_URL}: a certificate link appears outside the\n"
                f"       expected headings ({m.group('href')}). The page has been\n"
                "       redesigned; re-read it and update SECTIONS."
            )
        found.append((urllib.parse.urljoin(INDEX_URL, html.unescape(m.group("href"))), section))
    missing = set(SECTIONS) - seen_sections
    if missing:
        raise SystemExit(
            f"error: {INDEX_URL}: expected headings not found: {', '.join(sorted(missing))}.\n"
            "       The page has been redesigned; re-read it and update SECTIONS."
        )
    if len(found) < MINIMUM_CERTS:
        raise SystemExit(
            f"error: {INDEX_URL}: only {len(found)} certificate links found, fewer than\n"
            f"       the {MINIMUM_CERTS} this page is expected to carry. Treating a short\n"
            "       page as a shrunken PKI is how a corpus goes wrong silently."
        )
    # The page links one certificate twice in different sections? Keep the
    # first section it appeared under and let the fetch dedupe by digest.
    out, seen = [], set()
    for url, section in found:
        if url not in seen:
            seen.add(url)
            out.append((url, section))
    return out


def to_der(blob: bytes, url: str) -> bytes:
    """DER out of whatever the publisher served.

    Two of Apple's `.cer` files are PEM. Sniff the first byte rather than
    trusting the extension or the content-type, both of which lie here.
    """
    if blob[:1] == b"\x30":
        return blob
    if blob.lstrip()[:1] == b"-":
        return openssl(["x509", "-outform", "DER"], blob)
    raise SystemExit(f"error: {url}: not a DER or PEM certificate")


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


def verify_hierarchy(certs: list[dict]) -> int:
    """Check every non-root certificate chains to a root fetched in this run.

    Returns the number verified. Raises Integrity when one fails to chain for
    a reason other than a known foreign issuer. See INTEGRITY for why validity
    is not checked here.
    """
    roots = [c for c in certs if c["subject"] == c["issuer"]]
    if not roots:
        raise Integrity("the fetched corpus holds no self-signed root at all")
    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        (td / "roots.pem").write_bytes(
            b"".join(openssl(["x509", "-inform", "DER"], c["der"]) for c in roots)
        )
        (td / "all.pem").write_bytes(
            b"".join(openssl(["x509", "-inform", "DER"], c["der"]) for c in certs)
        )
        verified, unexplained = 0, []
        for c in certs:
            (td / "leaf.pem").write_bytes(openssl(["x509", "-inform", "DER"], c["der"]))
            r = subprocess.run(
                [
                    "openssl", "verify", "-no_check_time",
                    "-CAfile", str(td / "roots.pem"),
                    "-untrusted", str(td / "all.pem"),
                    str(td / "leaf.pem"),
                ],
                capture_output=True,
            )
            if r.returncode == 0:
                verified += 1
            elif c["issuer"] not in EXPECTED_FOREIGN_ISSUERS:
                unexplained.append(f"{c['subject']}: issued by {c['issuer']}")
        if unexplained:
            raise Integrity(
                "certificates on Apple's page do not chain to an Apple root, and\n"
                "    their issuers are not among the known foreign ones:\n    "
                + "\n    ".join(unexplained)
                + "\n    Either Apple has published a CA under a new external root -- in\n"
                "    which case add it to EXPECTED_FOREIGN_ISSUERS after checking what\n"
                "    it is -- or a download was substituted."
            )
    return verified


def assign_depths(certs: list[dict]) -> None:
    """Resolve depth inside the corpus by fixpoint; see DEPTH."""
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
            # Its issuer is not in the corpus, so this is as far up as the
            # store reaches; `apple_section` records what Apple called it.
            c["depth"] = 0


def collect() -> tuple[list[dict], int]:
    page = fetch(INDEX_URL).decode("utf-8", "replace")
    found: dict[str, dict] = {}
    for url, section in links(page):
        der = to_der(fetch(url), url)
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
            "section": section,
        }
    certs = list(found.values())
    verified = verify_hierarchy(certs)
    assign_depths(certs)
    certs.sort(key=lambda c: (c["depth"], c["sha256"]))
    return certs, verified


def to_pem(der: bytes) -> str:
    b = base64.b64encode(der).decode()
    body = "\n".join(b[i : i + 64] for i in range(0, len(b), 64))
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----"


def render(certs: list[dict]) -> tuple[str, str]:
    pem = "\n".join(to_pem(c["der"]) for c in certs) + "\n"
    # `apple_section` is this store's own trailing column: the page heading
    # the link sat under, which is Apple's classification rather than ours.
    lines = ["\t".join(COLUMNS + ["apple_section"])]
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
                    c["section"],
                ]
            )
        )
    return pem, "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="compare against the committed fixtures")
    args = ap.parse_args()

    try:
        certs, verified = collect()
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
                "Apple's published CA certificates have drifted from the committed "
                "fixtures:",
                file=sys.stderr,
            )
            for d in drifted:
                print(f"  {d}", file=sys.stderr)
            print(
                f"\nRe-run this script without --check, read the {STORE}-cas.tsv diff,\n"
                "and commit it. Apple adding or retiring a CA is a reviewed change, not\n"
                f"a failure to paper over. {verified} of {len(certs)} certificates still\n"
                "verify as a chain to an Apple root, so the data is internally sound.",
                file=sys.stderr,
            )
            return EXIT_DRIFT
        print(f"Apple's published CAs match the committed fixtures ({len(certs)} certificates)")
        print(f"  {verified} of {len(certs)} verify as a chain to an Apple root")
        return EXIT_OK

    for name, data in files.items():
        (HERE / name).write_bytes(data)
    by_depth: dict[int, int] = {}
    for c in certs:
        by_depth[c["depth"]] = by_depth.get(c["depth"], 0) + 1
    roots = sum(1 for c in certs if c["section"] == "root")
    print(f"verified and wrote {len(certs)} Apple CA certificates")
    print("  " + ", ".join(f"depth {d}: {n}" for d, n in sorted(by_depth.items())))
    print(f"  Apple's own headings: {roots} root, {len(certs) - roots} intermediate")
    print(f"  {verified} of {len(certs)} verify as a chain to an Apple root")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
