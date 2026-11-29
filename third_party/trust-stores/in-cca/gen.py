#!/usr/bin/env python3
"""Vendor India's Root Certifying Authority hierarchy, roots and licensed CAs.

WHAT THIS IS

The Controller of Certifying Authorities (CCA) is the regulator created
by India's Information Technology Act 2000, under MeitY. It operates
RCAI, the Root Certifying Authority of India, and licenses the CAs
beneath it; a digital signature has statutory effect in India only if it
chains to RCAI. So this is a national PKI of the same kind as
ICP-Brasil, but with a different shape: CCA has rolled its root seven
times since 2002 and publishes every generation, live and expired,
together with the licensed CAs issued under each.

That makes it unusually good material for the validity columns. Five of
the seven roots are already expired and CCA still publishes them, with
the subordinate CAs underneath each, so the corpus contains complete
chains that were valid at a known past instant and are not valid now --
which is exactly what a test that pins its own clock needs, and what a
corpus of only-current certificates cannot give you.

WHERE IT COMES FROM, AND HOW THAT WAS ESTABLISHED

Two index pages on CCA's own site, and nothing inferred:

  https://cca.gov.in/root_certificate.html   the seven RCAI roots
  https://cca.gov.in/ca_certificates.html    links to the per-root lists

ca_certificates.html links seven listing pages, one per root generation:

  /display_cert_under.php     under RCAI (2002)
  /display_cert2007.php       under RCAI 2007
  /display_cert2011.php       under RCAI 2011
  /display_cert2014.php       under RCAI 2014
  /display_cert2015.php       under RCAI 2015
  /display_cert2022.php       under RCAI 2022
  /display_cert2022_SPL.php   under RCAI 2022 SPL

This generator scrapes those pages for the .cer hrefs they themselves
contain, rather than constructing paths under
/cca/sites/default/files/files/. The distinction matters: the filenames
there are the CAs' display names with spaces percent-encoded and
parentheses left raw -- "(n)Code%20Solutions%20CA%202016.cer", a
doubled space in "eMudhra%20%20CA%202014.cer", a trailing space before
the extension in "JPSL_%20CA_%202022%20.cer", and a doubled dot in
"...GNFC%20LTD..cer". Nobody would guess those. They are read out of
CCA's HTML and used verbatim.

THE BOUND

The eight index pages above, and no crawl past them. There is no SIA
pointer to follow -- not one of the 112 carries subjectInfoAccess,
which was checked, not assumed -- and the listing pages are a complete
enumeration of what CCA publishes, so this is a bound on the
publisher's own terms rather than an arbitrary depth. It comes to 112
distinct URLs.

AN ACCESS QUIRK: OUT-OF-BAND ROOT VERIFICATION

CCA's root CA FAQ (https://cca.gov.in/root_ca_faq.html) states that the
authoritative thumbprint of a root is obtained out of band, by mailing
verifyroot@cca.gov.in, which replies automatically; the same address
serves CRLs when the site is down. This generator does not use that
channel -- it needs no human in the loop -- but a reader who wants to
confirm a root fingerprint against something other than the web server
that served it should know the channel exists. Unlike ICP-Brasil, CCA
publishes no digest beside the files themselves.

ANOTHER QUIRK: THE FILES ARE NOT CONSISTENTLY ENCODED

CCA serves every file as application/pkix-cert, but the bytes come in
three shapes, and 21 of the 112 are rejected outright by `openssl x509`
with its default PEM reader:

  - PEM with CRLF line endings and a blank CRLF line before the END
    line, which OpenSSL 3.0's PEM reader will not accept
    (CCAIndia2022SPL.cer is one);
  - bare base64 with no BEGIN/END armor at all (C-DACCA2014.cer);
  - bare base64 with CRLF and blank lines sprinkled through the middle
    (CSC CA 2014.cer).

So this reads a certificate by taking the first byte as DER if it is
0x30, and otherwise discarding any armor lines, stripping all
whitespace, and base64-decoding whatever is left. That is deliberately
more tolerant than a conformant reader should be; it is the only way to
get CCA's published bytes, and the decoded DER is then what gets
vendored, so the fixture is clean even though the source is not.

DEPTH

Depth 0 is a self-signed RCAI root. Depth n+1 is a certificate whose
issuer is the subject of something at depth n, by breadth-first search
over OpenSSL's canonical name hashes (-subject_hash / -issuer_hash).
RCAI is strictly two levels: roots, and the licensed CAs directly
beneath them. Certificates whose issuer is not in the corpus are
reported, not silently dropped, and get depth 0 with an explicit note
in the run output -- see "if depth is not determinable" below.

WHAT THIS EXERCISES THAT THE WEB PKI DOES NOT

Unusual RDN structure, and one rare DirectoryString choice.

Sixty-four of the 112 subject DNs carry postalCode (2.5.4.17), street
(2.5.4.9) and houseIdentifier (2.5.4.51) -- CCA requires its licensed
CAs to put a street address in the DN. houseIdentifier in particular is
an attribute type a Western CA will never have emitted, and the values
run to things like "3rd Floor,Sai Arcade" and "1st Floor, C-Block,
Yojana Bhawan", so they also exercise DN rendering with embedded commas
that have to be quoted or escaped. Ten DNs carry emailAddress as an
IA5String RDN, which RFC 5280 section 4.1.2.6 deprecates in favour of
subjectAltName.

One certificate -- the subject of the Customs & Central Excise iCERT CA,
under the 2002 root -- encodes its organizationName as a TeletexString
(T61String). That is a DirectoryString choice RFC 5280 section 4.1.2.4
permits only for backward compatibility, and section 7.1's name
comparison rules have to cope with comparing it against the
PrintableString the issuer used. One certificate in 112 is the only
TeletexString in any of these national corpora, so if a
name-comparison test wants a non-PrintableString, non-UTF8String
DirectoryString from a real CA, that is the one. Nine DNs use
UTF8String; the remaining attribute values are PrintableString. No DN
in the corpus holds a non-ASCII character, despite India's official
scripts -- CCA's CAs transliterate.

The older generations predate current profile norms, and it shows. All
112 do mark basicConstraints critical and none asserts cA=FALSE, but:

  - 31 carry no keyUsage extension at all, mostly the Safescrypt,
    IDRBT, NIC and (n)Code CAs under the 2002 and 2007 roots. RFC 5280
    section 4.2.1.3 does not require keyUsage, so a path validator must
    accept them -- section 6.1.4(n) only constrains the extension when
    present -- but a CA-profile check that insists on an explicit
    keyCertSign will reject all 31.
  - 1 carries keyUsage that does not assert keyCertSign: the Tata
    Consultancy Services Time Stamping Authority, expired since
    2010-07-03. That is the real section 6.1.4(n) violation -- a
    conformant validator must reject a path through it -- and it is the
    one certificate here the anchor profile in this workspace refuses.

    This line previously said 5, and named three current "SPL" CAs
    while listing two. Both halves were wrong: the census that produced
    the 5 matched `Key Usage:` unanchored, so for four certificates it
    read the `X509v3 Extended Key Usage` values instead and found no
    "Certificate Sign" in a list of TLS key purposes. All four do assert
    keyCertSign. The census is fixed; the number above is now 1 in both
    places.
  - 45 of 112 are signed with sha1WithRSAEncryption; the other 67 with
    sha256WithRSAEncryption. No SHA-384 or SHA-512, and no elliptic
    curve anywhere -- CCA's hierarchy is RSA end to end.

The run prints that profile census so the numbers above can be checked
rather than trusted, and prints any certificate with non-ASCII in its
DN, so the claim that there are none stays honest as CCA licenses new
CAs.

WHO IS MISSING, AND NOT BECAUSE THE CRAWL MISSED THEM

CCA's licensed-CA list has 23 entries; 19 of them have certificates
here. The four that do not are withheld by CCA, not lost by this
script, and the distinction is worth recording because a reader
counting CAs would otherwise suspect the crawl:

  https://cca.gov.in/indianArmy.html      HTTP 200
  https://cca.gov.in/indianNavy.html      HTTP 200
  https://cca.gov.in/indianAirForce.html  HTTP 200

each render the CA's name and the words "Records are Prohibited to
view", with no certificate link of any kind. The fourth, Assam Rifles,
is list entry 23 and has no page at all -- its list entry links to
`#.`, and `AssamRifles.html` is HTTP 404.

So this corpus is 19 of India's 23 licensed CAs, and the four absent
are the military and paramilitary ones. India publishes a licensed-CA
register that deliberately omits the certificates of its armed forces'
CAs, which is a policy choice rather than an oversight: a relying party
outside those organisations is not meant to build paths to them.

ENCODING

Subject and issuer are rendered with -nameopt oneline,-esc_msb,utf8 so
non-ASCII attribute values come out as real UTF-8 rather than RFC 2253
\\XX escapes, and the TSV is decoded as strict UTF-8: a name that did
not decode would raise here rather than reach the fixture as
replacement characters.

A VENDORED CORPUS OF REAL CERTIFICATES EXPIRES

Every certificate here has a real validity window, and here most of
them are already outside it by design -- five of seven root generations
have expired, the most recent being CCA India 2015 SPL on 2025-01-29.
Only CCA India 2022 and CCA India 2022 SPL are current, both running to
2042. A test that validated against the system clock would be testing
the calendar. So the TSV carries not_before and not_after as
Unix seconds and a test pins its own clock, partitioning the corpus by
what is in window at that clock. It also carries sigalg, so a
certificate signed with an algorithm this workspace does not implement
is distinguished from one that fails to verify.

DETERMINISM

Output is sorted by (depth, SHA-256 fingerprint), never by page or fetch
order, so an unchanged CCA regenerates byte-identically.

Each request is retried up to three times with a linear backoff before
being given up on, and a 4xx is taken as an answer rather than retried.
That matters at this scale: the run makes one request per published
certificate, and without the retries a single dropped connection
shrinks the corpus and --check reports drift that is not drift. A fetch
that still fails is warned about on stderr and skipped rather than
aborting the run, so the failure surfaces as a reviewable difference
rather than being silently committed.

One practical note: this is the slowest generator in the directory, and
not because of the certificates. cca.gov.in answers a cold run in
roughly three minutes, but it visibly throttles a client that crawls
all 113 URLs repeatedly, and a throttled request that reaches the
120-second socket timeout is then retried twice more. A back-to-back
re-run can therefore take many minutes where the first took three. Run
--check on a schedule, not in a tight loop, and if a scheduled job needs
to be quick, give it its own window rather than racing other crawls on
the same host.

USAGE

  gen.py            fetch and rewrite the fixtures
  gen.py --check    fetch and compare against the committed fixtures,
                    exiting 1 on any difference and printing it

--check exists so a drift job and the generator cannot disagree about
where the data comes from. CCA licenses and retires CAs continuously, so
drift is a reviewed diff rather than a failure to paper over: re-run
without --check, read what moved, commit.
"""

import argparse
import base64
import collections
import hashlib
import html
import pathlib
import re
import subprocess
import time
import sys
import urllib.error
import urllib.parse
import urllib.request

# Shared with the other stores under this directory: a reader addresses
# these columns by name across stores, so what is derived from OpenSSL's
# text output has to mean the same thing in every one of them. Isolated
# mode drops this script's own directory from sys.path, hence the parent.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from tsvcommon import has_policy_mappings, policy_oids_from_der


HERE = pathlib.Path(__file__).resolve().parent
STORE = "in-cca"
BASE = "https://cca.gov.in"
ROOT_INDEX = f"{BASE}/root_certificate.html"
CA_INDEX = f"{BASE}/ca_certificates.html"
AGENT = "pkix-fixture-fetch"
# A corpus that silently shrinks because one request failed would make
# --check report drift that is not drift. Retry before giving up.
ATTEMPTS = 3
BACKOFF_SECONDS = 2.0
NAMEOPT = "oneline,-esc_msb,utf8"


def fetch(url: str) -> bytes | None:
    # CCA's filenames carry raw parentheses, doubled spaces and trailing
    # spaces. quote() the path and leave the already-percent-encoded parts
    # alone, so the href goes back out as the server wrote it.
    parts = urllib.parse.urlsplit(url)
    url = urllib.parse.urlunsplit(
        parts._replace(path=urllib.parse.quote(parts.path, safe="/%()._-~"))
    )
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


def to_der(blob: bytes) -> bytes | None:
    """Decode whatever CCA served into DER.

    Tolerant on purpose; see the module docstring. A conformant reader
    would reject 21 of the 112 published files.
    """
    if blob[:1] == b"\x30":
        return blob
    try:
        body = blob.decode("ascii")
    except UnicodeDecodeError:
        return None
    body = re.sub(r"-----(BEGIN|END)[^-]*-----", "", body)
    b64 = "".join(body.split())
    try:
        der = base64.b64decode(b64, validate=True)
    except ValueError:  # binascii.Error subclasses ValueError
        return None
    return der if der[:1] == b"\x30" else None



def to_pem(der: bytes) -> str:
    b = base64.b64encode(der).decode()
    body = "\n".join(b[i : i + 64] for i in range(0, len(b), 64))
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----"


def hrefs(page: bytes, pattern: str) -> list[str]:
    """Hrefs matching pattern, as absolute URLs, in page order and deduped."""
    body = page.decode("utf-8", "replace")
    out, seen = [], set()
    for raw in re.findall(r'href\s*=\s*"([^"]*)"', body, re.I):
        h = html.unescape(raw)
        if re.search(pattern, h, re.I) and h not in seen:
            seen.add(h)
            out.append(urllib.parse.urljoin(BASE + "/", h))
    return out


def cer_urls() -> list[str]:
    """Every .cer href CCA's own index pages carry."""
    urls: list[str] = []

    roots = fetch(ROOT_INDEX)
    if roots is None:
        raise SystemExit(f"error: the RCAI root index could not be fetched: {ROOT_INDEX}")
    urls += hrefs(roots, r"\.cer$")

    index = fetch(CA_INDEX)
    if index is None:
        raise SystemExit(f"error: the CA index could not be fetched: {CA_INDEX}")
    listings = hrefs(index, r"display_cert.*\.php$")
    if not listings:
        raise SystemExit(
            f"error: {CA_INDEX} no longer links any display_cert*.php listing page.\n"
            "CCA has restructured its site; re-read the page before editing this."
        )
    for listing in listings:
        page = fetch(listing)
        if page is None:
            continue
        urls += hrefs(page, r"\.cer$")

    seen, out = set(), []
    for u in urls:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def assign_depths(certs: dict[str, dict]) -> list[dict]:
    """Breadth-first over issuer/subject canonical name hashes.

    Returns the certificates whose issuer is not in the corpus. Those are
    given depth 0 -- the spec's "if depth is not determinable, use 0" -- and
    the caller reports them, because an unanchored certificate silently
    filed as a root would corrupt any test that partitions by depth.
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
        raise SystemExit("error: no self-signed RCAI root was collected")

    while frontier:
        nxt = []
        for parent in frontier:
            for child in by_issuer[parent["subject_hash"]]:
                if child["depth"] is None:
                    child["depth"] = parent["depth"] + 1
                    nxt.append(child)
        frontier = nxt

    unanchored = [c for c in certs.values() if c["depth"] is None]
    for c in unanchored:
        c["depth"] = 0
    return unanchored


def collect() -> tuple[list[dict], list[str], list[dict]]:
    undecodable: list[str] = []
    found: dict[str, dict] = {}
    for url in cer_urls():
        blob = fetch(url)
        if blob is None:
            continue
        der = to_der(blob)
        if der is None:
            undecodable.append(url)
            continue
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
        raise SystemExit("error: CCA's index pages yielded no certificates")
    unanchored = assign_depths(found)
    certs = sorted(found.values(), key=lambda c: (c["depth"], c["sha256"]))
    return certs, undecodable, unanchored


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


def census(certs: list[dict], unanchored: list[dict], undecodable: list[str]) -> None:
    """Print what a profile check and a name-comparison test should know."""
    by_depth: dict[int, int] = {}
    for c in certs:
        by_depth[c["depth"]] = by_depth.get(c["depth"], 0) + 1
    print(
        f"{len(certs)} CA certificates: "
        + ", ".join(f"depth {d}: {n}" for d, n in sorted(by_depth.items()))
    )
    print(f"{sum(1 for c in certs if c['mappings'] == 'yes')} of {len(certs)} carry policyMappings")

    non_ascii = [c for c in certs if not c["subject"].isascii()]
    if non_ascii:
        print(f"{len(non_ascii)} have non-ASCII in the subject DN:")
        for c in non_ascii:
            print(f"  [{c['depth']}] {c['subject']}")

    no_bc = [c for c in certs if "X509v3 Basic Constraints" not in c["text"]]
    soft_bc = [c for c in certs if re.search(r"Basic Constraints: *\n", c["text"])]
    not_ca = [c for c in certs if "CA:FALSE" in c["text"]]
    # Anchored to the full extension name, and scoped to that
    # extension's own value. `Key Usage:` on its own also matches
    # `X509v3 Extended Key Usage:`, and `re.search` takes the first hit,
    # so a certificate whose EKU is printed before its keyUsage had its
    # EKU values read instead -- which never contain "Certificate Sign".
    # That counted four certificates asserting keyCertSign as lacking
    # it, and this census reported 5 where the truth is 1. Same defect
    # class as the unanchored `Policy:` regex that matched `Require
    # Explicit Policy:0`; third time in this directory.
    no_sign = [
        c
        for c in certs
        if (m := re.search(
            r"^\s*X509v3 Key Usage:.*\n((?:\s+\S.*\n)*)",
            c["text"],
            re.M,
        ))
        and "Certificate Sign" not in m.group(1)
    ]
    no_ku = [c for c in certs if "X509v3 Key Usage" not in c["text"]]
    for label, group in (
        ("no basicConstraints at all", no_bc),
        ("basicConstraints not critical", soft_bc),
        ("cA=FALSE", not_ca),
        ("keyUsage without keyCertSign", no_sign),
        ("no keyUsage at all", no_ku),
    ):
        if group:
            print(f"profile: {len(group)} with {label}:")
            for c in group:
                print(f"  [{c['depth']}] {c['subject']}")

    if unanchored:
        print(f"{len(unanchored)} have no issuer in the corpus, recorded at depth 0:")
        for c in unanchored:
            print(f"  {c['subject']}\n    issued by {c['issuer']}")
    if undecodable:
        print(f"{len(undecodable)} published files could not be decoded at all:")
        for u in undecodable:
            print(f"  {u}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="compare against the committed fixtures")
    args = ap.parse_args()

    certs, undecodable, unanchored = collect()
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
                "and commit it. CCA licensing or retiring a CA is a reviewed change,\n"
                "not a failure.",
                file=sys.stderr,
            )
            return 1
        print(f"{STORE} matches the committed fixtures ({len(certs)} CA certificates)")
        return 0

    for name, data in files.items():
        (HERE / name).write_bytes(data)
    census(certs, unanchored, undecodable)
    return 0


if __name__ == "__main__":
    sys.exit(main())
