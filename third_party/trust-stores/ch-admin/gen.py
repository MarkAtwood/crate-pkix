#!/usr/bin/env python3
"""Vendor the Swiss Government PKI, fingerprint-verified against its own pages.

WHAT THIS IS

The Swiss Government PKI (SG PKI, often "Admin-PKI" after the admin.ch
domain it serves) is run by BIT/OFIT, the Bundesamt fuer Informatik und
Telekommunikation -- the Federal Office of Information Technology,
Systems and Telecommunication. It is one of the four recognised Swiss
trust service providers and the one that serves the Federal
Administration, issuing the certificates behind admin.ch services and
the regulated signature certificates Swiss federal employees sign with.

It is small -- fourteen certificates -- and it is here for being small
and strict rather than large and ragged. Where ICP-Brasil and CCA
supply profile violations, SG PKI supplies a conformant baseline: every
certificate marks basicConstraints critical, every one asserts
keyCertSign, every subordinate carries a pathLenConstraint. A profile
check that flags nothing here and plenty elsewhere is working.

WHERE IT COMES FROM, AND HOW THAT WAS ESTABLISHED

One index page, titled "Swiss Government PKI Root Certificates":

  https://www.bit.admin.ch/en/sg-pki-ca-certificates

It links one page per root hierarchy, and this generator follows those
links rather than listing them:

  /en/sg-pki-swiss-government-root-ca-i-en     Root CA I,   class B
  /en/sg-pki-swiss-government-root-ca-iii-en   Root CA III, class C
  /en/sg-pki-swiss-government-root-ca-iv-en    Root CA IV,  class A
  /en/swiss-government-e-root01-4              E-Root01,    class E
  /de/sg-pki-swiss-government-e-root02-de      E-Root02,    class E

Each of those pages carries, for each CA in that hierarchy, both a
download URL and the certificate's SHA-1 fingerprint in print. The
download URLs are under BIT's own repository host:

  https://www.pki.admin.ch/aia/RootCAIV
  https://www.pki.admin.ch/aia/SwissGovernment-E-Root01.crt
  ... fourteen in all

Note two things about those URLs, because both will bite someone who
constructs them. The hostname must be www.pki.admin.ch: the bare
pki.admin.ch does not answer on 443 at all, so a path built without the
www looks exactly like a repository that is down. And the naming is not
uniform -- the Root CA I/III/IV hierarchies use extensionless names
("RootCAIV", "RegulatedCA02"), while the E-Root hierarchies append .crt
("SwissGovernment-E-Root01.crt"). Neither convention predicts the
other, so every URL here is read out of BIT's HTML.

The index page also links /en/sg-pki-swiss-government-pki-old-en, the
page for the retired PKI. It was checked: it publishes no certificate
download links at all, only prose, the Validator tool and an LRA-officer
area. Search engines surface a "Root CA II" and a "Root CA VI" from
older revisions of these pages, and the current pages link neither, so
those two are not vendored. That is a statement about what BIT publishes
today, established by reading the pages, not an inference from a 404.

INTEGRITY, WHICH THIS PUBLISHER MAKES POSSIBLE

Because each root page prints the SHA-1 fingerprint beside the download
link, this generator extracts the fingerprints from the page as well as
the URLs, and refuses to vendor a certificate whose SHA-1 is not among
the fingerprints printed on the page that linked it. All fourteen match
as of writing. That turns "I fetched this over TLS from a host whose
name looked right" into "the publisher's own page says this is the
certificate", which is a materially different claim, and it is the same
discipline ICP-Brasil's published SHA-512 permits in the br-icpbrasil
store.

THE BOUND

The index page, the root pages it links, and the AIA URLs those carry.
Three levels of links, all read, none constructed, and no SIA crawl --
not one of the fourteen carries subjectInfoAccess. Fourteen certificates,
37 KB of PEM. No bound beyond "what BIT links" is needed, because BIT
links a complete and deliberately short list.

DEPTH

Depth 0 is a self-signed root. Depth n+1 is a certificate whose issuer
is the subject of something at depth n, by breadth-first search over
OpenSSL's canonical name hashes (-subject_hash / -issuer_hash). SG PKI
is five two-level trees: five roots, nine issuing CAs, no
cross-certification and nothing at depth 2.

WHAT THIS EXERCISES THAT THE WEB PKI DOES NOT

Four things, three of which have nothing to do with policy processing.

First, the 2050 boundary in RFC 5280 section 4.1.2.5, which says a
notBefore or notAfter through 2049 is encoded as UTCTime and from 2050
as GeneralizedTime. SwissGovernment-E-Root01 and -E-Root02 expire in
2050 and 2056, so each has a Validity whose notBefore is a UTCTime and
whose notAfter is a GeneralizedTime -- the two encodings inside one
SEQUENCE. That is the case a date parser gets wrong by assuming a
Validity is uniformly encoded, and these are the only two certificates
in any of these national corpora that have it. The other twelve are
UTCTime throughout.

Second, organizationIdentifier (2.5.4.97) in the subject DN, which
three of the issuing CAs carry with ETSI EN 319 412-1 semantics
identifiers: "NTRCH-CHE-221.032.573" on the Regular and Regulated CA 03
certificates and "VATCH-CHE-221.032.573" on Regulated CA 02. Same legal
entity, two different registration schemes, encoded as a DN attribute a
Western web-PKI CA never emits.

Third, a lowercase countryName. The whole E-Root hierarchy writes
"C = ch" and "O = admin" in lower case, while the Root CA I/III/IV
hierarchies write "C = CH". RFC 5280 section 4.1.2.4 wants countryName
as the ISO 3166 code, and ISO 3166 alpha-2 codes are upper case; more to
the point for this crate, RFC 5280 section 7.1 name comparison is
case-insensitive for DirectoryStrings, so "C = ch" and "C = CH" must
compare equal. A corpus with both spellings from one publisher makes
that testable without inventing a certificate.

Fourth, and the one worth a test on its own: anyPolicy. Twelve of the
fourteen carry certificatePolicies, but they split in two. The six
Root CA I/III/IV certificates that have the extension assert a specific
Swiss policy OID under the 2.16.756.1.17.3 arc. The whole E-Root
hierarchy -- all six of E-Root01, E-Root02 and their four issuing CAs
-- asserts anyPolicy, 2.5.29.32.0, with a CPS qualifier and nothing
else. RFC 5280 section 6.1.3(d)(2) gives anyPolicy its own branch of
the valid_policy_tree construction, so a corpus with both kinds from
one publisher lets a policy test take the specific-OID path and the
anyPolicy path over real certificates.

That is also why policy_oids below spells anyPolicy as 2.5.29.32.0
rather than leaving it to OpenSSL, which prints it by name; see the
note on that function.

What it does not exercise: no certificate here carries policyMappings,
policyConstraints, nameConstraints or inhibitAnyPolicy. SG PKI is a
single-operator set of shallow trees with no delegation, so it never
needed any of it. For the section 6.1 policy machinery, see the
Federal PKI corpus in pkix-path/tests/fixtures/fpki.

Everything is sha256WithRSAEncryption -- no elliptic curve, no SHA-1
signature, no SHA-384.

ENCODING

Subject and issuer are rendered with -nameopt oneline,-esc_msb,utf8 so
non-ASCII attribute values come out as real UTF-8 rather than RFC 2253
\\XX escapes, and the TSV is decoded as strict UTF-8: a name that did
not decode would raise here rather than reach the fixture as
replacement characters. SG PKI needs none of it -- the DNs are ASCII,
with German spelled out in ASCII ("Bundesamt fuer Informatik", not
"fuer" with the umlaut), which is itself worth knowing if you expected
a four-language country to produce four-language DNs.

A VENDORED CORPUS OF REAL CERTIFICATES EXPIRES

Swiss Government Enhanced CA 01 expired on 1 April 2025 and BIT still
publishes it, and the rest run out between 2030 and 2056. A test that
validated against the system clock would therefore change behaviour on
dates nobody chose. So the TSV carries not_before and not_after as Unix
seconds and a test pins its own clock, partitioning the corpus by what
is in window at that clock.

DETERMINISM

Output is sorted by (depth, SHA-256 fingerprint), never by page or fetch
order, so an unchanged SG PKI regenerates byte-identically.

USAGE

  gen.py            fetch and rewrite the fixtures
  gen.py --check    fetch and compare against the committed fixtures,
                    exiting 1 on any difference and printing it

--check exists so a drift job and the generator cannot disagree about
where the data comes from. BIT rotates issuing CAs and rewrites these
pages, so drift is a reviewed diff rather than a failure to paper over:
re-run without --check, read what moved, commit.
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

HERE = pathlib.Path(__file__).resolve().parent
STORE = "ch-admin"
INDEX = "https://www.bit.admin.ch/en/sg-pki-ca-certificates"
ROOT_PAGE = r"(root-ca|e-root)"
AIA = r"https://www\.pki\.admin\.ch/aia/[A-Za-z0-9_.%-]+"
# BIT prints fingerprints as twenty space-separated hex octets.
FINGERPRINT = r"(?:[0-9a-fA-F]{2}[  ]){19}[0-9a-fA-F]{2}"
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
    return openssl(["x509", "-inform", "DER", "-noout", "-text"], der).decode("utf-8")


def field(der: bytes, flag: str) -> str:
    out = openssl(
        ["x509", "-inform", "DER", "-noout", "-nameopt", NAMEOPT, flag], der
    ).decode("utf-8")
    return " ".join(out.split("=", 1)[1].split()) if "=" in out else ""


def name_hash(der: bytes, flag: str) -> str:
    return openssl(["x509", "-inform", "DER", "-noout", flag], der).decode().strip()


def validity_unix(der: bytes) -> tuple[int, int]:
    """notBefore and notAfter as Unix seconds, via OpenSSL's own parser.

    This is why OpenSSL does the parsing rather than a regex over the DER:
    two of these certificates mix UTCTime and GeneralizedTime inside one
    Validity, and -dates renders both in the same textual form.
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


def to_der(blob: bytes) -> bytes | None:
    """Sniff DER or PEM. BIT serves DER under application/x-x509-ca-cert."""
    if blob[:1] == b"\x30":
        return blob
    body = blob.decode("ascii", "ignore")
    m = re.search(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", body, re.S)
    if not m:
        return None
    try:
        der = base64.b64decode("".join(m.group(1).split()), validate=True)
    except ValueError:
        return None
    return der if der[:1] == b"\x30" else None


ANY_POLICY = "2.5.29.32.0"


def policy_oids(t: str) -> str:
    """The certificatePolicies OIDs, with anyPolicy spelled as its OID.

    OpenSSL's -text prints the anyPolicy OID by name ("Policy: X509v3 Any
    Policy"), so a bare [0-9.]+ scan silently drops it and leaves the column
    empty -- indistinguishable from a certificate carrying no
    certificatePolicies at all. anyPolicy is load-bearing: RFC 5280
    6.1.3(d)(2) treats it as matching every policy in the initial set, and
    6.1.4 propagates it down. An empty policy_oids must therefore mean "no
    certificatePolicies" and never "anyPolicy".
    """
    found = set()
    for m in re.findall(r"Policy:\s*(X509v3 Any Policy|[0-9.]+)", t):
        found.add(ANY_POLICY if m.startswith("X509v3") else m)
    return ";".join(sorted(found))


def to_pem(der: bytes) -> str:
    b = base64.b64encode(der).decode()
    body = "\n".join(b[i : i + 64] for i in range(0, len(b), 64))
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----"


def sha1_hex(der: bytes) -> str:
    return hashlib.sha1(der).hexdigest().lower()


def root_pages() -> list[str]:
    """The per-hierarchy pages the index links."""
    page = fetch(INDEX)
    if page is None:
        raise SystemExit(f"error: the SG PKI index could not be fetched: {INDEX}")
    body = page.decode("utf-8", "replace")
    out, seen = [], set()
    for raw in re.findall(r'href\s*=\s*"([^"]*)"', body, re.I):
        h = html.unescape(raw)
        if not re.search(ROOT_PAGE, h, re.I):
            continue
        url = urllib.parse.urljoin(INDEX, h)
        if url not in seen:
            seen.add(url)
            out.append(url)
    if not out:
        raise SystemExit(
            f"error: {INDEX} no longer links any root-CA page.\n"
            "BIT has restructured the site; re-read the page before editing this."
        )
    return out


def published() -> dict[str, set[str]]:
    """AIA URL -> the SHA-1 fingerprints printed on the page that linked it.

    Keeping the fingerprints per page rather than in one global set means a
    certificate has to match something its own hierarchy's page printed, not
    merely something BIT printed somewhere.
    """
    out: dict[str, set[str]] = {}
    for page_url in root_pages():
        page = fetch(page_url)
        if page is None:
            continue
        body = page.decode("utf-8", "replace")
        fps = {
            re.sub(r"[^0-9a-f]", "", m.lower())
            for m in re.findall(FINGERPRINT, body)
        }
        for url in dict.fromkeys(re.findall(AIA, body)):
            out.setdefault(url, set()).update(fps)
    if not out:
        raise SystemExit("error: no AIA certificate URL was found on any SG PKI root page")
    return out


def assign_depths(certs: dict[str, dict]) -> list[dict]:
    """Breadth-first over issuer/subject canonical name hashes."""
    by_issuer: dict[str, list[dict]] = collections.defaultdict(list)
    for c in certs.values():
        by_issuer[c["issuer_hash"]].append(c)

    frontier = []
    for c in certs.values():
        if c["subject_hash"] == c["issuer_hash"]:
            c["depth"] = 0
            frontier.append(c)
    if not frontier:
        raise SystemExit("error: no self-signed SG PKI root was collected")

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


def collect() -> tuple[list[dict], list[dict]]:
    found: dict[str, dict] = {}
    unverified = []
    for url, fingerprints in published().items():
        blob = fetch(url)
        if blob is None:
            continue
        der = to_der(blob)
        if der is None:
            unverified.append(f"{url}: served bytes are neither DER nor PEM")
            continue
        if sha1_hex(der) not in fingerprints:
            unverified.append(
                f"{url}: SHA-1 {sha1_hex(der)} is not among the fingerprints its page prints"
            )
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
            "mappings": "yes" if "X509v3 Policy Mappings" in t else "no",
            "policies": policy_oids(t),
            "not_before": not_before,
            "not_after": not_after,
            "sigalg": sigalg.group(1) if sigalg else "",
            "text": t,
        }
    if unverified:
        raise SystemExit(
            "error: a certificate could not be verified against BIT's own pages, "
            "so nothing is written:\n"
            + "\n".join(f"  {u}" for u in unverified)
            + "\nEither BIT rotated a CA without updating the printed fingerprint, "
            "or something is serving bytes BIT did not publish. Read the page."
        )
    if not found:
        raise SystemExit("error: SG PKI's pages yielded no certificates")
    unanchored = assign_depths(found)
    return sorted(found.values(), key=lambda c: (c["depth"], c["sha256"])), unanchored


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


def census(certs: list[dict], unanchored: list[dict]) -> None:
    by_depth: dict[int, int] = {}
    for c in certs:
        by_depth[c["depth"]] = by_depth.get(c["depth"], 0) + 1
    print(
        f"{len(certs)} CA certificates, SHA-1-verified against BIT's pages: "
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
        print("profile: nothing flagged; every certificate marks basicConstraints "
              "critical and asserts keyCertSign")

    lower_c = [c for c in certs if re.search(r"\bC = [a-z]{2}\b", c["subject"])]
    print(f"{len(lower_c)} of {len(certs)} spell countryName in lower case")

    if unanchored:
        print(f"{len(unanchored)} have no issuer in the corpus, recorded at depth 0:")
        for c in unanchored:
            print(f"  {c['subject']}\n    issued by {c['issuer']}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="compare against the committed fixtures")
    args = ap.parse_args()

    certs, unanchored = collect()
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
                "and commit it. BIT rotating an issuing CA is a reviewed change, not\n"
                "a failure.",
                file=sys.stderr,
            )
            return 1
        print(f"{STORE} matches the committed fixtures ({len(certs)} CA certificates)")
        return 0

    for name, data in files.items():
        (HERE / name).write_bytes(data)
    census(certs, unanchored)
    return 0


if __name__ == "__main__":
    sys.exit(main())
