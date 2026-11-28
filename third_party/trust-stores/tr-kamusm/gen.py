#!/usr/bin/env python3
"""Vendor Kamu SM, Turkey's public-sector PKI, for non-Latin name comparison.

WHAT THIS IS

Kamu SM -- Kamu Sertifikasyon Merkezi, the Public Certification Centre
-- is operated by BILGEM, the informatics and information security
research centre of TUBITAK, Turkey's national research council. It
issues the qualified electronic certificates used by Turkish public
institutions, the "mali muhur" fiscal seal that every Turkish e-invoice
carries, and the SSL certificates for state web services; its SSL roots
are in the Mozilla and Microsoft root programs.

It is here for one reason above the others: the subject names are
written in Turkish, in real UTF-8, by a CA that has been operating
since 2007. Everything else in this directory transliterates.

WHERE IT COMES FROM, AND HOW THAT WAS ESTABLISHED

The Kamu SM home page, https://kamusm.bilgem.tubitak.gov.tr/, carries a
link captioned "Kok Sertifikalari ve Iptal Listeleri" (root
certificates and revocation lists) that goes to

  https://sertifikalar.kamusm.gov.tr/

a page titled "Kamu SM - Kok ve Alt Kok Sertifikalari" (root and
sub-root certificates). It is sectioned by hierarchy -- KOK, EYP KOK,
Kurumsal KOK, SSL KOK, MOBIL KOK -- and each row links a .crt or .cer
beside its .crl. This generator scrapes the certificate hrefs off that
page and follows nothing else.

Those hrefs point at two hosts: relative paths under
sertifikalar.kamusm.gov.tr, and absolute URLs under
https://www.kamusm.gov.tr/BilgiDeposu/. Both spellings are the
publisher's own, so both are used as written; several certificates are
published at more than one URL and are deduplicated by SHA-256.

Do not construct paths under either host. Kamu SM's own naming is
inconsistent in ways no convention predicts -- KOKSHS.crt, KOKSHS.v2.crt
and C-DER/KOKSHS.v3.cer are three generations of the same root under
three different spellings, and the subordinate files are named for
service abbreviations (NESHS, CSHS, EMUHUR, KSIFRELEME, MMESHS) that
appear nowhere in the certificates.

THE BOUND

One page, scraped once. No SIA crawl: not one of the 42 carries
subjectInfoAccess, which was checked rather than assumed, and the page
is Kamu SM's own complete enumeration of its roots and sub-roots, which
is a bound set by the publisher rather than by a crawl depth. It comes
to 42 hrefs and, after deduplication by SHA-256, 42 distinct
certificates.

WHAT IS DELIBERATELY NOT COLLECTED

The same page has a final section, "Guvenli Kok Sertifika Deposu"
(secure root certificate store), publishing

  https://sertifikalar.kamusm.gov.tr/depo/SertifikaDeposu.xml
  https://sertifikalar.kamusm.gov.tr/depo/SertifikaDeposu.svt

which are Turkey's national trust list as Kamu SM distributes it to
signature-validation software: 31 roots and 20 further certificates,
each as base64 DER in an <mValue> element, each row carrying an
<mSatirImzasi> signature by Kamu SM, with the .svt being the same data
as a SQLite database. That list is mostly the commercial Turkish trust
service providers -- e-Guven, TURKTRUST, E-Tugra, EBG, e-imzaTR -- not
Kamu SM's own hierarchy, so it belongs in a store of its own rather than
here. It is worth one: those CAs' names are also Turkish, the per-row
signatures are a signed-trust-list shape nothing else in this tree has,
and the XML is a stable machine-readable format. This file does not
collect it, and does not pretend the omission is anything but a scope
decision.

The sibling page /depo/sertifikalar/diger.jsp on the TUBITAK host
publishes Kamu SM's OCSP responder and timestamp certificates. Those are
end-entity certificates, not CAs, so they are out of scope here too.

DEPTH

Depth 0 is a self-signed root. Depth n+1 is a certificate whose issuer
is the subject of something at depth n, by breadth-first search over
OpenSSL's canonical name hashes (-subject_hash / -issuer_hash). A
certificate reachable by several paths gets its shortest depth, which
matters here: see the root rollover below.

WHAT THIS EXERCISES THAT THE WEB PKI DOES NOT

Turkish subject names, in a corpus where the same organisation spells
itself two different ways.

The e-signature hierarchy writes its DNs in Turkish --
"Turkiye Bilimsel ve Teknolojik Arastirma Kurumu - TUBITAK" is really
spelled with U+00FC, U+0131, U+015F and, in TUBITAK, U+0130 LATIN
CAPITAL LETTER I WITH DOT ABOVE. The SSL hierarchy, built for a
browser root program, writes the identical organisation in ASCII:
"Turkiye Bilimsel ve Teknolojik Arastirma Kurumu - TUBITAK" with plain
i, u and s. Same legal entity, same operator, two orthographies, both
live, both in this corpus. For a crate implementing RFC 5280 section 7.1
name comparison that is the useful case, because U+0130 is the letter
that breaks naive case folding: lowercasing it the Unicode default way
yields "i" plus a combining dot, while Turkish locale rules yield "i",
and uppercasing Turkish dotless U+0131 yields "I". A comparison that
case-folds without care will either match two names that differ or fail
to match two that do not.

A ROOT ROLLOVER, PUBLISHED AS BOTH CERTIFICATES

"TUBITAK Kamu SM SSL Kok Sertifikasi - Surum 2" appears twice in this
corpus with the same subject and the same key: once self-signed, and
once issued by Surum 1. That is a rollover cross-certificate, and it is
the shape that makes path building a search rather than a walk -- a
validator handed the Surum 2 leaf chain can terminate at Surum 2 as an
anchor or continue through Surum 1, and RFC 5280 section 6.1 has
nothing to say about which, because choosing the path is the caller's
problem. The sort puts the self-signed copy at depth 0 and the
cross-certificate at depth 1, so a test can pick either.

POLICY OIDS, INCLUDING anyPolicy

Twenty-nine of the 42 carry certificatePolicies. Five of those assert
anyPolicy, 2.5.29.32.0 -- the SSL hierarchy and the Travel Rule CA,
which are the ones built for browser and regulatory consumption rather
than for Turkish e-signature policy. RFC 5280 section 6.1.3(d)(2) gives
anyPolicy its own branch of the valid_policy_tree construction, so the
policy_oids column spells it as its OID rather than letting OpenSSL
print it by name; see the note on policy_oids below. No certificate here
carries policyMappings, policyConstraints, nameConstraints or
inhibitAnyPolicy -- Kamu SM is a single-operator set of trees with no
cross-certification to anyone else's PKI, so it never needed them.

The run prints a profile census -- basicConstraints absent or
non-critical, cA=FALSE, keyUsage without keyCertSign -- and a census of
policyMappings, policyConstraints, nameConstraints and inhibitAnyPolicy,
so the claims a test depends on can be checked rather than trusted.

ENCODING

This is the store where encoding matters, so it is handled explicitly.
Subject and issuer are rendered with -nameopt oneline,-esc_msb,utf8, so
attribute values come out as real UTF-8 instead of the RFC 2253 \\XX
escapes OpenSSL emits by default, and the result is decoded as strict
UTF-8 -- a name that did not decode would raise here rather than reach
the TSV as replacement characters. The run also asserts that no rendered
name contains U+FFFD and that none contains a literal "\\x" escape,
because both are how mojibake would arrive if OpenSSL's flags were ever
changed, and a silent "T\\xC3\\x9CB\\xC4\\xB0TAK" in the fixture would
make every name-comparison test meaningless.

The certificate files themselves are served as DER by some rows and PEM
by others, with no pattern and with Content-Type that does not
distinguish them, so each is sniffed rather than assumed.

A VENDORED CORPUS OF REAL CERTIFICATES EXPIRES

Kamu SM has rolled its root seven times, Surum 7 as recently as
September 2025, and still publishes every earlier generation, so a good
part of this corpus is expired by design. A test that validated against
the system clock would be testing the calendar. So the TSV carries
not_before and not_after as Unix seconds and a test pins its own clock,
partitioning the corpus by what is in window at that clock.

DETERMINISM

Output is sorted by (depth, SHA-256 fingerprint), never by page or fetch
order, so an unchanged Kamu SM regenerates byte-identically.

Each request is retried up to three times with a linear backoff before
being given up on, and a 4xx is taken as an answer rather than retried.
That matters at this scale: the run makes one request per published
certificate, and without the retries a single dropped connection
shrinks the corpus and --check reports drift that is not drift. A fetch
that still fails is warned about on stderr and skipped rather than
aborting the run, so the failure surfaces as a reviewable difference
rather than being silently committed.

USAGE

  gen.py            fetch and rewrite the fixtures
  gen.py --check    fetch and compare against the committed fixtures,
                    exiting 1 on any difference and printing it

--check exists so a drift job and the generator cannot disagree about
where the data comes from. Kamu SM announced in 2026 that SSL issuance
moves to a new sub-root hierarchy, so this store will drift; drift is a
reviewed diff rather than a failure to paper over: re-run without
--check, read what moved, commit.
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
STORE = "tr-kamusm"
INDEX = "https://sertifikalar.kamusm.gov.tr/"
AGENT = "pkix-fixture-fetch"
# A corpus that silently shrinks because one request failed would make
# --check report drift that is not drift. Retry before giving up.
ATTEMPTS = 3
BACKOFF_SECONDS = 2.0
NAMEOPT = "oneline,-esc_msb,utf8"
EXTENSIONS = r"\.(crt|cer|der|pem|p7b|p7c)$"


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
    """Sniff DER or PEM. Kamu SM serves both, with no distinguishing header."""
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


def cert_urls() -> list[str]:
    """Every certificate href the documented index page carries."""
    page = fetch(INDEX)
    if page is None:
        raise SystemExit(f"error: the Kamu SM certificate index could not be fetched: {INDEX}")
    body = page.decode("utf-8", "replace")
    out, seen = [], set()
    for raw in re.findall(r'href\s*=\s*"([^"]*)"', body, re.I):
        h = html.unescape(raw)
        if not re.search(EXTENSIONS, h, re.I):
            continue
        url = urllib.parse.urljoin(INDEX, h)
        if url not in seen:
            seen.add(url)
            out.append(url)
    if not out:
        raise SystemExit(
            f"error: {INDEX} no longer links any certificate file.\n"
            "Kamu SM has restructured the page; re-read it before editing this."
        )
    return out


def assign_depths(certs: dict[str, dict]) -> list[dict]:
    """Breadth-first over issuer/subject canonical name hashes.

    Returns the certificates with no issuer in the corpus. Those are given
    depth 0 and reported, rather than silently filed as roots, because a
    test that partitions by depth would otherwise be partitioning on a lie.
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
        raise SystemExit("error: no self-signed Kamu SM root was collected")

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


def check_encoding(certs: list[dict]) -> None:
    """Refuse to write mojibake. See ENCODING in the module docstring."""
    bad = []
    for c in certs:
        for which in ("subject", "issuer"):
            v = c[which]
            if "�" in v:
                bad.append(f"{which} holds U+FFFD: {v!r}")
            if re.search(r"\\x[0-9A-Fa-f]{2}", v):
                bad.append(f"{which} holds an RFC 2253 hex escape: {v!r}")
    if bad:
        raise SystemExit(
            "error: a name did not decode cleanly, so the fixture is not written:\n"
            + "\n".join(f"  {b}" for b in bad)
            + "\nCheck the -nameopt flags, and report the certificate rather than "
            "committing replacement characters."
        )


def collect() -> tuple[list[dict], list[str], list[dict]]:
    undecodable: list[str] = []
    found: dict[str, dict] = {}
    for url in cert_urls():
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
            "mappings": "yes" if "X509v3 Policy Mappings" in t else "no",
            "policies": policy_oids(t),
            "not_before": not_before,
            "not_after": not_after,
            "sigalg": sigalg.group(1) if sigalg else "",
            "text": t,
        }
    if not found:
        raise SystemExit("error: the Kamu SM index yielded no certificates")
    unanchored = assign_depths(found)
    certs = sorted(found.values(), key=lambda c: (c["depth"], c["sha256"]))
    check_encoding(certs)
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

    for label, marker in (
        ("policyMappings", "X509v3 Policy Mappings"),
        ("policyConstraints", "X509v3 Policy Constraints"),
        ("nameConstraints", "X509v3 Name Constraints"),
        ("inhibitAnyPolicy", "X509v3 Inhibit Any Policy"),
        ("certificatePolicies", "X509v3 Certificate Policies"),
    ):
        print(f"{sum(1 for c in certs if marker in c['text'])} of {len(certs)} carry {label}")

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
    for label, group in (
        ("no basicConstraints at all", no_bc),
        ("basicConstraints not critical", soft_bc),
        ("cA=FALSE", not_ca),
        ("no keyUsage at all", no_ku),
        ("keyUsage without keyCertSign", no_sign),
    ):
        if group:
            print(f"profile: {len(group)} with {label}:")
            for c in group:
                print(f"  [{c['depth']}] {c['subject']}")

    dupes = collections.Counter(c["subject_hash"] for c in certs)
    for h, n in sorted(dupes.items()):
        if n > 1:
            names = sorted({c["subject"] for c in certs if c["subject_hash"] == h})
            print(f"{n} certificates share one subject (rollover or cross-certificate):")
            for name in names:
                print(f"  {name}")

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
                "and commit it. Kamu SM rolling a root is a reviewed change, not a\n"
                "failure.",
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
