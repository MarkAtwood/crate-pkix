#!/usr/bin/env python3
"""Vendor the CPU vendors' confidential-computing attestation roots.

WHO PUBLISHES THIS

Two silicon vendors, each running its own attestation PKI for its own
trusted execution environment, each publishing the roots of that PKI
from its own host over anonymous HTTPS.

Intel. Two roots for two generations of SGX attestation, and the two
intermediates beneath the current one:

  - `CN=Intel SGX Root CA` anchors DCAP / ECDSA attestation. Every
    Provisioning Certification Key (PCK) certificate a platform presents
    chains to it, and TDX quote verification uses the same root. This is
    the one a relying party needs today.
  - `CN=Intel SGX PCK Platform CA` and `CN=Intel SGX PCK Processor CA`
    sit under it and are the CAs that actually issue PCK certificates.
    Which of the two a platform uses depends on how its provisioning was
    done -- multi-package platforms get Platform, single-socket parts
    get Processor -- so a complete DCAP path needs both.
  - `CN=Intel SGX Attestation Report Signing CA` anchors the older EPID
    Intel Attestation Service, whose report-signing certificate chains
    to it. Retained by Intel, and kept here, because it is the same
    publisher's second attempt at the same job -- see the encoding
    finding below, which only one of the pair exhibits.

AMD. The Key Distribution Service publishes, per CPU generation, the
chain above the per-chip attestation key:

  - `CN=ARK-<gen>`, the AMD Root Key, self-signed, one per generation.
  - `CN=SEV-<gen>`, the AMD SEV Signing Key, which endorses each chip's
    Versioned Chip Endorsement Key (VCEK).
  - `CN=SEV-VLEK-<gen>`, the counterpart that endorses a Versioned
    Loaded Endorsement Key (VLEK), the cloud-provider-held alternative
    to a per-chip key.

WHERE THE ENDPOINTS COME FROM

Intel's two certificates are served from
`certificates.trustedservices.intel.com`, which is the host the SGX Root
CA names in its own cRLDistributionPoints:
`https://certificates.trustedservices.intel.com/IntelSGXRootCA.der`.
That file is worth a note of its own -- despite the `.der` extension it
is not a certificate but a CRL, 294 bytes, which `openssl crl` reads
and `openssl x509` refuses. The IAS root points its CRL at a different
host, `http://trustedservices.intel.com/content/CRL/SGX/`, which
answers HTTP 403 to this egress; its certificate is nonetheless served
from the `certificates.` host like the other. Both certificate URLs
answer HTTP 200 with no authentication, and the DCAP root is
additionally served as `.cer` in DER with the same SHA-256 digest as
the `.pem`.

AMD's are `https://kdsintf.amd.com/{vcek,vlek}/v1/<gen>/cert_chain`,
the path that the SEV-SNP firmware ABI specification and AMD's own
`sev-guest`/`snpguest` tooling use to retrieve the chain above a VCEK or
VLEK. The generation name is a path segment, so which generations exist
is a question the publisher answers rather than one this script assumes:
GENERATIONS below is a candidate list and every name on it is tried.

At the time of writing the answers were:

  Milan   vcek 200  vlek 200
  Genoa   vcek 200  vlek 200
  Turin   vcek 200  vlek 200
  Venice  vcek 200  vlek 404
  Naples  vcek 404  vlek 404
  Rome    vcek 404  vlek 404
  Bergamo vcek 404  vlek 404
  Siena   vcek 404  vlek 404

Naples and Rome predate SEV-SNP and have no VCEK PKI at all. Bergamo and
Siena are Genoa-family parts and are served under `Genoa`, not under
their own names -- so a 404 here is the publisher saying "not at this
name", not an outage. Venice is the newest part and its VLEK chain is
not published yet; its VCEK chain is. A 404 is therefore recorded as an
absence and a non-404 failure aborts the run, because a corpus that came
back short because one request failed is indistinguishable in the diff
from AMD retiring a generation.

WHY THIS STORE IS WORTH VENDORING

An unusually blunt profile finding, from one publisher, in one store.
Both Intel roots assert the same notAfter instant -- 2049-12-31
23:59:59Z, the last second RFC 5280 section 4.1.2.5 assigns to UTCTime --
and they encode it differently:

  Intel SGX Root CA                        UTCTIME          491231235959Z
  Intel SGX Attestation Report Signing CA  GENERALIZEDTIME  20491231235959Z

Section 4.1.2.5.1 is a MUST: "CAs conforming to this profile MUST always
express certificate validity dates through the year 2049 as UTCTime".
The DCAP root obeys it; the IAS root does not. Same company, same
instant, same field, one encoding each side of the rule. That is a test
fixture for the 2049/2050 boundary which no synthetic certificate can
match for authority, and it is why both Intel roots are here rather than
just the current one.

AMD breaks the same MUST in the other field, independently, which is why
this is a property of the boundary rather than an Intel bug. The two
Venice certificates are the first AMD parts whose notAfter falls past
2049 -- 2050-04-29 -- so RFC 5280 section 4.1.2.5.2 requires
GENERALIZEDTIME there, and AMD duly uses it. It then uses
GENERALIZEDTIME for the notBefore of 2025-04-29 as well, where section
4.1.2.5.1 requires UTCTime. Every other AMD generation encodes both
dates UTCTIME, correctly, because both fall before 2050. So the
committed data holds, in eleven AMD certificates:

  Milan, Genoa, Turin   notBefore UTCTIME     notAfter UTCTIME
  Venice                notBefore GENERALIZEDTIME (violates 4.1.2.5.1)
                        notAfter  GENERALIZEDTIME (required by 4.1.2.5.2)

and in two Intel ones:

  SGX Root CA           notAfter 2049-12-31 UTCTIME         (conforms)
  SGX Attestation CA    notAfter 2049-12-31 GENERALIZEDTIME (violates)

Two publishers, three ways of getting the 2049 rule wrong or right, all
in fifteen certificates. A validator that accepts either encoding for
any date behaves differently from one that enforces the MUST, and this
store is where that difference shows up.

The rest of the value is algorithm and name shape:

  - All eleven AMD certificates are signed RSASSA-PSS, SHA-384 with
    MGF1-SHA-384 and a 48-octet salt (`Salt Length: 0x30`), over a
    4096-bit RSA key. A published root signed with
    PSS rather than PKCS#1 v1.5 is rare; the web PKI has none. A validator
    that treats `rsaEncryption` and `rsassaPss` as interchangeable, or
    that ignores the PSS parameters, is wrong here and nowhere else in
    this directory.
  - AMD's distinguished names are ordered OU, C, L, ST, O, CN -- the
    RDN sequence is not the conventional country-first order, and `OU =
    Engineering` leads. Name chaining is an octet comparison of the
    encoded sequence, so order is semantically load-bearing; code that
    reassembles a DN from a dictionary of attributes gets this wrong.
  - Intel's two roots do not agree with each other either: the SGX Root
    CA runs CN, O, L, ST, C and the Attestation Report Signing CA runs
    C, ST, L, O, CN -- exactly reversed. With AMD's ordering that is
    three distinct RDN sequences over almost the same attribute set, in
    one store, from two publishers.
  - No certificate here carries certificatePolicies, policyMappings,
    policyConstraints or inhibitAnyPolicy. Not one of the fifteen. The
    entire RFC 5280
    section 6.1.3(d) policy machinery is unexercised by the silicon
    attestation PKIs, exactly as `matter-paa` found for Matter. Three
    independent device-PKI populations agreeing is evidence that policy
    processing is a web-PKI and government-PKI concern and that a
    device-attestation validator will never see it.
  - No extendedKeyUsage either, and no TCG DICE extension: the
    2.23.133.* arc is empty across all of these. The DICE material in
    this directory is in `caliptra-dice`, and that it is absent *here*
    is the measurement -- a CPU vendor's attestation root is a plain
    RFC 5280 CA certificate, and the interesting non-conformance is in
    its encoding rather than its extension set.

A SUBORDINATE THAT OUTLIVES ITS ISSUER

`SEV-VLEK-Milan` runs to 2047-11-16. `ARK-Milan`, which signed it, runs
to 2045-10-22. The same holds for Genoa: the VLEK signing key was minted
two years after the generation's root and given its own full 25-year
window. RFC 5280 does not forbid this -- notAfter is not required to
nest -- but section 6.1.3(a)(2) checks each certificate in the path
against the same validation time, so any path through SEV-VLEK-Milan
after 2045-10-22 fails on the root rather than on the leaf. A corpus
that only held nested windows would never produce that failure.

DEPTH

Computed from issuer/subject linkage, not from position in the fetched
chain: 0 for a self-signed certificate, otherwise one more than its
issuer's. So the two Intel roots and the four ARKs sit at 0, and the two
Intel PCK CAs together with every SEV and SEV-VLEK signing key at 1 --
six rows at depth 0 and nine at depth 1. No end-entity certificate is
here: a VCEK is minted per chip against a hardware measurement and is
not published, and a PCK certificate is issued per platform against a
platform identity.

PRODUCTION OR TEST

Every certificate in this store is production key material, which the
`key_status` column records as `production` for each row. These are the
roots a relying party actually anchors to when it verifies an SGX, TDX
or SEV-SNP attestation. Nothing in this store is a development or test
key. The test key material in this directory is in `caliptra-dice`, kept
separate for exactly that reason.

A VENDORED CORPUS OF REAL CERTIFICATES EXPIRES

The shortest window here ends 2045-10-22 and the longest 2050-04-29, so
nothing in this store falls out of validity on any timescale that
matters to the monthly drift job. The TSV still carries `not_before` and
`not_after` as Unix seconds and `sigalg`, so a test pins its own clock
and distinguishes an unimplemented algorithm from a verification
failure.

WHAT IS NOT HERE, AND WHY

  - `CN=Intel SGX TCB Signing`, which signs the TCB-info and QE-identity
    documents a DCAP verifier consults. It is reachable the same way the
    PCK CAs are, in the `TCB-Info-Issuer-Chain` header of

      https://api.trustedservices.intel.com/sgx/certification/v4/tcb
          ?fmspc=00906ED50000

    which answered HTTP 200 with 10071 bytes when this was written, and
    it is a more interesting certificate than either PCK CA:
    basicConstraints critical CA:FALSE with keyUsage critical
    digitalSignature and *nonRepudiation*, a bit almost nothing else in
    this directory sets, over P-256, valid 2025-05-06 to 2032-05-06. It
    is left out because that query is parameterised by an FMSPC -- a
    platform model identifier -- and hardcoding one makes a monthly
    drift job depend on Intel continuing to serve TCB data for one
    particular CPU model. The recipe is recorded here so a reader who
    wants the certificate can get it in one command; it is not worth
    the fragility in the fixture.
  - Apple's attestation roots. They exist, they are fetchable, and they
    are in the sibling `apple-attest` store rather than here, because
    Apple attests an app or a passkey rather than a confidential-compute
    enclave and publishes per-file rather than per-chain.
  - ARM CCA attestation roots. Per-silicon-partner and not centrally
    published, so there is no URL to name.
  - NVIDIA GPU attestation roots. The device certificate chain is read
    out of the GPU and the remote attestation service endpoint is not an
    anonymous certificate distribution point, so nothing was retrievable
    the way everything else here was.

TSV COLUMNS

The shared columns, then four this store adds:

  key_status  `production` or `test`. Always `production` here.
  publisher   `Intel` or `AMD`.
  tcg_exts    TCG arc (2.23.133.*) extension OIDs present, `!`-suffixed
              when critical, `;`-separated. Empty for every row here.
  crit_exts   every critical extension OID, sorted, `;`-separated.
  eku_oids    the key-purpose OIDs in extendedKeyUsage. Empty for every
              row here; no silicon attestation root constrains EKU.
  line        the product line a certificate was fetched for: an AMD CPU
              generation, or `sgx-dcap` / `sgx-ias` for Intel. A
              certificate served under more than one line -- an ARK
              appears in both that generation's VCEK and VLEK chains --
              carries them `;`-separated.

`tcg_exts` and `crit_exts` come from a hand-walk of the DER extension
list rather than from OpenSSL's text rendering, because criticality
read out of `openssl x509 -text` depends on how OpenSSL chose to print
the extension, and the ML-DSA certificates in the sibling
`caliptra-dice` store show that that rendering can fail partway.

DETERMINISM

Output is sorted by (depth, SHA-256 fingerprint), never by fetch order,
so an unchanged publisher produces a byte-identical file and `--check`
can treat any difference as real drift.

USAGE

  gen.py            fetch and rewrite the fixtures
  gen.py --check    fetch and compare against the committed fixtures,
                    exiting 1 on any difference and printing it

`--check` exists so the drift job and the generator cannot disagree
about where the data comes from. A vendor shipping a new CPU generation
is not a repository bug, so drift is a reviewed diff rather than a
failure to paper over: re-run without --check, read what moved, commit.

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
STORE = "attest-tee"

INTEL = "https://certificates.trustedservices.intel.com"
# (url, line) -- `line` goes in the TSV so a reader can tell which Intel
# attestation generation a root belongs to without matching on the CN.
INTEL_ROOTS = [
    (f"{INTEL}/Intel_SGX_Provisioning_Certification_RootCA.pem", "sgx-dcap"),
    (f"{INTEL}/Intel_SGX_Attestation_RootCA.pem", "sgx-ias"),
]

# The two DCAP intermediates are not published as files. They arrive in a
# response *header*: a GET of the PCK CRL for either CA answers with
# `SGX-PCK-CRL-Issuer-Chain`, a percent-encoded PEM chain holding that
# CA and the root above it. Documented in Intel's PCS API reference as
# the issuer chain of the CRL. Two quirks worth knowing: a HEAD of the
# same URL answers HTTP 404 while the GET answers 200, and the chain
# comes back URL-encoded, so it needs unquoting before it is PEM.
INTEL_PCK_CRLS = [
    ("https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=platform",
     "SGX-PCK-CRL-Issuer-Chain", "sgx-dcap"),
    ("https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=processor",
     "SGX-PCK-CRL-Issuer-Chain", "sgx-dcap"),
]

AMD_KDS = "https://kdsintf.amd.com"
# Candidates, not an assertion. Every name is tried against both key
# types and a 404 is recorded as "the publisher does not serve this";
# see the module docstring for what each 404 means.
GENERATIONS = ["Naples", "Rome", "Milan", "Genoa", "Bergamo", "Siena", "Turin", "Venice"]
KEY_TYPES = ["vcek", "vlek"]

AGENT = "pkix-fixture-fetch"
# A corpus that silently shrinks because one request failed would make
# --check report drift that is not drift. Retry before giving up.
ATTEMPTS = 3
BACKOFF_SECONDS = 2.0

EXIT_OK, EXIT_DRIFT = 0, 1

PEM_BLOCK = re.compile(
    r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S
)


def fetch(url: str) -> bytes | None:
    """The body, or None when the publisher answered 404.

    A 404 is an answer: this script asks for product lines that may not
    exist. Any other failure, after retries, is fatal rather than an
    absence, because a short corpus and a retired product line look the
    same in the diff.
    """
    req = urllib.request.Request(url, headers={"User-Agent": AGENT})
    for attempt in range(1, ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            # Any other 4xx is an answer too, but not one that means
            # "absent", so it must not be swallowed.
            if 400 <= e.code < 500:
                raise SystemExit(f"error: {url}: HTTP {e.code}")
            last = f"HTTP {e.code}"
        except (urllib.error.URLError, OSError) as e:
            last = f"{type(e).__name__}: {str(e)[:120]}"
        if attempt < ATTEMPTS:
            time.sleep(BACKOFF_SECONDS * attempt)
    raise SystemExit(f"error: {url}: gave up after {ATTEMPTS} attempts: {last}")


def fetch_header(url: str, name: str) -> str:
    """One response header from a GET, or a fatal exit.

    The body is read and discarded: these endpoints serve a CRL, and
    what is wanted is the issuer chain they carry alongside it. Reading
    the body anyway keeps the connection behaviour ordinary.
    """
    req = urllib.request.Request(url, headers={"User-Agent": AGENT})
    for attempt in range(1, ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                r.read()
                value = r.headers.get(name)
                if not value:
                    raise SystemExit(
                        f"error: {url}: answered HTTP {r.status} without a "
                        f"{name} header, so the DCAP intermediates cannot be "
                        "recovered from it"
                    )
                return value
        except urllib.error.HTTPError as e:
            if 400 <= e.code < 500:
                raise SystemExit(f"error: {url}: HTTP {e.code}")
            last = f"HTTP {e.code}"
        except (urllib.error.URLError, OSError) as e:
            last = f"{type(e).__name__}: {str(e)[:120]}"
        if attempt < ATTEMPTS:
            time.sleep(BACKOFF_SECONDS * attempt)
    raise SystemExit(f"error: {url}: gave up after {ATTEMPTS} attempts: {last}")


def openssl(args: list[str], data: bytes) -> bytes:
    r = subprocess.run(["openssl", *args], input=data, capture_output=True)
    if r.returncode != 0:
        raise SystemExit(f"error: openssl {' '.join(args)}: {r.stderr.decode()[:200]}")
    return r.stdout


def pem_blocks_to_ders(blob: bytes) -> list[bytes]:
    """Every PEM certificate in a body, as DER, in the order it appears."""
    out = []
    for block in PEM_BLOCK.findall(blob.decode("utf-8", "replace")):
        b64 = "".join(l for l in block.splitlines() if not l.startswith("-----"))
        out.append(base64.b64decode(b64))
    return out


# -- DER extension walk ----------------------------------------------------
#
# Criticality is read out of the certificate rather than out of
# `openssl x509 -text`, because the text rendering of an extension
# depends on whether OpenSSL recognises it, and because a certificate
# whose public key OpenSSL cannot parse still has to yield its extension
# list. The structure walked is RFC 5280 section 4.1:
#
#   Certificate     ::= SEQUENCE { tbsCertificate, sigAlg, sigValue }
#   TBSCertificate  ::= SEQUENCE { ..., extensions [3] EXPLICIT Extensions }
#   Extension       ::= SEQUENCE { extnID OID, critical BOOLEAN DEFAULT
#                                  FALSE, extnValue OCTET STRING }


def _tlv(buf: bytes, i: int) -> tuple[int, int, int]:
    """One DER TLV at `i`: its tag, and the value's start and end."""
    tag = buf[i]
    n = buf[i + 1]
    i += 2
    if n < 0x80:
        length = n
    else:
        k = n & 0x7F
        if k == 0 or k > 4:
            raise SystemExit(f"error: unsupported DER length at offset {i - 2}")
        length = int.from_bytes(buf[i : i + k], "big")
        i += k
    return tag, i, i + length


def _children(buf: bytes, start: int, end: int):
    i = start
    while i < end:
        tag, vs, ve = _tlv(buf, i)
        yield tag, vs, ve
        i = ve


def _oid(buf: bytes, start: int, end: int) -> str:
    """Dotted form of a DER OBJECT IDENTIFIER value."""
    if start >= end:
        raise SystemExit("error: empty OID in extension list")
    first = buf[start]
    # The first octet packs the first two arcs as 40*a + b, except that
    # arc 2 runs past 39 and so is recovered as first - 80.
    parts = ["2", str(first - 80)] if first >= 80 else [str(first // 40), str(first % 40)]
    v = 0
    for b in buf[start + 1 : end]:
        v = (v << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(str(v))
            v = 0
    return ".".join(parts)


def extensions(der: bytes) -> list[tuple[str, bool, bytes]]:
    """Every extension as (OID, critical, extnValue octets), in encoded order."""
    tag, vs, ve = _tlv(der, 0)
    if tag != 0x30:
        raise SystemExit("error: certificate is not a DER SEQUENCE")
    tbs_tag, tbs_vs, tbs_ve = next(_children(der, vs, ve))
    if tbs_tag != 0x30:
        raise SystemExit("error: tbsCertificate is not a DER SEQUENCE")
    span = None
    for t, s, e in _children(der, tbs_vs, tbs_ve):
        if t == 0xA3:  # extensions [3] EXPLICIT
            span = (s, e)
    if span is None:
        return []
    seq_tag, seq_vs, seq_ve = next(_children(der, *span))
    if seq_tag != 0x30:
        raise SystemExit("error: Extensions is not a DER SEQUENCE")
    out = []
    for t, s, e in _children(der, seq_vs, seq_ve):
        if t != 0x30:
            raise SystemExit("error: Extension is not a DER SEQUENCE")
        oid, crit, value = None, False, b""
        for ct, cs, ce in _children(der, s, e):
            if ct == 0x06 and oid is None:
                oid = _oid(der, cs, ce)
            elif ct == 0x01:
                crit = der[cs:ce] != b"\x00"
            elif ct == 0x04:
                value = der[cs:ce]
        if oid is None:
            raise SystemExit("error: Extension carries no extnID")
        out.append((oid, crit, value))
    return out


def tcg_exts(exts: list[tuple[str, bool, bytes]]) -> str:
    """TCG arc extensions, `!`-suffixed when critical, sorted."""
    return ";".join(
        sorted(
            f"{o}!" if c else o
            for o, c, _ in exts
            if o == "2.23.133" or o.startswith("2.23.133.")
        )
    )


def crit_exts(exts: list[tuple[str, bool, bytes]]) -> str:
    """Every critical extension OID, sorted."""
    return ";".join(sorted({o for o, c, _ in exts if c}))


def eku_oids(exts: list[tuple[str, bool, bytes]]) -> str:
    """The key-purpose OIDs in extendedKeyUsage, sorted.

    A separate column from `tcg_exts` because the TCG arc turns up in
    both places and they are not the same claim: 2.23.133.8.1
    (tcg-kp-EKCertificate) is a key purpose inside 2.5.29.37, whereas
    2.23.133.5.4.1 (tcg-dice-TcbInfo) is an extension in its own right.
    A census that conflated them would count a TPM manufacturer CA as
    carrying a DICE extension.
    """
    for oid, _, value in exts:
        if oid != "2.5.29.37":
            continue
        tag, vs, ve = _tlv(value, 0)
        if tag != 0x30:
            raise SystemExit("error: extendedKeyUsage is not a DER SEQUENCE")
        return ";".join(
            sorted(_oid(value, s, e) for t, s, e in _children(value, vs, ve) if t == 0x06)
        )
    return ""


# -- certificate fields ----------------------------------------------------


def text(der: bytes) -> str:
    return openssl(["x509", "-inform", "DER", "-noout", "-text"], der).decode(
        "utf-8", "replace"
    )


def field(der: bytes, flag: str) -> str:
    v = openssl(["x509", "-inform", "DER", "-noout", flag], der).decode("utf-8", "replace")
    return " ".join(v.split("=", 1)[1].split()) if "=" in v else ""


def validity_unix(der: bytes) -> tuple[int, int]:
    """notBefore and notAfter as Unix seconds, via OpenSSL's own parser.

    `calendar.timegm` rather than `datetime.timestamp`, so a notAfter
    past what a platform's POSIX time can hold still converts.
    """
    out = openssl(["x509", "-inform", "DER", "-noout", "-dates"], der).decode()
    stamps = []
    for line in out.splitlines():
        _, _, value = line.partition("=")
        dt = datetime.datetime.strptime(value.strip(), "%b %d %H:%M:%S %Y %Z")
        stamps.append(calendar.timegm(dt.timetuple()))
    return stamps[0], stamps[1]


def record(der: bytes, publisher: str, line: str) -> dict:
    t = text(der)
    exts = extensions(der)
    not_before, not_after = validity_unix(der)
    sigalg = re.search(r"Signature Algorithm:\s*(\S+)", t)
    return {
        "der": der,
        "sha256": hashlib.sha256(der).hexdigest(),
        "subject": field(der, "-subject"),
        "issuer": field(der, "-issuer"),
        "mappings": has_policy_mappings(t),
        "policies": policy_oids_from_der(der),
        "not_before": not_before,
        "not_after": not_after,
        "sigalg": sigalg.group(1) if sigalg else "",
        "key_status": "production",
        "publisher": publisher,
        "tcg": tcg_exts(exts),
        "crit": crit_exts(exts),
        "eku": eku_oids(exts),
        "lines": {line},
    }


def depths(certs: list[dict]) -> None:
    """Set each certificate's `depth` from issuer/subject linkage.

    0 for a self-signed certificate, otherwise one more than its
    issuer's. A certificate whose issuer is absent keeps 0; for these
    publishers it does not arise, because each chain ships its own root.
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
            print(
                f"  warn: issuer of {c['subject']} is not in the fetched set; "
                "recording depth 0",
                file=sys.stderr,
            )
            c["depth"] = 0


def collect() -> tuple[list[dict], list[tuple[str, str]]]:
    found: dict[str, dict] = {}
    answers: list[tuple[str, str]] = []

    for url, line in INTEL_ROOTS:
        blob = fetch(url)
        if blob is None:
            # Intel's two roots are not candidates; they are named
            # endpoints that have to answer.
            raise SystemExit(f"error: {url}: HTTP 404, but this root is not optional")
        ders = pem_blocks_to_ders(blob)
        if len(ders) != 1:
            raise SystemExit(f"error: {url}: expected one PEM certificate, got {len(ders)}")
        answers.append((line, "200"))
        c = record(ders[0], "Intel", line)
        found.setdefault(c["sha256"], c)["lines"].add(line)

    for url, header, line in INTEL_PCK_CRLS:
        chain = urllib.parse.unquote(fetch_header(url, header))
        ders = pem_blocks_to_ders(chain.encode())
        if not ders:
            raise SystemExit(f"error: {url}: {header} held no PEM certificate")
        answers.append((f"{line} issuer chain", f"200 ({len(ders)} certs)"))
        for der in ders:
            digest = hashlib.sha256(der).hexdigest()
            if digest in found:
                found[digest]["lines"].add(line)
                continue
            found[digest] = record(der, "Intel", line)

    for gen in GENERATIONS:
        for kind in KEY_TYPES:
            url = f"{AMD_KDS}/{kind}/v1/{gen}/cert_chain"
            blob = fetch(url)
            if blob is None:
                answers.append((f"{gen}/{kind}", "404"))
                continue
            ders = pem_blocks_to_ders(blob)
            if not ders:
                raise SystemExit(f"error: {url}: answered 200 with no PEM certificate")
            answers.append((f"{gen}/{kind}", f"200 ({len(ders)} certs)"))
            for der in ders:
                digest = hashlib.sha256(der).hexdigest()
                if digest in found:
                    found[digest]["lines"].add(gen)
                    continue
                found[digest] = record(der, "AMD", gen)

    certs = list(found.values())
    if not certs:
        raise SystemExit("error: no certificates collected; refusing to write an empty store")
    depths(certs)
    certs.sort(key=lambda c: (c["depth"], c["sha256"]))
    return certs, answers


def to_pem(der: bytes) -> str:
    b = base64.b64encode(der).decode()
    body = "\n".join(b[i : i + 64] for i in range(0, len(b), 64))
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----"


def render(certs: list[dict]) -> tuple[str, str]:
    pem = "\n".join(to_pem(c["der"]) for c in certs) + "\n"
    # `key_status`, `publisher`, `tcg_exts`, `crit_exts` and `line` are
    # this store's own trailing columns.
    rows = [
        "\t".join(
            COLUMNS + ["key_status", "publisher", "tcg_exts", "crit_exts", "eku_oids", "line"]
        )
    ]
    for i, c in enumerate(certs):
        rows.append(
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
                    c["key_status"],
                    c["publisher"],
                    c["tcg"],
                    c["crit"],
                    c["eku"],
                    ";".join(sorted(c["lines"])),
                ]
            )
        )
    return pem, "\n".join(rows) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description="vendor the CPU TEE attestation roots")
    ap.add_argument("--check", action="store_true", help="compare against the committed fixtures")
    args = ap.parse_args()

    certs, answers = collect()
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
            print("TEE attestation roots have drifted from the committed fixtures:", file=sys.stderr)
            for d in drifted:
                print(f"  {d}", file=sys.stderr)
            for line, status in answers:
                print(f"  endpoint {line}: {status}", file=sys.stderr)
            print(
                f"\nRe-run this script without --check, read the {STORE}-cas.tsv diff,\n"
                "and commit it. A new CPU generation is a reviewed change, not a failure.",
                file=sys.stderr,
            )
            return EXIT_DRIFT
        print(f"TEE attestation roots match the committed fixtures ({len(certs)} certificates)")
        return EXIT_OK

    for name, data in files.items():
        (HERE / name).write_bytes(data)
    by_pub: dict[str, int] = {}
    by_depth: dict[int, int] = {}
    for c in certs:
        by_pub[c["publisher"]] = by_pub.get(c["publisher"], 0) + 1
        by_depth[c["depth"]] = by_depth.get(c["depth"], 0) + 1
    print(f"wrote {len(certs)} certificates")
    print("  " + ", ".join(f"{k}: {v}" for k, v in sorted(by_pub.items())))
    print("  " + ", ".join(f"depth {d}: {n}" for d, n in sorted(by_depth.items())))
    print(f"  {sum(1 for c in certs if c['tcg'])} carry a TCG 2.23.133.* extension")
    print(f"  {sum(1 for c in certs if c['policies'])} carry certificatePolicies")
    for line, status in answers:
        print(f"  endpoint {line}: {status}")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
