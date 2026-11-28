#!/usr/bin/env python3
"""Vendor the TPM Endorsement Key root and manufacturer CAs.

WHO PUBLISHES THIS

A TPM is shipped with an Endorsement Key burned in at manufacture and,
usually, an EK certificate signed by the chip vendor attesting that the
key lives in a genuine TPM of a stated model. There is no central TPM
trust list: each vendor runs its own EK PKI and publishes its own roots,
at its own URL, in its own naming scheme. Four of them answer anonymous
HTTPS with fetchable CA certificates, and this store is those four:

  Infineon Technologies AG    pki.infineon.com
      OPTIGA(TM) RSA and ECC Root CA, Root CA 2 and Root CA 3, plus the
      per-production-lot `OPTIGA(TM) TPM 2.0 RSA/ECC CA NNN`
      manufacturer CAs beneath them. The manufacturer CAs are the
      certificates that actually sign EK certificates; the roots sign
      only them.
  Nuvoton Technology Corporation   nuvoton.com
      `Nuvoton TPM Root CA NNNN`. The leading digit distinguishes the
      key type -- 1xxx RSA, 2xxx ECC -- and the rest is a vendor
      sequence number.
  Intel Corporation           upgrades.intel.com
      The root of the Intel Platform Trust Technology firmware-TPM EK
      PKI, published as a single file.
  Microsoft Corporation       microsoft.com/pkiops
      `Microsoft TPM Root Certificate Authority 2014`, the root under
      which Microsoft-signed firmware TPMs are endorsed.

WHERE THE ENDPOINTS COME FROM, AND HOW THEY ARE ENUMERATED

Infineon's and Nuvoton's URLs are the authorityInfoAccess and CRL
distribution points printed inside their own issued certificates: an
OPTIGA manufacturer CA carries

  CA Issuers - URI:http://pki.infineon.com/OptigaEccRootCA2/OptigaEccRootCA2.crt

so the path shape is the publisher's, read off the publisher's own
certificate, and the only thing this script supplies is the sequence
number. Neither host serves a directory listing --
`https://pki.infineon.com/OptigaRsaRootCA/` answers HTTP 403 -- so
there is nothing to enumerate except by asking:

  Infineon  Optiga{Rsa,Ecc}RootCA{,2..MAX_ROOT_SUFFIX}  and
            Optiga{Rsa,Ecc}MfrCA001..MAX_MFR
  Nuvoton   "Nuvoton TPM Root CA NNNN" for NNNN over NUVOTON_RANGES

At the time of writing that found 154 certificates:

  6    Infineon roots -- RSA and ECC, each at suffixes none, 2 and 3.
       Suffix 4 and 5 answer 404.
  136  Infineon manufacturer CAs -- the same 68 sequence numbers in each
       key type, with real gaps in the sequence:
         001-013, 016-026, 029-030, 033-042, 052-056, 059-062,
         064-075, 077-087
  10   Nuvoton roots: 1013, 1014, 1110, 1111, 2010, 2011, 2012, 2110,
       2111, 2112.
  1    Intel EK root.
  1    Microsoft TPM root.

Infineon changed its own naming convention partway through that
sequence, which is why matching on the subject CN would have been a
worse way to enumerate than asking for files: 60 of the manufacturer CAs
are `OPTIGA(TM) RSA/ECC Manufacturing CA NNN` under `OU = OPTIGA(TM)
TPM2.0`, and the 76 newer ones are `OPTIGA(TM) TPM 2.0 RSA/ECC CA NNN`
under `OU = OPTIGA(TM)`. Same publisher, same role, two DN shapes.

A gap in a vendor's sequence and an outage look identical if 404 is the
only thing checked, so the sweep is strict about what counts as an
absence:

  - 404 means the publisher does not serve that name. Recorded absent.
  - A 3xx means the same thing on these hosts. Nuvoton answers an
    unknown filename with HTTP 301 to `https://www.nuvoton.com/`, its
    site root, which if followed would be fetched as 160-odd bytes of
    HTML and then fail to parse as a certificate. Redirects are
    therefore not followed and a 3xx is recorded absent.
  - Anything else -- a 5xx, a timeout, a connection reset -- is retried
    with backoff and then aborts the whole run. A short corpus is the
    one outcome that must never be written quietly.

ENDPOINTS THAT DO NOT ANSWER, NAMED RATHER THAN OMITTED

Two more vendors belong in this store and are not in it.

  STMicroelectronics. Its EK certificates carry AIA pointing at
  `secure.stmicroelectronics.com`. That name no longer resolves at all:
  `curl: (6) Could not resolve host`, so the fetch fails before any
  HTTP status exists. The name is a CNAME to `tpm.st.com`, which does
  not resolve either. `sw-center.st.com` resolves and answers HTTP 200,
  but with a PNG at its root and no CA certificate at any path this
  project could identify. `www.st.com` resolves to Akamai and then does
  not answer this egress at all -- a plain `GET
  /resource/en/certificate/stm_tpm_ek_root_ca.crt` times out after 30
  seconds over both HTTP/2 (stream reset, INTERNAL_ERROR) and
  HTTP/1.1, which is a bot block rather than a 404, so it is not
  evidence either way about what is published there. ST TPM EK roots
  are therefore absent because the publication point their own
  certificates name is gone, and because no replacement could be
  reached from here. Someone on a network ST will talk to should look
  again.

  AMD firmware TPM. `https://ftpm.amd.com/` answers HTTP 200 with a
  three-byte body. Its AIA path shape is `/pki/aia/<id>.cer`, which
  answers HTTP 400 for a malformed id and HTTP 404 for `/pki/`; there is
  no listing and no published id, so a certificate can only be
  retrieved by someone holding an AMD fTPM EK certificate to read the
  AIA out of. No AMD fTPM CA is included, and nothing here was guessed.

WHY THIS STORE IS WORTH VENDORING

It is the largest and least uniform device-PKI population in this
directory, and it disagrees with the other two on nearly every axis
`matter-paa` measured.

  - It asserts certificatePolicies. Every one of the 136 Infineon
    manufacturer CAs carries exactly one policy OID,
    1.2.276.0.68.1.20.1, under Infineon's own German arc. `matter-paa`
    found that none of its 74 Matter PAAs carries certificatePolicies at
    all, and `attest-tee` found the same of all 15 silicon attestation
    certificates. So the claim "device PKIs do not do policy processing" is
    false, and this store is the counterexample: a validator walking an
    Infineon EK chain has a real policy set to intersect under RFC 5280
    section 6.1.3(d), while the roots above those CAs assert nothing,
    which is the anyPolicy-free intersection-to-empty case.
  - It is still signing with SHA-1. Five published roots -- Nuvoton
    1013, 1014, 2010, 2011 and 2012 -- are sha1WithRSAEncryption, and
    they are current, in-window and served today. Everything else in
    this directory moved off SHA-1 years ago. A self-signed root's
    signature is not part of path validation, so this is survivable in
    principle; it is exactly the case where an implementation that
    checks a trust anchor's own signature anyway, or that rejects SHA-1
    at parse time, behaves differently from one that does not.
  - Its distinguished names use multi-valued RDNs. All ten Nuvoton roots
    encode CN, O and C as three attributes inside a *single*
    RelativeDistinguishedName:

        CN = Nuvoton TPM Root CA 2110 + O = Nuvoton Technology
        Corporation + C = TW

    RFC 5280 section 4.1.2.4 lets a DN be any sequence of RDNs and each
    RDN a SET of attributes, so this conforms -- but almost nothing in
    the web PKI emits it, DN-to-string renderers disagree about how to
    print it, and code that models a DN as an ordered list of
    single-attribute RDNs mis-parses it. A SET is also unordered, so
    DER's canonical SET-OF ordering is what makes a byte comparison of
    two such DNs well defined at all.
  - Its key usage is not uniform. 153 of the 154 certificates mark
    keyUsage critical; the Microsoft TPM root does not, which RFC 5280
    section 4.2.1.3 permits ("SHOULD mark this extension as critical")
    while making it the odd one out, and which leaves the whole store
    with exactly two distinct critical-extension sets:
    {basicConstraints, keyUsage} on 153 rows and {basicConstraints}
    on that one. Ten certificates -- the ten Nuvoton roots -- assert
    keyCertSign without cRLSign, so a validator that insists on
    cRLSign before it will accept a CRL from an issuer cannot check
    revocation anywhere in Nuvoton's PKI. The Microsoft root alone adds
    digitalSignature to a root's key usage, which buys an anchor
    nothing.
  - It carries a TCG OID, but as a key purpose rather than an
    extension. Every Infineon manufacturer CA sets extendedKeyUsage to
    the single OID 2.23.133.8.1, tcg-kp-EKCertificate. That is an EKU
    value in the TCG arc, not a DICE extension, and the TSV keeps the
    two apart in separate columns for exactly that reason: no
    certificate in this store carries any 2.23.133.* *extension*. The
    DICE extension material in this directory is in `caliptra-dice`.
  - It spans both sides of the UTCTime boundary and gets the rule
    right everywhere. Of the 154 certificates, 134 encode both validity
    dates UTCTIME and 20 encode notBefore UTCTIME with notAfter
    GENERALIZEDTIME -- and every one of those 20 notAfters falls after
    2049, so not a single certificate here encodes a pre-2050 date as
    GENERALIZEDTIME. Infineon RSA and ECC Root CA 3 run to 2099-12-31
    and Root CA 2 to 2054-11-22, where RFC 5280 section 4.1.2.5.2
    requires GENERALIZEDTIME; the Intel EK root runs to 2049-12-31
    encoded UTCTIME, where section 4.1.2.5.1 requires exactly that.
    This is the control. Three unrelated publishers in the sibling
    stores -- Intel's IAS root in `attest-tee`, AMD's Venice parts in
    the same store, and caliptra-sw in `caliptra-dice` -- all put a
    pre-2050 date in a GENERALIZEDTIME, so a corpus wanting the
    conformant case for comparison takes it from here.
  - It has three RSA hash strengths and three ECDSA curve strengths in
    one population: sha1, sha256 and sha384 with RSA, and ECDSA with
    SHA-256, SHA-384 and SHA-512.

WHAT IS NOT HERE

EK certificates themselves. An EK certificate is issued to one chip,
delivered in that chip's NV storage, and never published -- which is a
pity, because they are the famously non-conformant part of this PKI:
many carry an empty subject with the manufacturer, model and firmware
version in a subjectAltName directoryName instead, and a keyUsage of
keyEncipherment on what is not an encryption certificate in the X.509
sense. This store holds the CAs above them, which is what is publicly
retrievable; the profile notes about EK leaves are recorded here so a
reader is not misled into expecting them in the data.

Also not here: EK *intermediate* CAs for Nuvoton and Microsoft. Nuvoton
roots sign EK certificates directly, and Microsoft's intermediates are
per-batch and not published as a set.

DEPTH

Computed from issuer/subject linkage: 0 for a self-signed certificate,
otherwise one more than its issuer's. The Infineon manufacturer CAs come
out at depth 1 under their roots; every other certificate here is a
self-signed root at depth 0. A manufacturer CA whose root is missing
would be reported on stderr and recorded at depth 0, which is why the
root sweep runs before the manufacturer sweep rather than instead of it.

PRODUCTION OR TEST

Every certificate in this store is production key material, which the
`key_status` column records as `production` for each row. These are the
CAs that endorse shipped silicon. No vendor test or engineering CA is
included; the test key material in this directory is in `caliptra-dice`.

A VENDORED CORPUS OF REAL CERTIFICATES EXPIRES

The earliest notAfter here is 2033-07-29 and the latest 2099-12-31, and
the most recent notBefore is 2026-01-16 -- Infineon was still minting
manufacturer CAs weeks before this was written. Nothing falls out of
window on a timescale that matters to the monthly drift job, and no
certificate here has a short validity window: the narrowest is twenty
years. The
TSV carries `not_before` and `not_after` as Unix seconds and `sigalg`,
so a test pins its own clock and distinguishes an unimplemented
algorithm from a verification failure -- which for the SHA-1 roots is
not hypothetical.

TSV COLUMNS

The shared columns, then five this store adds:

  key_status  `production` or `test`. Always `production` here.
  publisher   `Infineon`, `Nuvoton`, `Intel` or `Microsoft`.
  tcg_exts    TCG arc (2.23.133.*) extension OIDs, `!`-suffixed when
              critical. Empty for every row here.
  crit_exts   every critical extension OID, sorted.
  eku_oids    the key-purpose OIDs in extendedKeyUsage. 2.23.133.8.1 on
              all 136 Infineon manufacturer CAs; empty on all 18 roots.

`tcg_exts`, `crit_exts` and `eku_oids` come from a hand-walk of the DER
rather than from OpenSSL's text rendering, because criticality read out
of `openssl x509 -text` depends on whether OpenSSL recognised the
extension well enough to label it.

DETERMINISM

Output is sorted by (depth, SHA-256 fingerprint), never by fetch order,
so an unchanged set of publishers produces a byte-identical file and
`--check` can treat any difference as real drift. No sweep result, HTTP
status or timestamp is written to a data file.

USAGE

  gen.py            fetch and rewrite the fixtures
  gen.py --check    fetch and compare against the committed fixtures,
                    exiting 1 on any difference and printing it

The sweep is around 250 requests across four hosts, so a run takes a
couple of minutes. A vendor adding a production lot CA is not a
repository bug: re-run without --check, read what moved, commit.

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
STORE = "tpm-ek-roots"

INFINEON = "https://pki.infineon.com"
# Infineon's own AIA inside an OPTIGA manufacturer CA names
# /<name>/<name>.crt, so only the <name> is constructed here.
INFINEON_FAMILIES = ["OptigaRsa", "OptigaEcc"]
# Root suffixes to try: "" (the original), then "2", "3", ... Each run
# probes one past the highest that answered when this was written, so a
# new root is picked up without editing the script.
MAX_ROOT_SUFFIX = 5
# Manufacturer CA sequence numbers to try. The published sequence has
# gaps and ended at 087 when this was written; the sweep runs past it.
MAX_MFR = 100

NUVOTON = "https://www.nuvoton.com/security/NTC-TPM-EK-Cert"
# Nuvoton's sequence numbers cluster in four bands: 10xx and 11xx for
# RSA roots, 20xx and 21xx for ECC. Each band is swept whole.
NUVOTON_RANGES = [(1000, 1020), (1100, 1120), (2000, 2020), (2100, 2120)]

INTEL_EK_ROOT = "https://upgrades.intel.com/content/CRL/ekcert/EKRootPublicKey.cer"
MICROSOFT_TPM_ROOT = (
    "https://www.microsoft.com/pkiops/certs/"
    "Microsoft%20TPM%20Root%20Certificate%20Authority%202014.crt"
)

AGENT = "pkix-fixture-fetch"
# A corpus that silently shrinks because one request failed would make
# --check report drift that is not drift. Retry before giving up.
ATTEMPTS = 3
BACKOFF_SECONDS = 2.0

EXIT_OK, EXIT_DRIFT = 0, 1


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Turn a redirect into an HTTPError carrying the 3xx status.

    Nuvoton answers an unknown filename with 301 to a product page. If
    that were followed, the sweep would fetch HTML, fail to parse it as
    a certificate, and have to guess whether the name was absent or the
    body was wrong. Not following makes the publisher's answer legible.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def fetch(url: str) -> bytes | None:
    """The body, or None when the publisher says this name is not served.

    None for 404 and for any 3xx. Any other failure, after retries, is
    fatal: a sweep that quietly came back short is the worst outcome
    here, because a gap in a vendor's sequence and an outage produce the
    same diff.
    """
    req = urllib.request.Request(url, headers={"User-Agent": AGENT})
    for attempt in range(1, ATTEMPTS + 1):
        try:
            with _OPENER.open(req, timeout=120) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404 or 300 <= e.code < 400:
                return None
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


def to_der(blob: bytes, url: str) -> bytes:
    """A fetched body as DER, whether the publisher served DER or PEM.

    Every endpoint here serves DER today, under three different
    extensions and four different content types. PEM is accepted anyway
    so that a vendor switching encoding is drift in the data rather than
    a crash.
    """
    if b"-----BEGIN CERTIFICATE-----" in blob:
        return openssl(["x509", "-outform", "DER"], blob)
    if not blob[:1] == b"\x30":
        raise SystemExit(
            f"error: {url}: answered 200 with {len(blob)} bytes that are neither "
            "DER nor PEM. This is a publisher serving something other than a "
            "certificate, not an absent name; it is fatal rather than skipped."
        )
    # Normalise through OpenSSL so a trailing-byte or BER encoding is
    # caught here rather than in the fixture.
    return openssl(["x509", "-inform", "DER", "-outform", "DER"], blob)


# -- DER extension walk ----------------------------------------------------
#
# Criticality is read out of the certificate rather than out of
# `openssl x509 -text`, because the text rendering of an extension
# depends on whether OpenSSL recognises it. The structure walked is
# RFC 5280 section 4.1:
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
    (tcg-kp-EKCertificate), which every Infineon manufacturer CA here
    asserts, is a key purpose inside 2.5.29.37, whereas 2.23.133.5.4.1
    (tcg-dice-TcbInfo) is an extension in its own right. A census that
    conflated them would report this store as carrying DICE extensions.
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
    past what a platform's POSIX time can hold still converts -- which
    the Infineon Root CA 3 pair, running to 2099, is close enough to
    make worth keeping.
    """
    out = openssl(["x509", "-inform", "DER", "-noout", "-dates"], der).decode()
    stamps = []
    for line in out.splitlines():
        _, _, value = line.partition("=")
        dt = datetime.datetime.strptime(value.strip(), "%b %d %H:%M:%S %Y %Z")
        stamps.append(calendar.timegm(dt.timetuple()))
    return stamps[0], stamps[1]


def record(der: bytes, publisher: str) -> dict:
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
    }


def depths(certs: list[dict]) -> None:
    """Set each certificate's `depth` from issuer/subject linkage.

    0 for a self-signed certificate, otherwise one more than its
    issuer's. A certificate whose issuer is not in the set keeps 0 and
    is reported, because an Infineon manufacturer CA landing at depth 0
    means the root sweep missed its root.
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


def infineon_names() -> list[str]:
    """Every Infineon file basename to try, roots before manufacturer CAs."""
    names = []
    for fam in INFINEON_FAMILIES:
        names.append(f"{fam}RootCA")
        names += [f"{fam}RootCA{n}" for n in range(2, MAX_ROOT_SUFFIX + 1)]
    for fam in INFINEON_FAMILIES:
        names += [f"{fam}MfrCA{n:03d}" for n in range(1, MAX_MFR + 1)]
    return names


def collect() -> tuple[list[dict], dict[str, tuple[int, int]]]:
    found: dict[str, dict] = {}
    # publisher -> (certificates found, names tried)
    tally: dict[str, tuple[int, int]] = {}

    def add(der: bytes, publisher: str) -> None:
        digest = hashlib.sha256(der).hexdigest()
        if digest not in found:
            found[digest] = record(der, publisher)

    got = tried = 0
    for name in infineon_names():
        tried += 1
        blob = fetch(f"{INFINEON}/{name}/{name}.crt")
        if blob is None:
            continue
        add(to_der(blob, name), "Infineon")
        got += 1
    tally["Infineon"] = (got, tried)

    got = tried = 0
    for low, high in NUVOTON_RANGES:
        for n in range(low, high + 1):
            tried += 1
            leaf = urllib.parse.quote(f"Nuvoton TPM Root CA {n}.cer")
            blob = fetch(f"{NUVOTON}/{leaf}")
            if blob is None:
                continue
            add(to_der(blob, leaf), "Nuvoton")
            got += 1
    tally["Nuvoton"] = (got, tried)

    for url, publisher in [(INTEL_EK_ROOT, "Intel"), (MICROSOFT_TPM_ROOT, "Microsoft")]:
        blob = fetch(url)
        if blob is None:
            # These two are named endpoints, not sweep candidates. An
            # absence here is a publisher moving a file, which wants
            # investigating rather than a silently smaller store.
            raise SystemExit(f"error: {url}: not served, but this root is not optional")
        add(to_der(blob, url), publisher)
        tally[publisher] = (1, 1)

    certs = list(found.values())
    if not certs:
        raise SystemExit("error: no certificates collected; refusing to write an empty store")
    depths(certs)
    certs.sort(key=lambda c: (c["depth"], c["sha256"]))
    return certs, tally


def to_pem(der: bytes) -> str:
    b = base64.b64encode(der).decode()
    body = "\n".join(b[i : i + 64] for i in range(0, len(b), 64))
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----"


def render(certs: list[dict]) -> tuple[str, str]:
    pem = "\n".join(to_pem(c["der"]) for c in certs) + "\n"
    # `key_status`, `publisher`, `tcg_exts`, `crit_exts` and `eku_oids`
    # are this store's own trailing columns.
    rows = [
        "\t".join(
            COLUMNS + ["key_status", "publisher", "tcg_exts", "crit_exts", "eku_oids"]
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
                ]
            )
        )
    return pem, "\n".join(rows) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description="vendor the TPM EK root and manufacturer CAs")
    ap.add_argument("--check", action="store_true", help="compare against the committed fixtures")
    args = ap.parse_args()

    certs, tally = collect()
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
            print("TPM EK CA data has drifted from the committed fixtures:", file=sys.stderr)
            for d in drifted:
                print(f"  {d}", file=sys.stderr)
            for publisher, (got, tried) in sorted(tally.items()):
                print(f"  {publisher}: {got} of {tried} names answered", file=sys.stderr)
            print(
                f"\nRe-run this script without --check, read the {STORE}-cas.tsv diff,\n"
                "and commit it. A vendor adding a production lot CA is a reviewed\n"
                "change, not a failure. A corpus that came back *short* is far more\n"
                "often a host that was down than a vendor that retired a CA.",
                file=sys.stderr,
            )
            return EXIT_DRIFT
        print(f"TPM EK CAs match the committed fixtures ({len(certs)} certificates)")
        return EXIT_OK

    for name, data in files.items():
        (HERE / name).write_bytes(data)
    by_depth: dict[int, int] = {}
    by_sig: dict[str, int] = {}
    for c in certs:
        by_depth[c["depth"]] = by_depth.get(c["depth"], 0) + 1
        by_sig[c["sigalg"]] = by_sig.get(c["sigalg"], 0) + 1
    print(f"wrote {len(certs)} certificates")
    for publisher, (got, tried) in sorted(tally.items()):
        print(f"  {publisher}: {got} of {tried} names answered")
    print("  " + ", ".join(f"depth {d}: {n}" for d, n in sorted(by_depth.items())))
    print("  " + ", ".join(f"{k}: {v}" for k, v in sorted(by_sig.items())))
    print(f"  {sum(1 for c in certs if c['policies'])} carry certificatePolicies")
    print(f"  {sum(1 for c in certs if c['eku'])} carry extendedKeyUsage")
    print(f"  {sum(1 for c in certs if c['tcg'])} carry a TCG 2.23.133.* extension")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
