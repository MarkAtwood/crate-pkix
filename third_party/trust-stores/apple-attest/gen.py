#!/usr/bin/env python3
"""Vendor Apple's device and app attestation roots.

WHO PUBLISHES THIS

Apple. Three separate attestation PKIs, three roots, one publication
page:

  `CN=Apple App Attestation Root CA`
      anchors App Attest. An iOS app asks the Secure Enclave to
      generate a key and produce an attestation that the key is in that
      enclave on a genuine, unmodified device running that app; the
      attestation is a CBOR object carrying an X.509 chain up to this
      root.
  `CN=Apple WebAuthn Root CA`
      anchors platform-authenticator attestation for passkeys. A
      WebAuthn relying party that asks for an attestation statement from
      Touch ID or Face ID gets a chain up to this root.
  `CN=Apple Enterprise Attestation Root CA`
      anchors managed-device attestation. An MDM-enrolled device proves
      to its organisation's CA that a key it is requesting a certificate
      for is hardware-bound, and the ACME attestation chain ends here.

PUBLICATION POINT

Apple's own certificate authority page, `https://www.apple.com/
certificateauthority/`, which answered HTTP 200 with 23361 bytes when
this was written and lists these among Apple's roots. The certificates
themselves are individual PEM files beside it:

  https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem
  https://www.apple.com/certificateauthority/Apple_WebAuthn_Root_CA.pem
  https://www.apple.com/certificateauthority/Apple_Enterprise_Attestation_Root_CA.pem

each answering HTTP 200 with around 800 bytes and no content type at
all -- Apple sends no `Content-Type` header for them, so a fetcher that
dispatches on content type rather than on content gets nothing to go
on. Each file is required: a 404 aborts the run rather than shrinking
the store, because Apple moving a file and Apple withdrawing a root
look identical in a diff and only one of them is a data change.

WHY THESE ARE A SEPARATE STORE FROM `android-attest`

Same job, different publisher, different everything else. Keeping them
apart means the two can be compared rather than averaged, and the
comparison is the point: Google and Apple solved identical problems and
produced opposite profiles.

                           Google (android-attest)   Apple (apple-attest)
  roots published          2                         3
  distribution             one JSON array endpoint   three PEM files
  key algorithm            RSA-4096 and EC P-384     EC P-384 throughout
  signature                sha256WithRSA, ES384      ecdsa-with-SHA384
  pathLenConstraint        absent                    absent
  cRLSign in keyUsage      on one of two             on all three
  AKID on a self-signed    on one of two             on none of three
  extensions per root      4 and 3                   3 and 3 and 3
  revocation plumbing      a JSON status list,       cRLSign asserted,
                           no cRLSign on the 2022    no CRL distribution
                           root                      point on any root

WHY THIS STORE IS WORTH VENDORING

For the one thing all three certificates do that nothing else in this
directory does: they leave the country attribute out of the
distinguished name, and they do not agree with each other about what to
put there instead.

    App Attestation Root CA   CN = ..., O = Apple Inc., ST = California
    WebAuthn Root CA          CN = ..., O = Apple Inc., ST = California
    Enterprise Attestation    CN = ..., O = Apple Inc., C = US

So two of Apple's three roots carry a stateOrProvinceName and no
countryName, and the third carries a countryName and no
stateOrProvinceName. RFC 5280 section 4.1.2.4 requires neither -- the
recommended attribute set is a recommendation -- but the CA/Browser
Forum Baseline Requirements make countryName mandatory in a root's
subject, and every root in the browser trust stores therefore has one.
A DN-handling code path that has only ever seen web PKI roots has not
met a root without a country. Nor is this a legacy artifact: the
Enterprise root was minted in 2022, two years after the other two, and
Apple changed which attribute it used rather than adding the missing
one.

Beyond that the profile is deliberately minimal and entirely
conformant, which is itself worth having as a control:

  - Three extensions each and no more: basicConstraints critical
    CA:TRUE with no pathLenConstraint, keyUsage critical with
    keyCertSign and cRLSign, and subjectKeyIdentifier. No
    authorityKeyIdentifier, which RFC 5280 section 4.2.1.1 expressly
    permits for a self-signed certificate, so all three test the
    exemption. No extendedKeyUsage, no certificatePolicies, no
    policyMappings, no CRL distribution point and no AIA.
  - P-384 with ecdsa-with-SHA384 throughout. Not one RSA key, where
    `tpm-ek-roots` is half RSA and `attest-tee` is mostly RSA-PSS.
  - Both validity dates UTCTIME on all three, and every date before
    2050, so RFC 5280 section 4.1.2.5.1 is satisfied: 2020-03-18 to
    2045-03-15 for App Attest and WebAuthn, 2022-02-16 to 2047-02-20
    for Enterprise. This is the conformant case next to Intel's IAS
    root, AMD's Venice parts and caliptra-sw, all of which put a
    pre-2050 date in a GENERALIZEDTIME.
  - No TCG 2.23.133.* extension anywhere. Apple's attestation extension
    is its own, 1.2.840.113635.100.8.2, and it is minted per attestation
    on the leaf inside the Secure Enclave, not on these roots.

WHAT IS NOT HERE

Apple's other roots. `https://www.apple.com/certificateauthority/` also
publishes the Apple Root CA family that anchors code signing, Apple
Pay, iMessage and the rest. Those are not device attestation and are not
collected: this store is three certificates on purpose, and a reader
wanting Apple's full root set has the page.

Also not here: the App Attest and WebAuthn intermediates. Apple does
not publish them as files; they travel inside the attestation object
each device produces.

DEPTH

All three are self-signed trust anchors, so depth is 0 throughout. The
generator checks self-signedness rather than assuming it: a published
root whose subject and issuer differ is an anomaly, and the script
warns on stderr and still records depth 0.

PRODUCTION OR TEST

All three are production key material, which the `key_status` column
records as `production`. These are the roots a relying party anchors to
when it verifies an App Attest assertion, a passkey attestation or a
managed-device ACME request. The test key material in this directory is
in `caliptra-dice`.

A VENDORED CORPUS OF REAL CERTIFICATES EXPIRES

The nearest notAfter here is 2045-03-15, so nothing falls out of window
on a timescale that matters to the monthly drift job. The TSV carries
`not_before` and `not_after` as Unix seconds and `sigalg` so a test
pins its own clock.

TSV COLUMNS

The shared columns, then five this store adds, in the same order and
with the same meanings as the sibling hardware-attestation stores:

  key_status  `production` or `test`. Always `production` here.
  publisher   `Apple`.
  tcg_exts    TCG arc (2.23.133.*) extension OIDs, `!`-suffixed when
              critical. Empty for all three rows.
  crit_exts   every critical extension OID, sorted.
  eku_oids    the key-purpose OIDs in extendedKeyUsage. Empty for all
              three rows.

`tcg_exts`, `crit_exts` and `eku_oids` come from a hand-walk of the DER
rather than from OpenSSL's text rendering, because criticality read out
of `openssl x509 -text` depends on whether OpenSSL recognised the
extension well enough to label it.

DETERMINISM

Output is sorted by SHA-256 fingerprint, never by the order the files
are listed here, so an unchanged root set produces a byte-identical
file and `--check` can treat any difference as real drift.

USAGE

  gen.py            fetch and rewrite the fixtures
  gen.py --check    fetch and compare against the committed fixtures,
                    exiting 1 on any difference and printing it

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
import urllib.request

# Shared with the other stores under this directory: a reader addresses
# these columns by name across stores, so what is derived from OpenSSL's
# text output has to mean the same thing in every one of them. Isolated
# mode drops this script's own directory from sys.path, hence the parent.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from tsvcommon import COLUMNS, has_policy_mappings, policy_oids_from_der

HERE = pathlib.Path(__file__).resolve().parent
STORE = "apple-attest"

CA = "https://www.apple.com/certificateauthority"
# Each of Apple's three attestation roots as its own PEM file. Every one
# is required: see the module docstring on why a 404 aborts.
ROOT_FILES = [
    "Apple_App_Attestation_Root_CA.pem",
    "Apple_WebAuthn_Root_CA.pem",
    "Apple_Enterprise_Attestation_Root_CA.pem",
]

AGENT = "pkix-fixture-fetch"
# A corpus that silently shrinks because one request failed would make
# --check report drift that is not drift. Retry before giving up.
ATTEMPTS = 3
BACKOFF_SECONDS = 2.0

EXIT_OK, EXIT_DRIFT = 0, 1


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": AGENT})
    for attempt in range(1, ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(req, timeout=90) as r:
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


def openssl(args: list[str], data: bytes) -> bytes:
    r = subprocess.run(["openssl", *args], input=data, capture_output=True)
    if r.returncode != 0:
        raise SystemExit(f"error: openssl {' '.join(args)}: {r.stderr.decode()[:200]}")
    return r.stdout


def pem_to_der(pem: str) -> bytes:
    b64 = "".join(l for l in pem.splitlines() if "-----" not in l)
    return base64.b64decode(b64)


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
    (tcg-kp-EKCertificate) is a key purpose inside 2.5.29.37, whereas
    2.23.133.5.4.1 (tcg-dice-TcbInfo) is an extension in its own right.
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


def collect() -> list[dict]:
    found: dict[str, dict] = {}
    for leaf in ROOT_FILES:
        url = f"{CA}/{leaf}"
        blob = fetch(url).decode("utf-8", "replace")
        if "-----BEGIN CERTIFICATE-----" not in blob:
            raise SystemExit(
                f"error: {url}: answered {len(blob)} bytes with no PEM certificate "
                "in them"
            )
        der = pem_to_der(blob)
        # Round-trip through OpenSSL so a truncated or BER file is caught
        # here rather than committed as a fixture.
        if openssl(["x509", "-inform", "DER", "-outform", "DER"], der) != der:
            raise SystemExit(f"error: {url}: DER does not round-trip through openssl x509")
        digest = hashlib.sha256(der).hexdigest()
        if digest in found:
            continue
        t = text(der)
        exts = extensions(der)
        not_before, not_after = validity_unix(der)
        sigalg = re.search(r"Signature Algorithm:\s*(\S+)", t)
        subject = field(der, "-subject")
        issuer = field(der, "-issuer")
        if subject != issuer:
            print(f"  warn: published root is not self-signed: {subject}", file=sys.stderr)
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
            "key_status": "production",
            "publisher": "Apple",
            "tcg": tcg_exts(exts),
            "crit": crit_exts(exts),
            "eku": eku_oids(exts),
        }
    return sorted(found.values(), key=lambda c: c["sha256"])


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
    ap = argparse.ArgumentParser(description="vendor Apple's attestation roots")
    ap.add_argument("--check", action="store_true", help="compare against the committed fixtures")
    args = ap.parse_args()

    certs = collect()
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
                "Apple attestation roots have drifted from the committed fixtures "
                f"({len(certs)} fetched now):",
                file=sys.stderr,
            )
            for d in drifted:
                print(f"  {d}", file=sys.stderr)
            print(
                f"\nRe-run this script without --check, read the {STORE}-cas.tsv diff,\n"
                "and commit it. Apple rotating an attestation root is a reviewed\n"
                "change, not a failure.",
                file=sys.stderr,
            )
            return EXIT_DRIFT
        print(f"Apple attestation roots match the committed fixtures ({len(certs)} roots)")
        return EXIT_OK

    for name, data in files.items():
        (HERE / name).write_bytes(data)
    print(f"wrote {len(certs)} attestation roots")
    for c in certs:
        print(f"  {c['sigalg']:<24} {c['subject']}")
    print(f"  {sum(1 for c in certs if c['tcg'])} carry a TCG 2.23.133.* extension")
    print(f"  {sum(1 for c in certs if c['policies'])} carry certificatePolicies")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
