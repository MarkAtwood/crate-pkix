#!/usr/bin/env python3
"""Vendor the Google Android hardware key-attestation roots.

WHO PUBLISHES THIS

Google. Android's Keystore can generate a key inside the device's secure
hardware -- a TEE, or a discrete StrongBox security chip -- and issue an
attestation certificate chain for it, signed by a key provisioned into
the device at manufacture. The root of that chain is Google's, not the
device maker's, so unlike the TPM world there is one trust list rather
than one per vendor, and Google publishes it.

PUBLICATION POINT

  https://android.googleapis.com/attestation/root

which answers HTTP 200, `application/json`, with a JSON array of PEM
certificate strings -- no object wrapper, no metadata, just the
certificates. Google's own "Verifying hardware-backed key pairs with Key
Attestation" documentation names this URL as the place to obtain the
roots, and the Android `key-attestation` sample verifier reads it.

The companion endpoint

  https://android.googleapis.com/attestation/status

answers HTTP 200 with a JSON object listing attestation keys Google has
revoked, keyed by certificate serial number with a `status` and
`reason`. It is not a CRL and carries no certificates, so nothing from
it is vendored -- but it is worth naming, because it is how revocation
works in this PKI and because a reader who finds no cRLSign in the older
root's keyUsage (see below) should know that a CRL was never the plan.

WHY THIS STORE IS WORTH VENDORING

Two certificates, and they disagree with each other about almost
everything. Google replaced its attestation root in 2025 and the old one
is still published and still in window, so the store holds one
publisher's before and after.

The 2022 root, and the reason this store exists:

    subject = serialNumber = f92009e853b6b045
    issuer  = serialNumber = f92009e853b6b045

That is the whole distinguished name. One RDN, one attribute, and the
attribute is serialNumber (OID 2.5.4.5) -- no commonName, no
organization, no country, nothing naming Google at all. RFC 5280 section
4.1.2.4 does not require any particular attribute, so this conforms;
but the recommended attribute set in that section exists because
relying parties display and log these names, and there is nothing here
to display. Every name-constraint and name-chaining code path that
assumes a CN exists, or that builds a human string from O and CN, meets
its edge case here. A hex device-batch identifier standing in for an
issuer name is not something the web PKI produces.

Its keyUsage is critical and contains keyCertSign *alone*: no cRLSign.
RFC 5280 section 6.3.3 requires that the key verifying a CRL be one
whose certificate asserts cRLSign, so this root structurally cannot
issue a CRL for its own subordinates -- which is consistent, because
Google revokes through the JSON status list above instead. A validator
that treats "no CRL available" as a soft failure and one that treats it
as unverifiable revocation status reach different conclusions about
every Android attestation chain, and this certificate is why.

It also carries no pathLenConstraint, no extendedKeyUsage and no
certificatePolicies, over a 4096-bit RSA key signed sha256WithRSA, valid
2022-03-20 to 2042-03-15.

The 2025 root is the orthodox one: `CN = Key Attestation CA1, OU =
Android, O = Google LLC, C = US`, ECDSA P-384 with SHA-384, keyUsage
critical with keyCertSign *and* cRLSign, basicConstraints critical
CA:TRUE, and no authorityKeyIdentifier at all -- which RFC 5280 section
4.2.1.1 expressly permits for a self-signed certificate, so it tests the
exemption rather than breaking the rule. Valid 2025-07-17 to 2035-07-15.

So the pair gives, in two certificates from one publisher: RSA against
EC, a degenerate DN against a conventional one, keyCertSign alone
against keyCertSign plus cRLSign, and AKID present against AKID absent.

WHAT IS NOT HERE

The interesting Android extension. A Keystore attestation leaf carries
1.3.6.1.4.1.11129.2.1.17, the KeyMint key-description extension, whose
value is a nested ASN.1 structure describing the key's purposes, origin,
the device's verified-boot state and patch levels. It is not in this
store because it is not on these certificates: it is minted per key, on
the leaf, inside the device. Neither root carries any extension outside
the RFC 5280 standard set, and neither carries a TCG 2.23.133.*
extension -- the DICE material in this directory is in `caliptra-dice`.

Also not here: the Android *software* attestation root, which signs
attestations from devices without hardware-backed keystores and which
Google does not publish at this endpoint.

THE STORE TO READ THIS ONE AGAINST

`apple-attest`, three certificates doing the same job for the same
reason. Its header carries the side-by-side table; the short version is
that Google and Apple agree on nothing except leaving out
pathLenConstraint. Apple is P-384 throughout where Google mixes RSA-4096
with P-384, Apple asserts cRLSign on all three roots where Google's 2022
root asserts keyCertSign alone, Apple omits authorityKeyIdentifier on
all three where Google omits it on one of two, and Apple's DNs leave out
the country attribute on two of three where Google's 2022 DN leaves out
everything except a serial number.

DEPTH

Both certificates are self-signed trust anchors, so depth is 0
throughout. The generator checks self-signedness rather than assuming
it: a published root whose subject and issuer differ is an anomaly, and
the script warns on stderr and still records depth 0.

PRODUCTION OR TEST

Both certificates are production key material, which the `key_status`
column records as `production`. These are the roots a relying party
anchors to when it verifies that an Android key really is in hardware.
The test key material in this directory is in `caliptra-dice`.

A VENDORED CORPUS OF REAL CERTIFICATES EXPIRES

The nearer notAfter here is 2035-07-15, so neither certificate falls out
of window on a timescale that matters to the monthly drift job. The TSV
carries `not_before` and `not_after` as Unix seconds and `sigalg` so a
test pins its own clock.

What *will* drift is the set. Google added the 2025 root to this
endpoint without removing the 2022 one, and the obvious next event is
the 2022 root being retired from the list. That is a reviewed diff, not
a failure.

TSV COLUMNS

The shared columns, then five this store adds, in the same order and
with the same meanings as the sibling hardware-attestation stores:

  key_status  `production` or `test`. Always `production` here.
  publisher   `Google`.
  tcg_exts    TCG arc (2.23.133.*) extension OIDs, `!`-suffixed when
              critical. Empty for both rows.
  crit_exts   every critical extension OID, sorted.
  eku_oids    the key-purpose OIDs in extendedKeyUsage. Empty for both
              rows.

`tcg_exts`, `crit_exts` and `eku_oids` come from a hand-walk of the DER
rather than from OpenSSL's text rendering, because criticality read out
of `openssl x509 -text` depends on whether OpenSSL recognised the
extension well enough to label it.

DETERMINISM

Output is sorted by SHA-256 fingerprint, never by the order the endpoint
answers in, so an unchanged root set produces a byte-identical file and
`--check` can treat any difference as real drift.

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
import json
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
STORE = "android-attest"

ROOT_URL = "https://android.googleapis.com/attestation/root"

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
    blob = fetch(ROOT_URL)
    try:
        payload = json.loads(blob)
    except json.JSONDecodeError as e:
        raise SystemExit(f"error: {ROOT_URL} did not answer JSON: {e}")
    if not isinstance(payload, list) or not payload:
        raise SystemExit(
            f"error: {ROOT_URL} answered {type(payload).__name__} rather than a "
            "non-empty JSON array of PEM certificates"
        )

    found: dict[str, dict] = {}
    for pem in payload:
        if not isinstance(pem, str) or "-----BEGIN CERTIFICATE-----" not in pem:
            raise SystemExit(f"error: {ROOT_URL} returned an array element that is not PEM")
        der = pem_to_der(pem)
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
            "publisher": "Google",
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
    ap = argparse.ArgumentParser(description="vendor the Android key-attestation roots")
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
                "Android attestation roots have drifted from the committed fixtures "
                f"({len(certs)} published now):",
                file=sys.stderr,
            )
            for d in drifted:
                print(f"  {d}", file=sys.stderr)
            print(
                f"\nRe-run this script without --check, read the {STORE}-cas.tsv diff,\n"
                "and commit it. Google rotating its attestation root is a reviewed\n"
                "change, not a failure.",
                file=sys.stderr,
            )
            return EXIT_DRIFT
        print(f"Android attestation roots match the committed fixtures ({len(certs)} roots)")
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
