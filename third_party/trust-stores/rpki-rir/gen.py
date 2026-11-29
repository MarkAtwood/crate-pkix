#!/usr/bin/env python3
"""Vendor the five RIR RPKI trust anchors as a critical-extension corpus.

WHO PUBLISHES THIS

The Resource Public Key Infrastructure is rooted at the five Regional
Internet Registries, each of which operates one self-signed trust anchor
covering the address space and AS numbers it is authoritative for. A
relying party -- a router's validator, rpki-client, Routinator -- loads
all five and builds paths down to Route Origin Authorisations.

Each RIR publishes a Trust Anchor Locator (RFC 8630): a tiny text file
holding the URIs where the current trust anchor certificate lives, then a
blank line, then the base64 SubjectPublicKeyInfo the certificate at those
URIs must carry. The indirection is the whole design. The certificate's
RFC 3779 resource extensions change as the registry's holdings change, so
it is reissued; the TAL stays put, and the key it pins is what trust
actually rests on.

  https://rpki.afrinic.net/tal/afrinic.tal
  https://tal.apnic.net/tal-archive/apnic-rfc7730-https.tal
  https://www.arin.net/resources/manage/rpki/arin.tal
  https://www.lacnic.net/innovaportal/file/4983/1/lacnic.tal
  https://tal.rpki.ripe.net/ripe-ncc.tal

All five answer 200 unauthenticated. ARIN used to gate its TAL behind a
click-through relying-party agreement and no longer does; its file now
carries only an "AS IS" warranty disclaimer as comment lines, which
RFC 8630 §2.2 does not define but every implementation tolerates.

WHY THIS STORE IS WORTH VENDORING

It is the only corpus here whose certificates a conformant RFC 5280
validator MUST refuse, by design and in production.

Every RIR trust anchor carries, marked CRITICAL:

  1.3.6.1.5.5.7.1.7   sbgp-ipAddrBlock        (RFC 3779 §2.2.3)
  1.3.6.1.5.5.7.1.8   sbgp-autonomousSysNum   (RFC 3779 §3.2.3)

RFC 5280 §6.1.4 requires rejecting a certificate bearing a critical
extension the validator does not process, and nothing outside an RPKI
implementation processes these. So `TrustAnchor::from_cert` refuses all
five with `AnchorDefect::UnhandledCriticalExtension` -- correctly. That
is not a defect in either direction; it is what the rule is for, and
until this store the only real-world material reaching it was three
Caliptra DICE goldens and five XiaoMi firmware keys.

They also assert `certificatePolicies` CRITICAL with the single policy
1.3.6.1.5.5.7.14.2 (id-cp-ipAddr-asNumber), which is unusual on its own:
almost nothing marks certificatePolicies critical.

WHAT IS COLLECTED

Both artefacts, because they answer different questions.

  rpki-rir-tals.tsv   the five TALs: the URIs each lists and the SHA-256
                      of the SubjectPublicKeyInfo each pins. This is the
                      stable thing, and the thing a relying party
                      configures.
  rpki-rir-cas.pem    the certificate currently at those URIs, which is
                      what the profile and path tests need.

The TAL's pinned key is checked against the fetched certificate's actual
SubjectPublicKeyInfo, per RFC 8630 §3 -- a relying party that skips that
check is trusting whatever the URI serves. All five matched when this was
vendored.

EXPECT ripe-ncc-ta TO DRIFT, AND DO NOT BE ALARMED BY IT

Measured validity windows as vendored:

  AfriNIC   2020-03-30 .. 2030-03-28   ~10 years
  ARIN      2026-08-25 .. 2028-11-27   ~2 years
  APNIC     2026-02-26 .. 2028-02-26    2 years
  LACNIC    2025-11-25 .. 2027-11-25    2 years
  RIPE NCC  2026-11-18 .. 2027-02-18    3 MONTHS

RIPE NCC reissues its trust anchor roughly quarterly. So `--check` will
report drift on that one certificate a few times a year with nothing
wrong: the TAL is unchanged, the pinned key is unchanged, and only the
certificate's validity and serial have moved. The check says so when it
fails rather than leaving a reader to work it out.

The alternative -- comparing only the TALs, and the certificates by
public key rather than by DER -- was considered and declined. It would
make the store quiet at the cost of letting the committed certificates
drift arbitrarily far from what the RIRs serve, and every other store
here compares its data files byte for byte. A predictable quarterly
notice on one certificate is the smaller price.

DEPTH

All five are self-signed trust anchors, so depth is 0 throughout. There
are no subordinates here: the RPKI hierarchy below a trust anchor is
published as manifests and ROAs through the repositories its SIA points
at, which is a different kind of object and out of scope for a trust
store.

DETERMINISM

Output is sorted by SHA-256 over the DER. No timestamps in either data
file.

USAGE

  ./gen.py            fetch and regenerate
  ./gen.py --check    compare the committed files against a fresh fetch

Exit codes: 0 match, 1 drift, 2 a TAL or certificate could not be
fetched, 3 a TAL's pinned key does not match the certificate served.
"""

import argparse
import base64
import hashlib
import pathlib
import subprocess
import sys
import time

# Shared with the other stores under this directory: a reader addresses
# these columns by name across stores, so what is derived from OpenSSL's
# text output has to mean the same thing in every one of them. Isolated
# mode drops this script's own directory from sys.path, hence the parent.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from tsvcommon import COLUMNS, has_policy_mappings, policy_oids_from_der

HERE = pathlib.Path(__file__).resolve().parent
STORE = "rpki-rir"
AGENT = "pkix-fixture-fetch"

TALS = {
    "afrinic": "https://rpki.afrinic.net/tal/afrinic.tal",
    "apnic": "https://tal.apnic.net/tal-archive/apnic-rfc7730-https.tal",
    "arin": "https://www.arin.net/resources/manage/rpki/arin.tal",
    "lacnic": "https://www.lacnic.net/innovaportal/file/4983/1/lacnic.tal",
    "ripe-ncc": "https://tal.rpki.ripe.net/ripe-ncc.tal",
}

RETRIES = 4
BACKOFF = 3.0


def fetch(url: str, what: str) -> bytes:
    """GET `url`, retrying with backoff. Exits 2 rather than returning short.

    A partial corpus is the worst outcome for a store like this: five is
    the whole population, so a missing one is 20% of it and would read as
    a registry having withdrawn its trust anchor.
    """
    last = ""
    for attempt in range(RETRIES):
        proc = subprocess.run(
            ["curl", "-sS", "-L", "--max-time", "60", "-A", AGENT, url],
            capture_output=True,
        )
        if proc.returncode == 0 and proc.stdout:
            return proc.stdout
        last = proc.stderr.decode("utf-8", "replace").strip() or f"exit {proc.returncode}"
        if attempt + 1 < RETRIES:
            time.sleep(BACKOFF * (attempt + 1))
    print(f"could not fetch {what} at {url}: {last}", file=sys.stderr)
    sys.exit(2)


def parse_tal(text: str) -> tuple[list[str], bytes]:
    """`(uris, pinned_spki_der)` from an RFC 8630 TAL.

    §2.2: zero or more comment lines beginning `#`, then one or more URIs
    one per line, then a blank line, then the base64 of the
    SubjectPublicKeyInfo. ARIN prefixes a warranty disclaimer as comments,
    which the format does not define and every implementation skips.
    """
    lines = [l.rstrip("\r") for l in text.split("\n")]
    uris: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        i += 1
        if not line:
            if uris:
                break
            continue
        if line.startswith("#"):
            continue
        uris.append(line)
    if not uris:
        sys.exit("a TAL listed no URIs")
    b64 = "".join(l.strip() for l in lines[i:] if l.strip() and not l.startswith("#"))
    if not b64:
        sys.exit("a TAL carried no subjectPublicKeyInfo")
    return uris, base64.b64decode(b64)


def spki_der(cert_der: bytes) -> bytes:
    """The certificate's SubjectPublicKeyInfo, as DER."""
    out = subprocess.run(
        ["openssl", "x509", "-inform", "DER", "-noout", "-pubkey"],
        input=cert_der, capture_output=True,
    )
    if out.returncode != 0:
        sys.exit("could not read a trust anchor's public key")
    pem = out.stdout.decode()
    body = "".join(
        l for l in pem.splitlines() if l and not l.startswith("-----")
    )
    return base64.b64decode(body)


def to_pem(der: bytes) -> str:
    b = base64.b64encode(der).decode()
    body = "\n".join(b[i : i + 64] for i in range(0, len(b), 64))
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----"


def field(der: bytes, *args: str) -> str:
    out = subprocess.run(
        ["openssl", "x509", "-inform", "DER", "-noout", *args],
        input=der, capture_output=True,
    )
    line = out.stdout.decode("utf-8", "replace").strip()
    return line.split("=", 1)[1].strip() if "=" in line else line


def unix_secs(openssl_date: str) -> int:
    import calendar
    import datetime

    dt = datetime.datetime.strptime(openssl_date, "%b %d %H:%M:%S %Y %Z")
    return calendar.timegm(dt.timetuple())


def text_of(der: bytes) -> str:
    out = subprocess.run(
        ["openssl", "x509", "-inform", "DER", "-noout", "-text"],
        input=der, capture_output=True,
    )
    return out.stdout.decode("utf-8", "replace")


def build() -> tuple[str, str]:
    """`(pem_text, tsv_text)` plus the TAL table written as a side effect."""
    found: dict[bytes, dict] = {}
    tal_rows = ["\t".join(["rir", "uris", "spki_sha256", "cert_sha256"])]

    for rir, url in sorted(TALS.items()):
        uris, pinned = parse_tal(fetch(url, f"{rir} TAL").decode("utf-8", "replace"))
        https = [u for u in uris if u.startswith("https://")]
        if not https:
            sys.exit(f"{rir}: the TAL lists no HTTPS URI; rsync is not fetched here")
        der = fetch(https[0], f"{rir} trust anchor")

        # RFC 8630 §3: the certificate at the URI must carry the key the
        # TAL pins. Skipping this means trusting whatever the URI serves,
        # which is the one thing the TAL exists to prevent.
        actual = spki_der(der)
        if actual != pinned:
            print(
                f"{rir}: the certificate served at {https[0]} does not carry "
                f"the public key its TAL pins\n"
                f"  TAL pins   sha256 {hashlib.sha256(pinned).hexdigest()}\n"
                f"  cert holds sha256 {hashlib.sha256(actual).hexdigest()}",
                file=sys.stderr,
            )
            sys.exit(3)

        found.setdefault(der, {"rir": rir})
        tal_rows.append(
            "\t".join(
                [
                    rir,
                    ";".join(uris),
                    hashlib.sha256(pinned).hexdigest(),
                    hashlib.sha256(der).hexdigest(),
                ]
            )
        )

    if len(found) != len(TALS):
        sys.exit(
            f"expected {len(TALS)} distinct trust anchors, got {len(found)}; "
            "two registries serving one certificate would be remarkable"
        )

    order = sorted(found, key=lambda d: hashlib.sha256(d).hexdigest())
    header = COLUMNS + ["rir", "crit_exts"]
    rows = ["\t".join(header)]
    blocks = []
    for index, der in enumerate(order):
        body = text_of(der)
        crit = [
            oid
            for oid, needle in (
                ("1.3.6.1.5.5.7.1.7", "sbgp-ipAddrBlock: critical"),
                ("1.3.6.1.5.5.7.1.8", "sbgp-autonomousSysNum: critical"),
                ("2.5.29.32", "X509v3 Certificate Policies: critical"),
                ("2.5.29.19", "X509v3 Basic Constraints: critical"),
                ("2.5.29.15", "X509v3 Key Usage: critical"),
            )
            if needle in body
        ]
        subject = field(der, "-subject")
        rows.append(
            "\t".join(
                [
                    str(index),
                    hashlib.sha256(der).hexdigest(),
                    "0",
                    str(unix_secs(field(der, "-startdate"))),
                    str(unix_secs(field(der, "-enddate"))),
                    next(
                        (
                            l.strip().split(":", 1)[1].strip()
                            for l in body.splitlines()
                            if l.strip().startswith("Signature Algorithm:")
                        ),
                        "",
                    ),
                    has_policy_mappings(body),
                    policy_oids_from_der(der),
                    subject,
                    field(der, "-issuer"),
                    found[der]["rir"],
                    ";".join(crit),
                ]
            )
        )
        blocks.append(to_pem(der))

    (HERE / f"{STORE}-tals.tsv").write_text("\n".join(tal_rows) + "\n")
    return "\n".join(blocks) + "\n", "\n".join(rows) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="compare, do not write")
    args = ap.parse_args()

    pem_path = HERE / f"{STORE}-cas.pem"
    tsv_path = HERE / f"{STORE}-cas.tsv"

    if args.check:
        # The TAL table is rewritten by build(); snapshot it so --check
        # leaves the tree untouched.
        tal_path = HERE / f"{STORE}-tals.tsv"
        saved = tal_path.read_text() if tal_path.exists() else None
        pem, tsv = build()
        fresh_tals = tal_path.read_text()
        if saved is not None:
            tal_path.write_text(saved)

        drift = []
        for path, got in ((pem_path, pem), (tsv_path, tsv)):
            if not path.exists():
                drift.append(f"{path.name}: not committed")
            elif path.read_text() != got:
                drift.append(f"{path.name}: differs")
        if saved is not None and saved != fresh_tals:
            drift.append(f"{tal_path.name}: differs -- a TAL itself changed")

        if drift:
            print(f"{STORE} has drifted:", file=sys.stderr)
            for d in drift:
                print(f"  {d}", file=sys.stderr)
            print(
                "\nIf only the certificates moved and the TAL table did not, "
                "this is most likely RIPE NCC's quarterly reissue: its trust "
                "anchor is valid for three months at a time, so a drift "
                "report naming ripe-ncc-ta with an unchanged pinned key is "
                "routine. Regenerate and read the diff; a changed "
                "spki_sha256 in the TAL table is the event that matters.",
                file=sys.stderr,
            )
            sys.exit(1)
        print(f"{STORE}: no drift ({pem.count('BEGIN CERTIFICATE')} trust anchors)")
        return

    pem, tsv = build()
    pem_path.write_text(pem)
    tsv_path.write_text(tsv)
    print(f"{pem_path.name}  {pem.count('BEGIN CERTIFICATE')} RIR trust anchors")
    print(f"{tsv_path.name}  {len(tsv.splitlines()) - 1} rows")
    print(f"{STORE}-tals.tsv  {len(TALS)} trust anchor locators")


if __name__ == "__main__":
    main()
