#!/usr/bin/env python3
"""Vendor Germany's own CSCA publication: the key-rollover archive.

WHY A SECOND BSI STORE

`../icao-csca/` already vendors BSI's German CSCA Master List -- 609
Country Signing CA certificates from 119 states, which is the ePassport
PKI corpus. This store is a different publication by the same body, and
the distinction is the point: a master list is a *snapshot of what is
current*, and BSI separately publishes *its own* CSCA archive, which is
a record of **transitions**.

Of the 23 certificates BSI publishes on its CSCA pages, 9 are already in
the master list and 14 are not. The 14 are the older generations, which a
current master list naturally drops. So this store holds the thing no
master-list snapshot can give you: one national CSCA's complete key
history, 2005 to 2024, with the link certificates that join each
generation to the next.

All 23 are kept, overlap included. A reader of this store should not have
to open the other one to see the current generation, and the two files
are different publications rather than two halves of one.

WHAT A LINK CERTIFICATE IS, AND WHY THIS CHAIN IS WORTH VENDORING

A CSCA cannot simply publish a new self-signed root when it rolls its
key: a relying party holding the old root has no way to trust the new
one. So it issues a *link certificate* -- the new key's
SubjectPublicKeyInfo, signed by the old key, with the same subject DN.

That makes the German chain a corpus of a shape this workspace has no
synthetic fixture for, and one that is genuinely hard:

  * **Issuer DN == subject DN, and not self-signed.** A link
    certificate shares the DN of the root whose key signed it, so a DN
    comparison files every one of the 15 roots and links as a root. Only
    the signature, or the AKI/SKI pair, tells them apart -- which is why
    `is_self_signed` here verifies the signature rather than comparing
    names.
  * **The corpus holds BOTH the easy and the hard shape, because BSI
    changed its DN policy mid-chain.** Through 2016 each generation
    carried a `serialNumber` RDN -- `serialNumber = 001`, `013`, `100`,
    `101`, `103` -- so a path builder could tell generations apart by
    name. From the 2019 generation on that RDN is gone, and the last
    three generations (2019-05, 2021-11, 2024-09) all carry exactly
    `C = DE, O = bund, OU = bsi, CN = csca-germany`: six certificates,
    three keys, one name.
  * **So the hard case is scoped and real.** A path builder resolving
    "who issued this?" by name gets one answer for the 2008 chain and
    six candidates for the 2024 one, five of them wrong.
    `PKIX-xj81` is about exactly this collision class, and the policy
    change is what makes this store a better test of it than a synthetic
    fixture: both behaviours come from one publisher, so a builder
    cannot pass by assuming either.
  * **A verified rollover ladder.** The AKI of each link certificate is
    the SKI of the preceding generation's root, so the chain is
    checkable rather than asserted:
    `74:1A:44.. -> A4:0A:5F.. (CSCA06) -> E8:A6:29.. (CSCA07)`.

THE DOCUMENT SIGNERS ARE A DIFFERENT PROFILE AGAIN

Three of the 23 are not CAs. They are end-entity document signers issued
by the German CSCA for specific German documents -- the Ankunftsnachweis
(proof-of-arrival certificate), a barcode address sticker, and a visa
sticker -- each with `C = DE, CN = ME` and an Extended Key Usage in
BSI's own private arc, `0.4.0.127.0.7.3.5.1.1`.

An end-entity certificate under a national root asserting a private-arc
EKU is a shape no public-web corpus produces, and it is the kind a
verifier gets wrong by assuming an unrecognised EKU means "not
permitted" rather than "not mine to judge".

THE CRL IS THE ONLY ONE IN THIS DIRECTORY

`de-csca-crl.pem` is the live German CSCA CRL, fetched from
`download.gsb.bund.de`. No other store here carries a CRL at all, so
this is the only real national-root revocation list in the corpus --
issued by `C = DE, O = bund, OU = bsi, CN = csca-germany`, the same DN
as all eight roots, which means choosing *which* of them signed it is
the same key-identifier problem the link certificates pose.

It is a separate file rather than a row, because the TSV schema shared
across this directory describes certificates. `rpki-rir` sets the
precedent for a store carrying a second artefact alongside its
certificates.

ON THE LEGAL STATUS

See `../README.md`, which covers this directory as a whole. BSI's own
terms for the master list are two conditions and neither restricts
redistribution: "The German CSCA Master List must not be used for
advertising" and "Use of the German CSCA Master List must not give the
appearance of cooperation with the BSI." Vendoring a corpus into a test
suite is neither advertising nor a claim of cooperation.

Recorded because it is a fact about the publisher, as that README puts
it, and not because consent is conceded to be necessary for functional
data.

WHAT THIS IS NOT

Not a trust anchor set. No crate in this workspace compiles, embeds or
loads any of it; see `../README.md` and the header of
`pkix-truststore/tests/vendored_stores.rs`. These are read to find out
what a real national CSCA emits.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import pathlib
import subprocess
import sys
import time
import zipfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from tsvcommon import COLUMNS, has_policy_mappings, policy_oids_from_der

HERE = pathlib.Path(__file__).resolve().parent
STORE = "de-csca"

BSI = "https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/ElekAusweise/CSCA/"

# BSI publishes one ZIP per certificate, and the `v=` query parameter is
# their own cache buster. It is kept because the URL without it has not
# been observed to work; a refresh that 404s is a better failure than one
# that silently serves something stale.
#
# Ordered oldest first, so the rollover reads in the direction it
# happened. The names are BSI's, including the inconsistencies -- `_cer`
# on the early ones, hyphens instead of underscores on 101, a date
# instead of a generation number from 11-2021 on.
CERT_ZIPS = [
    "csca-germany_001_self_signed_cer.zip?__blob=publicationFile&v=1",
    "csca-germany_013_self_signed_cer.zip?__blob=publicationFile&v=1",
    "csca-germany_013_link_cer.zip?__blob=publicationFile&v=1",
    "csca-germany_100_self_signed_cer.zip?__blob=publicationFile&v=1",
    "csca-germany_100_link_cer.zip?__blob=publicationFile&v=1",
    "csca-germany_101_self_signed_cer.zip?__blob=publicationFile&v=1",
    "csca-germany_101_link_cer.zip?__blob=publicationFile&v=1",
    "csca-germany_103_self_signed.zip?__blob=publicationFile&v=1",
    "csca-germany_103_link.zip?__blob=publicationFile&v=1",
    "csca-germany_104_self_signed.zip?__blob=publicationFile&v=1",
    "csca-germany_104_link.zip?__blob=publicationFile&v=1",
    "csca-germany_11-2021_self_signed.zip?__blob=publicationFile&v=2",
    "csca-germany_11-2021_link.zip?__blob=publicationFile&v=2",
    "csca-germany_10-2024_self_signed.zip?__blob=publicationFile&v=2",
    "csca-germany_10-2024_link.zip?__blob=publicationFile&v=2",
    # The [CA]_ME_* series: document signers, one per issuance year.
    "20201022_CA_ME_046f.zip?__blob=publicationFile&v=1",
    "20211011_CA_ME_0481.zip?__blob=publicationFile&v=2",
    # German document signers, current generations.
    "Ankunftsnachweis_ab07052026_cer.zip?__blob=publicationFile&v=2",
    "Barcode_Zertifikat_adress_ab_0426.zip?__blob=publicationFile&v=2",
    "Zertifikat_Barcode_Visa_sticker_ab_0426.zip?__blob=publicationFile&v=2",
    # Superseded document signers, kept for the same reason as the
    # superseded roots: the transitions are the point.
    "Ankunftsnachweis_ab17122018_cer.zip?__blob=publicationFile&v=1",
    "Ankunftsnachweis_ab0602022_cer.zip?__blob=publicationFile&v=2",
    "Ankunftsnachweis_ab04092023_cer.zip?__blob=publicationFile&v=2",
]

# Not under www.bsi.bund.de: BSI publishes the CRL through the federal
# government's shared distribution host.
CRL_URL = "http://download.gsb.bund.de/BSI/crl/DE_CRL.crl"

AGENT = "pkix-fixture-fetch"

# A corpus that silently shrinks because one request failed is the worst
# outcome for a store like this, and it has happened in this directory
# before: a single dropped request among 113 shrank eu-eidas, and the
# drift check reported it as the publisher changing. 24 requests here, so
# the exposure is real.
RETRIES = 4
BACKOFF = 3.0


def fetch(url: str) -> bytes:
    """GET `url`, retrying with backoff. Transport failures only."""
    last = ""
    for attempt in range(RETRIES):
        proc = subprocess.run(
            ["curl", "-sS", "-L", "--max-time", "120", "-A", AGENT, url],
            capture_output=True,
        )
        if proc.returncode == 0 and proc.stdout:
            return proc.stdout
        last = proc.stderr.decode("utf-8", "replace").strip() or f"exit {proc.returncode}"
        if attempt + 1 < RETRIES:
            time.sleep(BACKOFF * (attempt + 1))
    sys.exit(f"fetch failed after {RETRIES} attempts: {url}: {last}")


def certs_from_zip(blob: bytes, label: str) -> list[bytes]:
    """Every DER certificate member of one of BSI's ZIPs.

    Most hold exactly one. A few hold a `.cer` beside a text file, and
    at least one generation ships two certificates, so this returns a
    list rather than asserting one.
    """
    out: list[bytes] = []
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        for name in sorted(z.namelist()):
            if name.endswith("/"):
                continue
            body = z.read(name)
            # A certificate is a DER SEQUENCE; BSI's archives also carry
            # readme text, which this skips rather than failing on.
            if body[:1] == b"\x30":
                out.append(body)
    if not out:
        sys.exit(f"{label}: no DER certificate member; investigate rather than skipping")
    return out


def to_pem(der: bytes) -> str:
    proc = subprocess.run(
        ["openssl", "x509", "-inform", "DER", "-outform", "PEM"],
        input=der, capture_output=True,
    )
    if proc.returncode != 0:
        sys.exit(f"openssl refused a certificate: {proc.stderr.decode(errors='replace')}")
    return proc.stdout.decode()


def x509_text(pem: str) -> str:
    proc = subprocess.run(
        ["openssl", "x509", "-noout", "-text"], input=pem.encode(), capture_output=True
    )
    return proc.stdout.decode() if proc.returncode == 0 else ""


def field(pem: str, *args: str) -> str:
    proc = subprocess.run(
        ["openssl", "x509", "-noout", *args], input=pem.encode(), capture_output=True
    )
    return proc.stdout.decode().split("=", 1)[-1].strip() if proc.returncode == 0 else ""


def is_self_signed(pem: str) -> bool:
    """Whether the signature verifies against the certificate's own key.

    Not a DN comparison, and this store is the reason that distinction
    exists in this directory: every German CSCA certificate shares one
    subject DN, so a DN test calls all 15 of them roots.

    `-no_check_time` because whether a certificate is self-signed is a
    property of its bytes and not of the clock. Without it, the 2005 and
    2008 roots -- long expired, and vendored precisely because they are
    the start of the chain -- would be filed as link certificates.
    """
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        p = pathlib.Path(tmp) / "c.pem"
        p.write_text(pem)
        proc = subprocess.run(
            ["openssl", "verify", "-no-CApath", "-no-CAfile", "-no_check_time",
             "-check_ss_sig", "-CAfile", str(p), str(p)],
            capture_output=True,
        )
        return proc.returncode == 0


def key_params(text: str) -> str:
    """`explicit`, `named`, `rsa` or `other`.

    Same column as `../icao-csca/`, and see that file's docstring for why
    it exists: Doc 9303 Part 12 section 4.1.6.3 requires explicit EC
    domain parameters, RFC 5480 section 2.1.1 excludes them from the
    PKIX subset, and the two are layered rather than opposed.
    """
    if "rsaEncryption" in text:
        return "rsa"
    if "ecPublicKey" not in text:
        return "other"
    return "named" if "ASN1 OID:" in text else "explicit"


def key_id(text: str, which: str) -> str:
    """The hex of a Subject or Authority Key Identifier, or the empty string.

    `which` is `"Subject"` or `"Authority"`. Returned so the rollover
    ladder is checkable from the TSV alone: a link certificate's
    `aki` is the preceding root's `ski`.
    """
    lines = text.split("\n")
    want = f"X509v3 {which} Key Identifier"
    for i, line in enumerate(lines):
        if want not in line:
            continue
        for j in range(i + 1, min(i + 4, len(lines))):
            s = lines[j].strip().removeprefix("keyid:")
            if ":" in s and all(c in "0123456789ABCDEFabcdef:" for c in s):
                return s.replace(":", "").lower()
    return ""


def unix_secs(openssl_date: str) -> int:
    """`Dec 31 23:59:59 2049 GMT` to seconds since the Unix epoch."""
    import calendar
    months = {m: i + 1 for i, m in enumerate(
        "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}
    parts = openssl_date.replace("GMT", "").split()
    mon, day, clock, year = parts[0], int(parts[1]), parts[2], int(parts[3])
    h, m, s = (int(x) for x in clock.split(":"))
    return calendar.timegm((year, months[mon], day, h, m, s, 0, 0, 0))


def sigalg(text: str) -> str:
    for line in text.split("\n"):
        if "Signature Algorithm:" in line:
            return line.split(":", 1)[1].strip()
    return ""


def kind_of(pem: str, text: str) -> str:
    """`root`, `link` or `signer`.

    `signer` is the end-entity case: a document signer issued by the
    CSCA, which is neither a root nor a link certificate. Detected by
    BasicConstraints rather than by name, because BSI's file names do
    not distinguish them reliably -- two files named `Link_...` are
    self-signed roots.
    """
    if "CA:TRUE" not in text:
        return "signer"
    return "root" if is_self_signed(pem) else "link"


def build() -> tuple[str, str, str]:
    """`(pem_text, tsv_text, crl_pem)` for the current publication."""
    ders: list[bytes] = []
    for z in CERT_ZIPS:
        ders.extend(certs_from_zip(fetch(BSI + z), z.split("?")[0]))

    # Deduplicate on the DER: BSI ships some certificates in more than
    # one archive, and the count is reported either way so a refresh that
    # changed the duplication is visible rather than absorbed.
    seen: dict[bytes, None] = {}
    for d in ders:
        seen.setdefault(d, None)
    unique = sorted(seen, key=lambda d: hashlib.sha256(d).hexdigest())
    if len(unique) != len(ders):
        print(
            f"note: {len(ders) - len(unique)} duplicate certificate(s) across "
            f"the publisher's archives, collapsed",
            file=sys.stderr,
        )

    pem_blocks: list[str] = []
    rows = ["\t".join(COLUMNS + ["kind", "key_params", "ski", "aki"])]

    for index, der in enumerate(unique):
        pem = to_pem(der)
        text = x509_text(pem)
        if not text:
            sys.exit(
                f"certificate {index} ({hashlib.sha256(der).hexdigest()[:16]}) "
                "could not be parsed by openssl; investigate rather than dropping it"
            )
        kind = kind_of(pem, text)
        subject = field(pem, "-subject")
        rows.append("\t".join([
            str(index),
            hashlib.sha256(der).hexdigest(),
            "0" if kind == "root" else "1",
            str(unix_secs(field(pem, "-startdate"))),
            str(unix_secs(field(pem, "-enddate"))),
            sigalg(text),
            has_policy_mappings(text),
            policy_oids_from_der(der),
            subject,
            field(pem, "-issuer"),
            kind,
            key_params(text),
            key_id(text, "Subject"),
            key_id(text, "Authority"),
        ]))
        pem_blocks.append(pem)

    crl_der = fetch(CRL_URL)
    proc = subprocess.run(
        ["openssl", "crl", "-inform", "DER", "-outform", "PEM"],
        input=crl_der, capture_output=True,
    )
    if proc.returncode != 0:
        sys.exit(f"openssl refused the CRL: {proc.stderr.decode(errors='replace')}")

    return "\n".join(pem_blocks) + "\n", "\n".join(rows) + "\n", proc.stdout.decode()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true",
                    help="compare the committed files against a fresh fetch")
    args = ap.parse_args()

    paths_and_fresh = []
    pem, tsv, crl = build()
    for name, fresh in ((f"{STORE}-cas.pem", pem), (f"{STORE}-cas.tsv", tsv),
                        (f"{STORE}-crl.pem", crl)):
        paths_and_fresh.append((HERE / name, fresh))

    if args.check:
        drift = []
        for path, fresh in paths_and_fresh:
            if not path.exists():
                drift.append(f"{path.name}: not committed")
            elif path.read_text() != fresh:
                drift.append(
                    f"{path.name}: committed {path.read_text().count(chr(10))} lines, "
                    f"fetched {fresh.count(chr(10))} lines"
                )
        if drift:
            print(f"{STORE} has drifted:", file=sys.stderr)
            for d in drift:
                print(f"  {d}", file=sys.stderr)
            print(
                "\nThree different things cause drift here and they are not "
                "equally fine. A new generation adds a root AND a link "
                "certificate, which is a real CSCA roll. The CRL changes on "
                "every scheduled reissue, roughly quarterly, with no "
                "certificate change behind it -- expected, and the reason the "
                "CRL is a separate file. A corpus that SHRANK is a short "
                "fetch: 24 requests, and losing one loses a generation.",
                file=sys.stderr,
            )
            sys.exit(1)
        print(f"{STORE}: no drift ({pem.count('BEGIN CERTIFICATE')} certificates, 1 CRL)")
        return

    for path, fresh in paths_and_fresh:
        path.write_text(fresh)
    lines = tsv.splitlines()
    at = lines[0].split("\t").index("kind")
    counts: dict[str, int] = {}
    for line in lines[1:]:
        k = line.split("\t")[at]
        counts[k] = counts.get(k, 0) + 1
    summary = ", ".join(f"{v} {k}" for k, v in sorted(counts.items()))
    print(f"{STORE}-cas.pem  {pem.count('BEGIN CERTIFICATE')} certificates ({summary})")
    print(f"{STORE}-cas.tsv  {len(lines) - 1} rows")
    print(f"{STORE}-crl.pem  1 CRL")


if __name__ == "__main__":
    main()
