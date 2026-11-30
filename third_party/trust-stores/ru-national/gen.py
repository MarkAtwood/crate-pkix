#!/usr/bin/env python3
r"""Vendor the Russian national CA roots as a validation corpus.

WHO PUBLISHES THIS

Two publishers, both the same ministry under two of its names.

The Головной удостоверяющий центр -- the Head Certification Authority --
is the apex of Russia's accredited-CA system, the structural analogue of
the EU's List of Trusted Lists: accredited commercial and governmental
CAs are issued subordinate certificates beneath it, and a Russian
relying party anchors on it. It is operated by the Ministry of Digital
Development, Communications and Mass Media, which appears in these
certificates under its old short name Минкомсвязь России and its
current one Минцифры России. Its roots are distributed as individual
DER certificates from the CDP host crl.gosuslugi.ru, mirrored at
reestr-pki.ru.

The Ministry separately runs a TLS-only hierarchy branded in English as
"Russian Trusted Root CA", issued in 2022 so that Russian sites could
obtain certificates after commercial CAs withdrew. That pair is
published from gu-st.ru, the gosuslugi.ru static-content host, and
mirrored at company.rt.ru by Rostelecom, which the certificates' own
AIA names as a CA-issuers source.

These are one ministry's two hierarchies and they have nothing in
common cryptographically, which is the point: see below.

PUBLICATION POINTS, AND THE ONE THAT IS BLOCKED

The canonical register of accredited Russian CAs is the TSL that the
Head CA publishes at e-trust.gosuslugi.ru -- the file that would give
the accredited CAs' own subordinate certificates, not just the roots
above them. That host answers HTTP 403 to this project's egress, for
every path tried, with a bare Russian error page titled "Ошибка":

  https://e-trust.gosuslugi.ru/                              403
  https://e-trust.gosuslugi.ru/MainCA                        403
  https://e-trust.gosuslugi.ru/CA/DownloadTSL?schemaVersion=0 403
  https://e-trust.gosuslugi.ru/Shared/DownloadCert?thumbprint=...  403

and times out entirely over plain HTTP. The 403 is uniform across
paths, including the bare root, which is the shape of a geo-block
rather than of a missing document. No attempt is made to get around it:
the finding is recorded and the store is built from the publication
points that do answer. So this store holds the roots of the Russian
accredited-CA system and not its membership. There is no equivalent of
`eu-eidas`'s per-territory service list here, and there will not be one
until that host answers.

Other Russian publication points tried from this egress, measured:

  http://crl.gosuslugi.ru/cdp/<name>     200, HTTP only -- HTTPS to
                                         this host times out
  http://reestr-pki.ru/cdp/<name>        200, HTTP only -- HTTPS to
                                         this host times out
  https://gu-st.ru/content/lending/...   200
  http://company.rt.ru/cdp/...           200
  http://crl.gosuslugi.ru/cdp/           403 -- no directory index, so
                                         the names below are swept, not
                                         discovered
  https://digital.gov.ru/                connection timed out
  https://roskazna.gov.ru/               TLS verification fails: the
                                         Treasury's own site chains to
                                         Russian Trusted Sub CA, which
                                         no public trust store carries
  https://www.sberbank.ru/               TLS verification fails the same
                                         way, and for the same reason
  http://pki.tax.gov.ru/                 403
  https://ca.kontur.ru/                  403
  https://uc.rt.ru/, https://ca.taxcom.ru/, https://ca.gov.ru/,
  https://ca.roskazna.ru/, https://reestr-pki.gosuslugi.ru/   DNS: no such host

WHAT IS COLLECTED

Every Head CA root the CDP host serves, found by sweeping the
publisher's naming scheme -- `guc.crt`, `guc_gost12.crt` and
`guc<year>.crt` across GUC_YEARS -- because the directory itself
answers 403 and there is no index to read. Plus the two Russian Trusted
TLS certificates, whose URLs are fixed and documented by the publisher.

The sweep is why a non-404 failure is fatal here. A 404 is a definite
statement that a generation does not exist; a timeout is not, and a
timeout treated as a 404 would silently drop a root and make `--check`
report drift that is not drift. Any network-level failure against a
primary publication point therefore aborts rather than producing a
short corpus.

Two of the swept names are the same certificate: `guc_gost12.crt` and
`guc2020.crt` are byte-identical (SHA-256 bae62b5b...). Certificates
are deduplicated by the SHA-256 of their DER, and the `source` column
lists every filename that served a given certificate, so the aliasing
is visible rather than inferred.

WHY THIS STORE IS WORTH VENDORING

Because this workspace could not verify any of it, and that turned out
to be worth fixing rather than worth keeping.

That sentence used to read "because this workspace cannot parse most of
it, and that is the value". It is no longer true: pkix-path implements
GOST R 34.10 over id-GostR3410-2001-CryptoPro-A-ParamSet and all six
GOST-signed certificates here verify their own signatures. What remains
true is why the store earned its place -- it is still the only material
exercising a sovereign signature scheme with no crates.io
implementation, and it is what drove writing one.

  - GOST signature and key algorithms. Five of the eight certificates
    are signed with GOST R 34.10-2012 / GOST R 34.11-2012 Streebog and
    a sixth with the superseded GOST R 34.11-94 with GOST R 34.10-2001.
    No other store under this directory carries either. A path-building
    or anchor-profile check that has only ever seen RSA and ECDSA has
    not been tested against a real published root whose
    SignatureAlgorithm it must reject or defer on rather than
    mis-handle. Read out of the DER rather than off OpenSSL's display
    names, the two sets are:

        signature 1.2.643.7.1.1.3.2   key 1.2.643.7.1.1.1.1    5 certs
        signature 1.2.643.2.2.3       key 1.2.643.2.2.19       1 cert

    with the second pair being the old CryptoPro arc. Both arcs then
    turn up inside a single AlgorithmIdentifier: every GOST-2012 key
    here carries parameters {1.2.643.2.2.35.1, 1.2.643.7.1.1.2.2} --
    a 2001-era CryptoPro-A parameter set named alongside a 2012
    Streebog digest. A parser that switches on the arc of the
    algorithm OID to decide how to read the parameters gets this wrong.
  - OpenSSL 3.0 without the GOST engine cannot decode these keys at
    all. `openssl x509 -text` prints

        Public Key Algorithm: GOST R 34.10-2012 with 256 bit modulus
        Unable to load Public Key
        error:03000072:digital envelope routines:X509_PUBKEY_get0:decode error

    on stderr and still exits 0. That is recorded per certificate in
    the `openssl_key_ok` column rather than treated as a fetch failure:
    a published root whose SubjectPublicKeyInfo a mainstream toolchain
    refuses is exactly the negative material this corpus is for. The
    certificates are retained, not dropped.
  - NumericString in a distinguished name. The Russian-specific DN
    attributes are encoded as ASN.1 NumericString (tag 18), which
    RFC 5280's DirectoryString does not include and which many DN
    parsers do not implement:

        OGRN  1.2.643.100.1       NumericString   e.g. 1047702026701
        INN   1.2.643.3.131.1.1   NumericString   e.g. 007710474375
        INN   1.2.643.100.4       NumericString   e.g. 7710474375
              (legal entity's INN; the 2022 and later roots use this
              attribute where the earlier ones use 1.2.643.3.131.1.1)

    SNILS (1.2.643.100.3) is a natural person's attribute and appears
    in none of these CA certificates. Measured, not assumed: the
    `ru_dn_attrs` column carries what each certificate actually has.
  - Cyrillic in a DN, and only in UTF8String. Every non-ASCII DN value
    in this corpus is UTF8String: commonName, organizationName,
    localityName, stateOrProvinceName and streetAddress all carry
    Cyrillic, e.g. CN=Головной удостоверяющий центр and
    O=Минцифры России. countryName is PrintableString, emailAddress is
    IA5String, and the three Russian attributes above are
    NumericString; none of those four carries a byte above 0x7F in any
    certificate here. The `cyrillic` and `dn_string_types` columns
    record this per row.
  - One ministry, two hierarchies, no shared cryptography. The same
    publisher's Russian Trusted pair is 4096-bit RSA with
    sha256WithRSAEncryption and a pure-ASCII DN of three attributes,
    sitting beside its GOST roots with their nine-attribute Cyrillic
    DNs. A corpus that differs in nearly every axis while holding the
    publisher fixed is a better control than two unrelated publishers.
  - Six Head CA generations over three distinct subject DNs, with five
    of the six sharing a DN with another certificate: three carry a
    byte-identical `CN=Минцифры России` DN and two a byte-identical
    `CN=Минкомсвязь России` DN, each with a different key. They are
    simultaneously in window for a long time, not merely overlapping at
    a rotation boundary -- the two Минкомсвязь roots from 2021-07 to
    2036-07, the three Минцифры roots from 2026-02 to 2040-01. So
    issuer-name lookup alone does not identify an anchor here, which is
    the situation keyIdentifier matching exists for; and the Head CA
    roots carry only a subjectKeyIdentifier, no authorityKeyIdentifier,
    where Russian Trusted Root CA carries a self-referential one.

WHAT IS NOT HERE

  - The accredited CAs themselves. Their subordinate certificates are
    listed in the TSL on the 403 host described above. Only the roots
    they hang beneath are here.
  - Any 512-bit GOST root. `guc2025_512.crt`, `guc2026_512.crt`,
    `guc_gost12_512.crt` and `guc2012_512.crt` are all 404 on both CDP
    hosts. Every GOST-2012 certificate here is named "with 256 bit
    modulus"; the GOST-2001 root OpenSSL names simply "GOST R
    34.10-2001".
  - The CryptoPro test CA. https://www.cryptopro.ru/certsrv/ redirects
    (307, then 200) to https://testgost2012.cryptopro.ru/certsrv/, and
    `certnew.cer?ReqID=CACert&Renewal=22` there serves a real GOST R
    34.10-2012 self-signed CA certificate, 1868 bytes, with the same
    unparseable key and a `Signing Tool of Subject` extension. It is
    deliberately excluded on two grounds, both checked: its OGRN is
    1234567890123 and its INN 001234567890, which are placeholders, so
    it is not a Russian CA in any accredited sense; and its validity
    window is 2026-09-29 to 2026-12-29, a three-month test credential
    that would guarantee a `--check` failure every quarter with no
    change in Russian PKI behind it. Renewal indices 0 through 21
    return an HTML error page -- HTTP 200, 3488 bytes, titled "Службы
    сертификации Active Directory" -- not a certificate.
  - End-entity certificates. Not published by either hierarchy. The
    two observed in passing, the TLS certificates of roskazna.gov.ru
    and sberbank.ru, show the same DN shapes one tier down: an `OGRN`
    attribute and a `1.2.643.100.4` that OpenSSL renders as a bare OID
    because it has no short name for it. They differ in script --
    roskazna.gov.ru's O and ST are Cyrillic, sberbank.ru's are
    transliterated Latin ("Vavilova street, building 19") -- so the
    choice is the subscriber's, not the hierarchy's.
  - Any CRL. `guc2022.crl` (2085 bytes) and `guc_gost12.crl` (1862
    bytes) are served from the same CDP directory. This store is a
    certificate corpus.

DEPTH

Computed from issuer/subject linkage, not from which URL a certificate
arrived on: 0 for a self-signed certificate, otherwise one more than
its issuer's depth. Every Head CA root is self-signed, as is Russian
Trusted Root CA; Russian Trusted Sub CA is depth 1. So the column is 0
for seven rows and 1 for one. A certificate whose issuer is not in the
corpus keeps depth 0, which here affects nothing.

PROFILE NONCONFORMANCE TO EXPECT

  - certificatePolicies that OpenSSL prints by name, not by OID. Every
    GOST root here asserts the CryptoPro signing-tool classes --
    `Policy: Class of Signing Tool KC1`, KC2, KC3, KB1, KB2 -- which
    live under 1.2.643.100.113.1 through .5 and which OpenSSL renders
    as those English names rather than as dotted OIDs.

    This store is why `tsvcommon.policy_oids_from_der()` exists. The
    older `policy_oids()` scrapes `openssl x509 -text`, and a text
    scrape cannot represent an OID OpenSSL has a name for: which OIDs
    those are is a property of the OpenSSL build rather than of the
    certificate. It knew one name, `anyPolicy`, which made its silence
    look like completeness. Thirty policy assertions were dropped here,
    and two eIDAS certificates were reporting no policies at all while
    asserting 1.3.6.1.5.5.7.2.1.

    The DER reader has no name table. `policy_oids()` now raises on any
    `Policy:` line that is neither a dotted OID nor anyPolicy, so no
    store can drop one silently again.
  - anyPolicy in a root alongside five specific policies. Asserting
    2.5.29.32.0 and named policies together makes RFC 5280 §6.1.3(d)
    policy-set intersection trivially permissive from the anchor down.
  - Private extensions in the critical path of nobody's spec:
    1.2.643.100.112 (`Signing Tool of Issuer`) and 1.2.643.100.111
    (`Signing Tool of Subject`) carry free-text attestations of the
    HSM and CA software used, with Russian certification-document
    numbers -- `ПАКМ «КриптоПро HSM» версии 2.0`, `Заключение
    № 149/7/6-449 от 30.12.2021`. The 2022 and later roots add
    1.2.643.100.114, which OpenSSL cannot name and prints as bytes.
    All are non-critical.
  - privateKeyUsagePeriod (2.5.29.16), on the two newest Head CA roots
    and nowhere else here. RFC 5280 §4.2 dropped it from the profile
    and §4.2.1 lists it among the extensions conforming CAs should not
    generate; these two emit it non-critical, declaring an eight-year
    key-usage window inside an eighteen-year certificate. A validator
    that honoured it would stop accepting signatures from these roots
    a decade before they expire, and one that ignores it is doing what
    the RFC says and disagreeing with the issuer.
  - A GeneralizedTime with fractional seconds, inside that extension,
    on exactly one certificate -- `guc2025.crt`, SHA-256 bdb075c0...
    Its privateKeyUsagePeriod notBefore is the 19-byte value

        20251217100600.876Z

    where RFC 5280 §4.1.2.5.2 says GeneralizedTime "MUST NOT include
    fractional seconds". The certificate's own notBefore is clean, so
    a decoder that only hardens the two validity fields and reuses a
    lax time parser elsewhere passes this and a strict one rejects it.
    `guc2026.crt`, issued seven weeks later, has no fraction. This is
    read from the DER, not from OpenSSL's rendering of it.
  - No keyUsage or basicConstraints irregularity to report, unusually.
    All eight mark both extensions critical. The six Head CA roots
    assert CA:TRUE with no pathLenConstraint and a keyUsage of
    keyCertSign and cRLSign only; Russian Trusted Root CA sets
    pathlen:4 and the Sub CA pathlen:0, and both of those add
    digitalSignature.
  - No policyMappings and no inhibitAnyPolicy anywhere in the corpus.
    These are single-rooted national hierarchies with nothing to map
    onto; `eu-eidas` and the Federal PKI corpus cover mapping.

A VENDORED CORPUS OF REAL CERTIFICATES EXPIRES

`guc.crt`, the GOST R 34.10-2001 root, expires 2027-07-17 and is the
only pre-2012-algorithm certificate here; when it falls out of its
window it stays valuable and stays in the store. As in the sibling
stores, `not_before` and `not_after` are Unix seconds so a test can pin
its own clock rather than passing or failing on the day it runs.

A NOTE ON INTEGRITY, SUCH AS IT IS

There is nothing to verify these against. No publisher signature
covers the collection -- there is no signed manifest, no CMS object,
nothing like the DoD bundle's `.sha256`. Worse, the signatures on the
certificates themselves cannot be checked from here at all: OpenSSL
3.0 without the GOST engine cannot load the keys, so even the
self-signature of a Head CA root is unverifiable with the tools this
script is allowed to use.

That limitation is this script's, not the workspace's, and the
distinction matters now that they differ. pkix-path's gost_r3410 module
verifies all six, which is a stronger check on this store's contents
than anything available at generation time -- a certificate whose
signature verifies under independently derived curve parameters is hard
to have fetched wrong. The two-publication-point agreement below is
still what guards the fetch itself, because verifying a signature says
nothing about whether the right certificate was fetched.

What is available is agreement between two independently operated
publication points. Every certificate is fetched from its primary host
and again from a mirror, and the DER must be byte-identical; a
disagreement exits 3, separately from ordinary drift, because it means
tampering or a publisher-side inconsistency rather than a CA rotation.
That is weaker than a signature and is not presented as more: it is
two hosts, both Russian, and a publisher who controlled both could
make them agree. It is recorded here so that nobody reads the absence
of an integrity section as an integrity guarantee.

A mirror that 404s or does not answer is not fatal, because a mirror
contributes no data -- only the primary does. Those outcomes are
recorded in `fetch-status.tsv` as `unverified`, and a run in which
every certificate is unverified is visible in that file's diff.

DETERMINISM

Output is sorted by (depth, SHA-256 fingerprint), never by fetch order
or by filename, so an unchanged Russian PKI regenerates byte-identical
data files. `fetch-status.tsv` records which URLs answered this run and
is deliberately excluded from the `--check` comparison, for the reason
`eu-eidas` excludes its own: it is a property of the network rather
than of the publishers' data, and a mirror that was down when the
fixtures were written would otherwise report drift with no certificate
change behind it. It carries no timestamp.

DN rendering follows the sibling stores: OpenSSL's default `-subject`
and `-issuer` output, in which Cyrillic appears as `\D0\9C`-style
escapes. That keeps the TSV pure ASCII and byte-stable, and it is why
the `cyrillic`, `dn_string_types` and `ru_dn_attrs` columns exist --
they are parsed from the DER directly, so what they report about
encoding does not depend on how OpenSSL chose to print it.

`sigalg` deviates from the siblings, deliberately. They capture the
first whitespace-delimited token after `Signature Algorithm:`, which is
all a name like `sha256WithRSAEncryption` needs. OpenSSL prints these
as `GOST R 34.10-2012 with GOST R 34.11-2012 (256 bit)`, where that
token is the useless string `GOST`, so this store captures the rest of
the line with whitespace collapsed. For a single-token algorithm the
two rules give the same value, so the column still means the same thing
across stores.

EXTRA COLUMNS

After the shared `COLUMNS`, in order:

  pubkey_alg       as OpenSSL names it, or empty if it names nothing
  openssl_key_ok   `no` when OpenSSL could not decode the
                   SubjectPublicKeyInfo -- six of eight rows
  cyrillic         `yes` when any DN attribute value in subject or
                   issuer holds a byte above 0x7F
  dn_string_types  the distinct ASN.1 string types carrying DN
                   attribute values, parsed from the DER
  ru_dn_attrs      the distinct 1.2.643.* DN attribute OIDs present
  source           every publisher filename that served this exact DER,
                   `;`-separated

USAGE

  gen.py            fetch and rewrite the fixtures
  gen.py --check    fetch and compare against the committed fixtures

Exit statuses:

  0  the committed fixtures match the publishers
  1  ordinary drift -- a root was added, rotated or retired
  2  a primary publication point could not be reached, so no comparison
     was possible; this is an outage or a new block, not drift
  3  the two publication points disagreed about a certificate's bytes

2 is separated from 1 for the reason the README gives: a corpus that
came back short is far more often a publisher that was down than a
publisher that retired a CA, and the two look identical in the diff. A
root rotating is a reviewed diff, not a failure to paper over: re-run
without --check, read what moved, commit.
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
STORE = "ru-national"

# The Head CA's CDP directory, and its mirror. HTTP only: HTTPS to both
# hosts times out from this egress. The directory itself answers 403, so
# there is no index and the member names below are swept rather than read.
GUC_PRIMARY = "http://crl.gosuslugi.ru/cdp/"
GUC_MIRROR = "http://reestr-pki.ru/cdp/"

# Fixed names the publisher has used, plus the `guc<year>.crt` scheme.
# 2012 is the oldest root's issue year; the window runs well past the
# present so a new generation is picked up without editing this file. The
# range is fixed rather than derived from the clock: which URLs get probed
# is then a property of this script, not of the day it runs.
GUC_FIXED_NAMES = ("guc.crt", "guc_gost12.crt")
GUC_YEARS = range(2012, 2036)

# The Ministry's separate TLS hierarchy. Documented URLs, not swept. The
# mirror host is the one the Sub CA's own AIA names as a CA-issuers source;
# its filenames differ from gu-st.ru's, hence the pairing here.
TLS_SOURCES = (
    (
        "russian_trusted_root_ca_pem.crt",
        "https://gu-st.ru/content/lending/russian_trusted_root_ca_pem.crt",
        "http://company.rt.ru/cdp/rootca_ssl_rsa2022.crt",
    ),
    (
        "russian_trusted_sub_ca_pem.crt",
        "https://gu-st.ru/content/lending/russian_trusted_sub_ca_pem.crt",
        "http://company.rt.ru/cdp/subca_ssl_rsa2022.crt",
    ),
)

AGENT = "pkix-fixture-fetch"
# A corpus that silently shrinks because one request failed would make
# --check report drift that is not drift. Retry before giving up.
ATTEMPTS = 3
BACKOFF_SECONDS = 2.0
TIMEOUT_SECONDS = 60

# Exit statuses; see the module docstring.
EXIT_OK, EXIT_DRIFT, EXIT_UNREACHABLE, EXIT_DISAGREE = 0, 1, 2, 3

# ASN.1 universal tags for the string types a DN attribute value can carry.
# NumericString (18) is here because the Russian attributes use it and
# RFC 5280's DirectoryString does not admit it; a reader of the
# `dn_string_types` column needs the tag named, not numbered.
ASN1_STRING_TAGS = {
    12: "UTF8String",
    18: "NumericString",
    19: "PrintableString",
    20: "TeletexString",
    22: "IA5String",
    26: "VisibleString",
    28: "UniversalString",
    30: "BMPString",
}

# The arc Russian-specific DN attributes live on: OGRN 1.2.643.100.1, INN
# 1.2.643.3.131.1.1, a legal entity's INN 1.2.643.100.4, SNILS
# 1.2.643.100.3. Collected by prefix rather than by a fixed list, so an
# attribute this corpus has not shown yet still lands in the column.
RU_DN_ARC = "1.2.643."


class Disagreement(Exception):
    """Two publication points served different bytes for one certificate."""


class Unreachable(Exception):
    """A primary publication point did not answer, so nothing can be concluded."""


def http_get(url: str) -> tuple[int, bytes]:
    """Fetch `url`, returning (HTTP status, body).

    A 4xx is an answer: 404 means the publisher does not serve that name,
    403 means it refuses us, and neither changes on retry, so both are
    returned for the caller to record. Anything else -- a timeout, a reset,
    a 5xx -- is retried with backoff and then raises `Unreachable`, because
    treating it as an absence is precisely how a corpus comes back short.
    """
    req = urllib.request.Request(url, headers={"User-Agent": AGENT})
    last = "no attempt made"
    for attempt in range(1, ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT_SECONDS) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            if 400 <= e.code < 500:
                return e.code, b""
            last = f"HTTP {e.code}"
        except (urllib.error.URLError, OSError) as e:
            last = f"{type(e).__name__}: {str(e)[:120]}"
        if attempt < ATTEMPTS:
            time.sleep(BACKOFF_SECONDS * attempt)
    raise Unreachable(f"{url}: gave up after {ATTEMPTS} attempts: {last}")


def to_der(body: bytes) -> bytes | None:
    """The DER of a served certificate, whether the host sent DER or PEM.

    crl.gosuslugi.ru serves DER and gu-st.ru serves PEM, for the same kind
    of object. Returns None if the body is neither, which is how an HTML
    error page delivered under HTTP 200 is caught rather than vendored.
    """
    if body[:1] == b"\x30":
        return body
    m = re.search(
        rb"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", body, re.S
    )
    if not m:
        return None
    try:
        return base64.b64decode(b"".join(m.group(1).split()))
    except (ValueError, TypeError):
        return None


def openssl(args: list[str], data: bytes | None = None) -> bytes:
    """Run OpenSSL, returning stdout and ignoring stderr.

    stderr is dropped on purpose. For every GOST certificate in this store
    `x509 -text` writes `Unable to load Public Key` and an X509_PUBKEY_get0
    decode error to stderr and still exits 0; that is the finding, recorded
    from the stdout text in `openssl_key_ok`, not an error to raise on.
    """
    r = subprocess.run(["openssl", *args], input=data, capture_output=True)
    if r.returncode != 0:
        raise RuntimeError(f"openssl {' '.join(args)}: {r.stderr.decode()[:200]}")
    return r.stdout


def text(der: bytes) -> str:
    return openssl(["x509", "-inform", "DER", "-noout", "-text"], der).decode(
        "utf-8", "replace"
    )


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


# --- A minimal DER walk, only as far as the two Names -----------------
#
# OpenSSL's text output cannot answer what this store most needs to
# record: which ASN.1 string type each DN attribute value is encoded in.
# `-nameopt` can be asked to dump types, but the format is OpenSSL's and
# changes between releases, and the sibling stores all render DNs with
# the default options. So the encoding questions are answered from the
# DER itself and the DN strings stay exactly as the siblings print them.


def _tlv(b: bytes, i: int) -> tuple[int, int, int]:
    """One DER tag-length-value header at offset `i`: (tag, value offset, length)."""
    tag = b[i]
    i += 1
    n = b[i]
    i += 1
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(b[i : i + k], "big")
        i += k
    return tag, i, n


def _children(b: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    out = []
    i = start
    while i < end:
        tag, off, n = _tlv(b, i)
        out.append((tag, off, n))
        i = off + n
    return out


def _oid(b: bytes) -> str:
    parts = [b[0] // 40, b[0] % 40]
    acc = 0
    for byte in b[1:]:
        acc = (acc << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(acc)
            acc = 0
    return ".".join(str(p) for p in parts)


def _name_nodes(der: bytes) -> list[tuple[int, int, int]]:
    """The issuer and subject Name nodes of a Certificate.

    TBSCertificate's fields are positional: an optional [0] version, then
    serialNumber, signature, issuer, validity, subject. Indexing past the
    optional tag is enough and does not need a full decoder.
    """
    _, cert_off, cert_len = _tlv(der, 0)
    _, tbs_off, tbs_len = _tlv(der, cert_off)
    fields = _children(der, tbs_off, tbs_off + tbs_len)
    base = 1 if fields and fields[0][0] == 0xA0 else 0
    return [fields[base + 2], fields[base + 4]]


def dn_encoding(der: bytes) -> tuple[str, str, str]:
    """(cyrillic, dn_string_types, ru_dn_attrs) measured from the DER.

    Walks both Names as RDNSequence -> SET OF -> SEQUENCE {type, value}.
    `cyrillic` is `yes` when any attribute value holds a byte above 0x7F,
    which for this corpus means Cyrillic in UTF8String; the column pairs
    with `dn_string_types` so a reader can see which types carried it.
    """
    types: set[str] = set()
    ru: set[str] = set()
    non_ascii = False
    for node in _name_nodes(der):
        _, off, length = node
        for rdn in _children(der, off, off + length):
            for atv in _children(der, rdn[1], rdn[1] + rdn[2]):
                kids = _children(der, atv[1], atv[1] + atv[2])
                if len(kids) < 2:
                    continue
                oid = _oid(der[kids[0][1] : kids[0][1] + kids[0][2]])
                tag = kids[1][0]
                value = der[kids[1][1] : kids[1][1] + kids[1][2]]
                types.add(ASN1_STRING_TAGS.get(tag, f"tag{tag}"))
                if oid.startswith(RU_DN_ARC):
                    ru.add(oid)
                if any(byte > 0x7F for byte in value):
                    non_ascii = True
    return (
        "yes" if non_ascii else "no",
        ";".join(sorted(types)),
        ";".join(sorted(ru)),
    )


# --- Collection -------------------------------------------------------


def guc_names() -> list[str]:
    return list(GUC_FIXED_NAMES) + [f"guc{y}.crt" for y in GUC_YEARS]


def gather() -> tuple[dict[str, dict], list[tuple[str, str]]]:
    """Fetch every publication point. Returns (certs by DER sha256, status rows).

    A primary that answers with something other than a certificate under
    HTTP 200 is a failure, not an absence: the CryptoPro host serves HTML
    error pages that way, and so could these.
    """
    found: dict[str, dict] = {}
    status: list[tuple[str, str]] = []

    def take(name: str, primary: str, mirror: str) -> None:
        code, body = http_get(primary)
        if code != 200:
            status.append((primary, f"absent:{code}"))
            return
        der = to_der(body)
        if der is None:
            raise Unreachable(
                f"{primary}: HTTP 200 but the body is not a certificate "
                f"({len(body)} bytes); treating as unreachable rather than "
                "vendoring an error page"
            )
        digest = hashlib.sha256(der).hexdigest()

        # Cross-check against the mirror. A disagreement is fatal; a mirror
        # that is absent or down only costs the cross-check, because the
        # mirror contributes no data of its own.
        verdict = "unverified"
        try:
            mcode, mbody = http_get(mirror)
        except Unreachable:
            mcode, mbody = 0, b""
        if mcode == 200:
            mder = to_der(mbody)
            if mder is None:
                verdict = "unverified"
            elif mder != der:
                raise Disagreement(
                    f"{name}: {primary} and {mirror} served different bytes\n"
                    f"    primary: sha256 {digest}\n"
                    f"    mirror:  sha256 {hashlib.sha256(mder).hexdigest()}\n"
                    "    No publisher signature covers these certificates, so "
                    "agreement between\n    the two hosts is the only integrity "
                    "evidence available and it just failed."
                )
            else:
                verdict = "verified"
        status.append((primary, f"ok:{len(der)}:{verdict}"))
        status.append((mirror, f"mirror:{mcode or 'unreachable'}:{verdict}"))

        if digest in found:
            found[digest]["sources"].add(name)
            return
        t = text(der)
        not_before, not_after = validity_unix(der)
        # The siblings capture the first token after `Signature Algorithm:`;
        # see the docstring for why this store takes the rest of the line.
        sigalg = re.search(r"Signature Algorithm:\s*(.+)", t)
        pubkey = re.search(r"Public Key Algorithm:\s*(.+)", t)
        cyrillic, dn_types, ru_attrs = dn_encoding(der)
        found[digest] = {
            "der": der,
            "sha256": digest,
            "subject": field(der, "-subject"),
            "issuer": field(der, "-issuer"),
            "mappings": has_policy_mappings(t),
            "policies": policy_oids_from_der(der),
            "not_before": not_before,
            "not_after": not_after,
            "sigalg": " ".join(sigalg.group(1).split()) if sigalg else "",
            "pubkey_alg": " ".join(pubkey.group(1).split()) if pubkey else "",
            "key_ok": "no" if "Unable to load Public Key" in t else "yes",
            "cyrillic": cyrillic,
            "dn_types": dn_types,
            "ru_attrs": ru_attrs,
            "sources": {name},
        }

    for name in guc_names():
        take(name, GUC_PRIMARY + name, GUC_MIRROR + name)
    for name, primary, mirror in TLS_SOURCES:
        take(name, primary, mirror)
    return found, status


def depths(certs: list[dict]) -> None:
    """Set each certificate's `depth` from issuer/subject linkage.

    0 for a self-signed certificate, otherwise one more than its issuer's.
    Certificates whose issuer is not in the corpus keep depth 0; for these
    publishers that does not arise.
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
            c["depth"] = 0


def collect() -> tuple[list[dict], list[tuple[str, str]]]:
    found, status = gather()
    certs = list(found.values())
    if not certs:
        raise Unreachable(
            "no certificate was retrieved from any publication point; refusing "
            "to write an empty corpus"
        )
    depths(certs)
    certs.sort(key=lambda c: (c["depth"], c["sha256"]))
    return certs, status


def to_pem(der: bytes) -> str:
    b = base64.b64encode(der).decode()
    body = "\n".join(b[i : i + 64] for i in range(0, len(b), 64))
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----"


EXTRA_COLUMNS = [
    "pubkey_alg",
    "openssl_key_ok",
    "cyrillic",
    "dn_string_types",
    "ru_dn_attrs",
    "source",
]


def render(certs: list[dict], status: list[tuple[str, str]]) -> dict[str, bytes]:
    pem = "\n".join(to_pem(c["der"]) for c in certs) + "\n"
    rows = ["\t".join(COLUMNS + EXTRA_COLUMNS)]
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
                    c["pubkey_alg"],
                    c["key_ok"],
                    c["cyrillic"],
                    c["dn_types"],
                    c["ru_attrs"],
                    ";".join(sorted(c["sources"])),
                ]
            )
        )
    fetch = ["url\tstatus"] + [f"{u}\t{s}" for u, s in sorted(set(status))]
    return {
        f"{STORE}-cas.pem": pem.encode(),
        f"{STORE}-cas.tsv": ("\n".join(rows) + "\n").encode(),
        "fetch-status.tsv": ("\n".join(fetch) + "\n").encode(),
    }


# `fetch-status.tsv` is excluded from the comparison. It records which URLs
# answered *this* run, which is a property of the network rather than of the
# publishers' data: a mirror that was down when the fixtures were written and
# is up now would otherwise report drift with no certificate change behind
# it, the same false alarm the retry logic exists to prevent. It is still
# rewritten, because a publication point dropping off the network is worth
# seeing in a diff.
COMPARED = (f"{STORE}-cas.pem", f"{STORE}-cas.tsv")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="compare against the committed fixtures")
    args = ap.parse_args()

    try:
        certs, status = collect()
    except Unreachable as e:
        print(f"UNREACHABLE: {e}", file=sys.stderr)
        print(
            "\nNothing can be concluded from this run. A Russian publication point\n"
            "being unreachable is an outage or a new block, not a change in the\n"
            "data -- and e-trust.gosuslugi.ru already answers 403 here. Re-run\n"
            "before reading anything into it.",
            file=sys.stderr,
        )
        return EXIT_UNREACHABLE
    except Disagreement as e:
        print(f"PUBLICATION POINTS DISAGREE: {e}", file=sys.stderr)
        return EXIT_DISAGREE

    files = render(certs, status)

    if args.check:
        drifted = []
        for name in COMPARED:
            path = HERE / name
            if not path.exists():
                drifted.append(f"{name}: not committed")
            elif path.read_bytes() != files[name]:
                drifted.append(f"{name}: differs from the published data")
        if drifted:
            print("Russian national CA data has drifted from the committed fixtures:",
                  file=sys.stderr)
            for d in drifted:
                print(f"  {d}", file=sys.stderr)
            print(
                f"\nRe-run this script without --check, read the {STORE}-cas.tsv diff,\n"
                "and commit it. A root rotation is a reviewed change, not a failure.\n"
                "Note that no publisher signature covers this corpus: the only\n"
                "integrity evidence is that two hosts agreed, and they did.",
                file=sys.stderr,
            )
            return EXIT_DRIFT
        # Rewritten even on a clean check: see COMPARED above.
        (HERE / "fetch-status.tsv").write_bytes(files["fetch-status.tsv"])
        print(f"Russian national CA data matches the committed fixtures "
              f"({len(certs)} CA certificates)")
        return EXIT_OK

    for name, data in files.items():
        (HERE / name).write_bytes(data)
    by_depth: dict[int, int] = {}
    for c in certs:
        by_depth[c["depth"]] = by_depth.get(c["depth"], 0) + 1
    gost = sum(1 for c in certs if "GOST" in c["sigalg"])
    unparseable = sum(1 for c in certs if c["key_ok"] == "no")
    cyr = sum(1 for c in certs if c["cyrillic"] == "yes")
    unverified = sum(1 for u, s in status if s.endswith(":unverified") and not s.startswith("mirror"))
    print(f"wrote {len(certs)} CA certificates")
    print("  " + ", ".join(f"depth {d}: {n}" for d, n in sorted(by_depth.items())))
    print(f"  {gost} of {len(certs)} signed with a GOST algorithm")
    print(f"  {unparseable} of {len(certs)} have a key OpenSSL cannot decode")
    print(f"  {cyr} of {len(certs)} carry Cyrillic in a DN")
    print(f"  {unverified} of {len(certs)} could not be cross-checked against a mirror")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
