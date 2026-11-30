#!/usr/bin/env python3
r"""Vendor Chinese CA certificates, chosen for SM2/SM3, as a validation corpus.

WHO PUBLISHES THIS

Three Chinese commercial CAs, each licensed as an electronic
certification service provider under the Electronic Signature Law and
operating national-cryptography ("国密", guomi) hierarchies alongside
conventional ones:

  - CFCA, China Financial Certification Authority (www.cfca.com.cn),
    established by the People's Bank of China and the major state banks.
    It is the certification authority of the Chinese banking system.
  - GDCA, Global Digital Cybersecurity Authority, formerly Guangdong CA
    (www.gdca.com.cn). It runs a parallel Chinese-named hierarchy whose
    commonName attributes are Han: see NON-ASCII DISTINGUISHED NAMES.
  - SHECA / UniTrust, Shanghai Electronic Certificate Authority
    (www.sheca.com), whose roots are named UCA and UniTrust.

This is NOT a national trust list. See WHAT IS NOT HERE: no Chinese
government body publishes a machine-readable root programme comparable
to the EU trusted lists or the Indian CCA list, and nothing here carries
state signature or endorsement. These are three CAs' own publications of
their own CA certificates, concentrated by this script.

The store is named for SM2 rather than for a jurisdiction or a programme
because SM2 is the only thing the three publishers have in common and
the only reason to keep the corpus. `cn-national` was considered and
rejected as overclaiming: there is no national list behind it.

PUBLICATION POINTS

Every URL is discovered from the publisher's own index page rather than
hardcoded, because all three embed release dates or revision numbers in
the leaf filenames and a hardcoded list would rot at the next rotation:

  - CFCA links its chain archives from its front page,
    https://www.cfca.com.cn/, with the release date inside the filename
    ("生产证书链SM2（20260108）.zip"). CFCA_INDEX plus CFCA_WANTED below
    select the two production chains and the global server chain by name
    pattern; a date roll is picked up without editing this script.
  - GDCA lists DER PKCS#7 bundles, one per CA, as `attachments/*.p7b`
    under its CA证书查询 ("CA certificate query") page, GDCA_INDEX.
  - SHECA lists individual DER certificates as `/repository/certs/*.cer`
    on its repository page, SHECA_INDEX.

All three index pages and all leaf files answered HTTP 200 unauthenticated
from an ordinary egress, with no click-through agreement and no
geo-blocking, at the time of writing.

Two notes on what the servers claim about their own bytes, since both
would mislead a fetcher that trusted the headers:

  - GDCA serves every `.p7b` as `Content-Type: text/html;charset=UTF-8`.
    They are DER PKCS#7 regardless, and this script dispatches on the
    leading SEQUENCE tag rather than on the declared type.
  - CFCA's archives mix PEM and DER inside one zip, under a uniform
    `.cer` extension, so member format is also decided by first byte.

WHAT IS COLLECTED

Every CA certificate the three index pages lead to: 133 unique
certificates, after de-duplicating by SHA-256. The three publishers do
not overlap at all -- no certificate appears under two of them -- so the
count is exactly the sum of what each publishes.

CFCA's own *test* hierarchy ("测试证书链SM2", "测试证书链RSA") is linked
from the same front page and is deliberately excluded. It is real
published data, but a CA's test roots are not evidence of what the CA
emits in production, which is the question this corpus is kept to answer.
CFCA also links `https://www.cfca.com.cn/file/gjzsl.rar` (HTTP 200,
1922 bytes) and `https://www.cfca.com.cn/file/gjzsl-sm2.rar` (HTTP 200,
2469 bytes). Both are RAR v4 archives, which the Python standard
library cannot unpack and which no tool available here could open, so
**their contents were never examined and are not represented in this
store**. Their names and sizes suggest small root-certificate sets that
the chain zips already cover, but that was not checked and is not a
claim. Anyone with `unrar` should look: if they hold a CA the zips do
not, this store is short by that much.

End-entity certificates are issued to people, banks and servers and are
not published, so a path here ends at a CA.

WHAT IS NOT HERE

No national trust list, because none was found. Every lead below was
probed from an ordinary egress; the result is recorded so the next
person does not repeat the search, and so that nothing in this store is
mistaken for state-published material.

  - **A Chinese government trust list (信任列表).** Nothing equivalent
    to the EU trusted lists, the Indian CCA root list or the DoD Cyber
    Exchange bundle was located. https://www.oscca.gov.cn/ (OSCCA /
    国家密码管理局, the state cryptography regulator) answered HTTP 200
    with 41673 bytes, and its information-disclosure index
    https://www.oscca.gov.cn/sca/xxgk/index.shtml answered HTTP 200
    with 21171 bytes; neither page links any certificate, bundle or
    trust list in any format. OSCCA publishes the SM2/SM3/SM4
    *specifications* and approves products; it does not appear to
    publish a root list. Absence of a link on two index pages is not
    proof that no such list exists anywhere, and that is the limit of
    what was checked.
  - **CNNIC.** https://www.cnnic.cn/ answered HTTP 200 with 37669
    bytes. The CA service path guessed from its navigation,
    https://www.cnnic.cn/ywzj/ssfw/, answered HTTP 404 (141 bytes). The
    CNNIC root was distrusted by the major browser programmes in 2015
    and no current publication point was found. Not pursued further.
  - **BJCA, Beijing CA.** https://www.bjca.cn/ answers HTTP 200 with
    121711 bytes, but its service pages return **HTTP 200 with a
    zero-byte body**: https://www.bjca.cn/service/index.html,
    https://www.bjca.cn/service/down_196.html and
    https://www.bjca.cn/service/direct.html each returned 200 and 0
    bytes. The front page links no certificate. https://help.bjca.cn/
    (9043 bytes) and https://ssl.bjca.cn/ (23566 bytes) answered 200
    and link no CA certificates either. So BJCA was left out not by
    choice but because its own download pages serve nothing. A
    zero-length 200 is worth distinguishing from a 404: the route
    exists, which suggests a server-side fault or a client requirement
    not met, rather than a page that was retired. It is worth
    re-probing.
  - **www.uca.org.cn**, probed as a possible second home for the
    UCA-branded roots. The connection timed out after 45 seconds with
    no response at all -- not a refusal, not an error page, no TCP
    answer (curl exit 28). Whose host it is was not established. The
    UCA roots in this store come from www.sheca.com, which answers
    normally; whether uca.org.cn would have added anything is unknown.
  - **CFCA's test hierarchy and RAR archives**, as above.

None of these gaps was worked around and nothing was substituted for
them. The store is three publishers because three publishers answered.

WHY THIS STORE IS WORTH VENDORING: SM2/SM3

This is the point of the store, and the census is exact:

  - 38 of 133 certificates are signed with SM2-with-SM3, OID
    1.2.156.10197.1.501, and carry an SM2 public key: SPKI algorithm
    id-ecPublicKey (1.2.840.10045.2.1) with the named-curve parameter
    sm2p256v1, OID 1.2.156.10197.1.301.
  - 95 of 133 are RSA or ECDSA: 66 sha256WithRSA, 7 sha1WithRSA,
    4 sha384WithRSA, 1 sha512WithRSA, 10 ecdsa-with-SHA384 on
    secp384r1, 7 ecdsa-with-SHA384 on prime256v1.

A detail worth having in a corpus rather than in a specification: SM2
does **not** appear as its own public-key algorithm OID. The SPKI
algorithm is the ordinary ANSI X9.62 id-ecPublicKey, and the only thing
marking the key as SM2 is the curve OID in the parameters, on the
1.2.156.10197 arc. So an implementation that keys off the SPKI algorithm
OID alone will read these as ordinary EC keys, accept them, and then
fail -- or worse, not fail -- when it verifies an SM2-with-SM3 signature
with an ECDSA verifier. The two OIDs have to be read together. The TSV
carries `pubkey_alg_oid` and `curve_oid` separately so a test can assert
exactly that.

The sigalg/curve correspondence is total and was measured, not assumed:
all 38 SM2-with-SM3 certificates have curve 1.2.156.10197.1.301, and all
38 certificates on that curve are signed SM2-with-SM3. There are zero
cross-algorithm issuances anywhere in the corpus -- no SM2 certificate
is issued by an RSA or ECDSA CA and none the other way round. The
national-cryptography hierarchies are complete and separate from the
conventional ones at all three publishers, which is what makes this a
clean axis to test on rather than a mixture.

ON OPENSSL AND SM2: NO PARSE FAILURES, WHICH IS ITSELF THE FINDING

OpenSSL 3.0.13 decoded all 133 certificates, all 38 SM2 among them. It
prints the signature algorithm as `SM2-with-SM3` and the curve as
`ASN1 OID: SM2`, so `openssl x509 -text` is a usable oracle here and
this script does not need to work around a decode failure.

That is worth stating plainly because the opposite was expected. These
certificates are not negative material at the *parsing* layer. They are
negative material for a validator that implements RFC 5280 over
RSA/ECDSA only: the DER decodes, the structure is conformant, the
extensions are ordinary, and then the signature cannot be verified
because the algorithm is not implemented. That is a different and more
interesting failure than a malformed certificate -- it is the case where
a path builder must distinguish "unsupported algorithm" from "invalid
signature", and getting that distinction wrong is how an implementation
ends up either rejecting valid paths or accepting unchecked ones.

That conditional is deliberate, and this workspace is no longer on the
wrong side of it: pkix-path implements SM2-with-SM3 and all nine
SM2-signed certificates here verify. The store keeps its value for the
reason above -- it is what a validator restricted to RSA and ECDSA meets
-- and it is now also a positive test rather than only a negative one. The
TSV's `sigalg`, `sigalg_oid` and `curve_oid` columns exist so a test can
partition on it without reparsing.

NON-ASCII DISTINGUISHED NAMES, MEASURED

Counted over subject and issuer of all 133 certificates, 791 DN
attributes in total:

  - 506 are UTF8String, 285 are PrintableString.
  - No other ASN.1 string type appears. In particular there is no
    TeletexString, BMPString or UniversalString anywhere in the corpus,
    which is the opposite of what the "legacy Asian CA" guess predicts.
  - 16 DN attributes contain non-ASCII characters. All 16 are Han, all
    16 are UTF8String, all 16 are commonName (2.5.4.3), and all 16 come
    from GDCA -- 8 certificates, each contributing its own subject and
    its issuer. They are GDCA's Chinese-named hierarchy: the self-signed
    root `数安时代 R5 根 CA` and the seven `数安时代 R4 ... CA`
    subordinates issued by it. Their organizationName is ASCII
    ("Global Digital Cybersecurity Authority Co., Ltd."); only the
    commonName is Han.
  - 126 certificates mix PrintableString and UTF8String within one DN;
    7 are PrintableString throughout.

So the corpus is a genuine but *narrow* non-ASCII source: Han appears in
exactly one publisher's commonName attributes and nowhere else. CFCA and
SHECA name every CA in ASCII even where the organisation has a Chinese
name. A test that wants broad non-ASCII DN coverage should not expect to
get it here; a test that wants real Han in a real commonName, encoded as
UTF8String, has 8 certificates to work with.

Note what the TSV's own `subject` and `issuer` columns hold for those
eight rows. They come from `openssl x509 -subject`, which escapes every
non-ASCII byte, so the root above appears there as
`CN = \E6\95\B0\E5\AE\89\E6\97\B6\E4\BB\A3 R5 \E6\A0\B9 CA` -- an
ASCII rendering of the UTF-8 bytes, not the characters. That is kept as
it is, because every other store's `subject` column is OpenSSL's
rendering and a reader addressing the column by name across stores must
get the same treatment from each. It is also why `dn_string_types` and
`dn_non_ascii` are separate columns rather than something a reader could
work out from `subject`: by the time a DN reaches that column the ASN.1
tag is gone and the characters are escaped. The certificates in the PEM
carry the real UTF-8 bytes.

The string types are read out of the DER by this script's own minimal
walker rather than from OpenSSL's text output, because `openssl x509
-text` renders a DN as display text and discards the ASN.1 tag that
produced it -- the fact being measured here. The walker reads only the
tag byte of each AttributeValue and is used for nothing else.

DEPTH

Computed from issuer/subject linkage, not from the file a certificate
arrived in: 0 for a self-signed certificate, otherwise one more than its
issuer's depth. The corpus is three tiers deep: 28 at depth 0, 99 at
depth 1, 6 at depth 2.

The 28 at depth 0 are exactly the 28 self-signed certificates, which is
the check that the linkage is complete: every non-self-signed
certificate's issuer DN is present in the corpus, so no row falls back
to depth 0 for want of a parent and no root is miscounted. Had a
publisher shipped a subordinate without its issuer, the two counts
would differ.

Several CAs appear twice under one subject DN -- CFCA reissued
`CFCA CS SM2 OCA11` and `CFCA SM2 OCA1`, and ships both the old and the
new ("（新）") certificate. Depth is resolved by subject DN, so when two
certificates share a subject the linkage picks one arbitrarily. That is
harmless here because a reissue sits at the same tier as the certificate
it replaces, and both are kept: a corpus of real CA certificates
containing two valid certificates for one name is a case a path builder
has to handle, not a duplicate to filter.

PROFILE NONCONFORMANCE TO EXPECT

  - 7 certificates are signed sha1WithRSAEncryption. Two are
    self-signed roots -- `C=CN, O=UniTrust, CN=UCA Root`, valid from
    2004-01-01 to 2029-12-31, and `C=CN, O=CFCA CS CA`, valid to
    2041-05-12 -- and five are depth-1 subordinates. SHA-1 has been
    prohibited for new issuance for a decade; these are long-lived CAs
    still on their publishers' current download pages. Two of the five
    subordinates, `CFCA CS OCA11` and `CFCA OCA1`, were *issued*
    2026-01-06 under SHA-1, which is not a legacy certificate left in
    place but a current one.
  - One certificate, `O=SHECA, CN=SHECA`, carries no countryName at
    all. It is a depth-1 subordinate, not a root.
  - 74 of 133 assert anyPolicy (2.5.29.32.0). 20 distinct policy OIDs
    appear, 14 of them on Chinese arcs: 1.2.156.112559.*,
    1.2.156.112570.*, 2.16.156.112554.*, and `1.2.156.1.8888.149` on
    that same `O=SHECA, CN=SHECA`. The last is an oddly shaped OID --
    1.2.156.1 is directly under the ISO member body for China -- but
    whether it is a registered assignment was not checked and is not
    claimed here either way.
  - Four GDCA SM2 CAs assert the policy OID **2.5.29.32**, which is
    id-ce-certificatePolicies itself: the CA put the extension's own
    OID into the policyIdentifier field where a policy belongs. They
    are `GDCA Test SM2 SubCA`, `GDCA OTC SM2 CA`, `GDCA SM2 ICA` and
    `GDCA Public SM2 CA1`. RFC 5280 §4.2.1.4 requires a
    policyIdentifier to name a policy, and 2.5.29.32 names an
    extension, so under §6.1.3(d) these four assert a policy set that
    intersects with nothing a relying party could ever have in its
    initial-policy-set -- without being anyPolicy, which would
    intersect with everything. A certificate that is neither
    constrained nor unconstrained in the way the algorithm expects is
    unusually good material for a policy-processing test, and it is why
    this store reads its policy column from the DER; see below.
  - No certificate in the corpus carries policyMappings,
    inhibitAnyPolicy, policyConstraints or nameConstraints -- none of
    the four, on any of the 133. These are single-rooted hierarchies
    with nothing to map onto, and no publisher constrains its own
    namespace. So this store exercises policy *assertion* and nothing
    about policy *constraint*: the Federal PKI corpus covers mapping,
    and the DoD and ECA corpora cover policyConstraints.
  - All 133 carry basicConstraints and keyUsage. 39 also carry
    extendedKeyUsage on a CA certificate, which some implementations
    treat as constraining the EKUs available to the whole chain below
    and others ignore entirely; a corpus where the two readings differ
    on 39 of 133 certificates is a way to find out which one a path
    builder implements.
  - Validity windows run from 2004-01-01 to 2050-01-20. Two
    certificates were already outside their window when this was
    written and are still published: `CFCA GT SM2 OCA21`, which expired
    2026-06-07, and `GlobalSign China CA for AATL`, which expired
    2024-08-12. As in the other stores, the TSV carries `not_before`
    and `not_after` as Unix seconds so a test pins its own clock rather
    than passing or failing on the day it runs.

One certificate deserves singling out because its name does not fit the
store. `C=CN, ST=Shanghai, L=Shanghai, O=GlobalSign China,
CN=GlobalSign China CA for AATL` is published by SHECA in its own
repository, among its own CAs. It is a Chinese-registered entity with a
C=CN subject, so it is kept rather than filtered -- what SHECA publishes
as its repository is the fact being recorded -- but it is a foreign
brand's China operation, not a SHECA CA, and it is one of the two
expired certificates above.

WHY THE POLICY COLUMN IS READ FROM THE DER

`policy_oids` in `tsvcommon` derives the policy column from `openssl
x509 -text`, and that is what this store used first. It recorded an
empty `policy_oids` for the four GDCA certificates above -- empty being
indistinguishable from a certificate that asserts no policies at all,
which is the same class of defect the module's own docstring describes
twice over. The cause is that OpenSSL prints 2.5.29.32 by *name*, as
`Policy: X509v3 Certificate Policies`, and a scan for dotted OIDs
cannot see a name. `anyPolicy` was the known case of this; 2.5.29.32 in
the identifier position is another, and there is no reason to think it
is the last, because which OIDs OpenSSL names is a property of the
OpenSSL build rather than of the certificate.

So this store uses `policy_oids_from_der`, which reads the extension out
of the certificate and has no name table to be defeated by. The two
agree on 129 of the 133 certificates here and differ on exactly those
four. Nothing else in this script depends on the distinction, and
`has_policy_mappings` is still the text-derived one, because it tests
for the presence of a section heading rather than for a value.

DETERMINISM

Output is sorted by (depth, SHA-256 fingerprint), never by the order
certificates were fetched or the index page listed them, so an unchanged
set of publishers produces a byte-identical file and `--check` can treat
any difference as real drift. No timestamp is written to either data
file.

`fetch-status.tsv` records the HTTP status and byte count of every URL
this run touched. It is written for diagnosis and is deliberately
excluded from the `--check` comparison, the same way `eu-eidas` excludes
its own: byte counts move when a publisher reformats a page, and that is
not drift in the certificates.

A SHORT CORPUS IS THE FAILURE THIS SCRIPT GUARDS AGAINST

Every fetch retries with backoff. Any fetch that still fails is fatal
and names its URL: this script never writes a partial corpus, because a
store that silently came back short is indistinguishable in the diff
from a publisher that retired a CA, and the wrong conclusion gets
committed. Discovery is also checked -- if an index page stops yielding
the files it is expected to yield, that is an error rather than an empty
result quietly accepted.

USAGE

  gen.py            fetch and rewrite the fixtures
  gen.py --check    fetch and compare against the committed fixtures,
                    exiting non-zero on any difference

`--check` exists so the drift job and the generator cannot disagree
about where the data comes from. A certificate authority rotating a CA
is not a repository bug, so drift is a reviewed diff rather than a
failure to paper over: re-run without --check, read what moved, commit.
"""


import argparse
import base64
import calendar
import datetime
import hashlib
import io
import pathlib
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

# Shared with the other stores under this directory: a reader addresses
# these columns by name across stores, so what is derived from OpenSSL's
# text output has to mean the same thing in every one of them. Isolated
# mode drops this script's own directory from sys.path, hence the parent.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from tsvcommon import COLUMNS, has_policy_mappings, policy_oids_from_der

HERE = pathlib.Path(__file__).resolve().parent
STORE = "cn-sm2"

# CFCA links its chain archives from its own front page, with the release
# date inside the filename, so the archives are discovered rather than named.
CFCA_INDEX = "https://www.cfca.com.cn/"
# Substrings selecting the archives wanted, against the decoded href. The
# production SM2 and RSA chains and the global server chain; CFCA's test
# hierarchy ("测试证书链") is excluded by not being listed here.
CFCA_WANTED = ("生产证书链SM2", "生产证书链RSA", "全球服务器证书链")

# GDCA's CA证书查询 page, which lists one DER PKCS#7 bundle per CA.
GDCA_INDEX = "https://www.gdca.com.cn/customer_service/knowledge_universe/ca_cq/"
GDCA_LEAF = re.compile(r'href="(/customer_service/knowledge_universe/ca_cq/attachments/[^"]+\.p7b)"')

# SHECA's repository page, which lists individual DER certificates.
SHECA_INDEX = "https://www.sheca.com/repository"
SHECA_LEAF = re.compile(r'href="(/repository/certs/[^"]+\.cer)"')

# Lower bounds on what each index must still yield. These are not the counts
# observed at the time of writing (59 GDCA bundles, 24 SHECA certificates);
# they are floors, set well below, that catch an index page which has been
# redesigned into yielding nothing while leaving a routine addition or
# retirement to the ordinary --check diff.
MIN_LEAVES = {"cfca": 3, "gdca": 30, "sheca": 12}

AGENT = "pkix-fixture-fetch"
# A corpus that silently shrinks because one request failed would make
# --check report drift that is not drift. Retry before giving up.
ATTEMPTS = 3
BACKOFF_SECONDS = 2.0

EXIT_OK, EXIT_DRIFT = 0, 1

# Populated by fetch(); written to fetch-status.tsv, excluded from --check.
FETCH_LOG: list[tuple[str, str, int]] = []


def fetch(url: str) -> bytes:
    """Retrieve a URL, retrying with backoff, fatal if it never answers.

    Non-ASCII paths are percent-encoded: CFCA's archive names are Chinese,
    and urllib will not send them raw.
    """
    parts = urllib.parse.urlsplit(url)
    safe = urllib.parse.urlunsplit(
        (
            parts.scheme,
            parts.netloc,
            urllib.parse.quote(parts.path, safe="/%"),
            urllib.parse.quote(parts.query, safe="=&%"),
            "",
        )
    )
    req = urllib.request.Request(safe, headers={"User-Agent": AGENT})
    for attempt in range(1, ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(req, timeout=180) as r:
                body = r.read()
                FETCH_LOG.append((url, str(r.status), len(body)))
                return body
        except urllib.error.HTTPError as e:
            # A 4xx is an answer, not a glitch; retrying will not change it.
            if 400 <= e.code < 500:
                FETCH_LOG.append((url, f"HTTP {e.code}", 0))
                raise SystemExit(f"error: {url}: HTTP {e.code}")
            last = f"HTTP {e.code}"
        except (urllib.error.URLError, OSError) as e:
            last = f"{type(e).__name__}: {str(e)[:120]}"
        if attempt < ATTEMPTS:
            time.sleep(BACKOFF_SECONDS * attempt)
    FETCH_LOG.append((url, last, 0))
    raise SystemExit(
        f"error: {url}: gave up after {ATTEMPTS} attempts: {last}\n"
        "       Refusing to write a short corpus. Nothing was changed."
    )


def openssl(args: list[str], data: bytes | None = None) -> bytes:
    r = subprocess.run(["openssl", *args], input=data, capture_output=True)
    if r.returncode != 0:
        raise RuntimeError(f"openssl {' '.join(args)}: {r.stderr.decode()[:200]}")
    return r.stdout


def pem_blocks(blob: bytes) -> list[bytes]:
    """Every PEM certificate body in a blob, as DER."""
    out = []
    for b in re.findall(
        rb"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", blob, re.S
    ):
        out.append(base64.b64decode(re.sub(rb"\s", b"", b)))
    return out


def ders_from_file(blob: bytes) -> list[bytes]:
    """Certificates out of one published file, dispatching on the first byte.

    Both CFCA and GDCA misdescribe their own bytes -- CFCA mixes PEM and DER
    under a uniform `.cer` extension inside one zip, GDCA serves DER PKCS#7
    as `text/html` -- so neither the extension nor the Content-Type is
    trusted. A leading 0x30 is a DER SEQUENCE, which is either a bare
    certificate or a PKCS#7; anything else is tried as PEM.
    """
    if blob[:1] != b"\x30":
        return pem_blocks(blob)
    try:
        return pem_blocks(openssl(["pkcs7", "-inform", "DER", "-print_certs"], blob))
    except RuntimeError:
        return [blob]


# --- a minimal DER walker, for the one fact OpenSSL's text output drops ---
#
# `openssl x509 -text` renders a DN as display text and discards the ASN.1
# string tag that produced each attribute -- which is exactly what the
# dn_string_types column records. So the tag bytes are read here. This
# walker reads tags and OIDs and nothing else; it is not a validating
# parser and is not used to decide anything about a certificate's contents.

_STRING_TAGS = {
    0x0C: "UTF8String",
    0x12: "NumericString",
    0x13: "PrintableString",
    0x14: "TeletexString",
    0x15: "VideotexString",
    0x16: "IA5String",
    0x1A: "VisibleString",
    0x1B: "GeneralString",
    0x1C: "UniversalString",
    0x1E: "BMPString",
}


def _tlv(buf: bytes, off: int) -> tuple[int, int, int]:
    """(tag, value offset, value length) of the TLV at `off`."""
    tag = buf[off]
    off += 1
    n = buf[off]
    off += 1
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(buf[off : off + k], "big")
        off += k
    return tag, off, n


def _children(buf: bytes, off: int, end: int):
    while off < end:
        tag, vo, ln = _tlv(buf, off)
        yield tag, vo, ln
        off = vo + ln


def _oid(buf: bytes) -> str:
    """A DER OID body as a dotted string."""
    vals = [buf[0] // 40, buf[0] % 40]
    acc = 0
    for c in buf[1:]:
        acc = (acc << 7) | (c & 0x7F)
        if not c & 0x80:
            vals.append(acc)
            acc = 0
    return ".".join(str(v) for v in vals)


def _tbs_fields(der: bytes) -> tuple[bytes, list[tuple[int, int, int]]]:
    """The TBSCertificate's top-level fields, with the version offset applied.

    Returns the fields from `serialNumber` onward, so index 0 is
    serialNumber, 1 signature, 2 issuer, 3 validity, 4 subject, 5 SPKI.
    """
    _, vo, ln = _tlv(der, 0)
    _, tvo, tln = next(iter(_children(der, vo, vo + ln)))
    fields = list(_children(der, tvo, tvo + tln))
    # version is [0] EXPLICIT and optional; drop it when present.
    return der, fields[1:] if fields[0][0] == 0xA0 else fields


def dn_facts(der: bytes) -> tuple[str, str]:
    """(`;`-joined ASN.1 string types, `yes`/`no` non-ASCII) over subject+issuer.

    Measured across both names, because a certificate whose own subject is
    ASCII may still carry Han in the issuer it names.
    """
    buf, f = _tbs_fields(der)
    types: set[str] = set()
    non_ascii = False
    for _, nvo, nln in (f[2], f[4]):
        for _, rvo, rln in _children(buf, nvo, nvo + nln):  # RelativeDistinguishedName
            for _, avo, aln in _children(buf, rvo, rvo + rln):  # AttributeTypeAndValue
                kids = list(_children(buf, avo, avo + aln))
                if len(kids) < 2:
                    continue
                vt, vvo, vln = kids[1]
                types.add(_STRING_TAGS.get(vt, f"tag-0x{vt:02x}"))
                if any(b > 0x7F for b in buf[vvo : vvo + vln]):
                    non_ascii = True
    return ";".join(sorted(types)), "yes" if non_ascii else "no"


def alg_oids(der: bytes) -> tuple[str, str, str]:
    """(signature OID, SPKI algorithm OID, curve OID) as dotted strings.

    Read from the DER rather than from OpenSSL's names because the arc is
    the fact of interest: an SM2 key is id-ecPublicKey with a curve OID on
    1.2.156.10197, and reading OpenSSL's `ASN1 OID: SM2` back into an OID
    would depend on its name table.
    """
    buf, f = _tbs_fields(der)

    def first_oid(field: tuple[int, int, int]) -> str:
        _, o, ln = field
        for tag, vo, vln in _children(buf, o, o + ln):
            if tag == 0x06:
                return _oid(buf[vo : vo + vln])
        return ""

    sig = first_oid(f[1])
    _, so, sln = f[5]
    algid = next(iter(_children(buf, so, so + sln)))
    _, ao, aln = algid
    oids = [_oid(buf[vo : vo + ln]) for tag, vo, ln in _children(buf, ao, ao + aln) if tag == 0x06]
    return sig, (oids[0] if oids else ""), (oids[1] if len(oids) > 1 else "")


def text(der: bytes) -> str:
    return openssl(["x509", "-inform", "DER", "-noout", "-text"], der).decode("utf-8", "replace")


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


def depths(certs: list[dict]) -> None:
    """Set each certificate's `depth` from issuer/subject linkage.

    0 for a self-signed certificate, otherwise one more than its issuer's.
    Certificates whose issuer is not in the corpus keep depth 0; for these
    publishers that does not arise, every issuer DN being present.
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


def discover_cfca() -> list[str]:
    """The chain archives CFCA links from its front page."""
    page = fetch(CFCA_INDEX).decode("utf-8", "replace")
    urls = []
    for href in re.findall(r'href="([^"]+\.zip)"', page):
        full = urllib.parse.urljoin(CFCA_INDEX, href)
        decoded = urllib.parse.unquote(full)
        if any(w in decoded for w in CFCA_WANTED):
            urls.append(decoded)
    return sorted(set(urls))


def discover_simple(index: str, pattern: re.Pattern) -> list[str]:
    page = fetch(index).decode("utf-8", "replace")
    return sorted({urllib.parse.urljoin(index, h) for h in pattern.findall(page)})


def collect() -> list[dict]:
    sources = {
        "cfca": discover_cfca(),
        "gdca": discover_simple(GDCA_INDEX, GDCA_LEAF),
        "sheca": discover_simple(SHECA_INDEX, SHECA_LEAF),
    }
    for name, urls in sources.items():
        if len(urls) < MIN_LEAVES[name]:
            raise SystemExit(
                f"error: {name}: its index page yielded {len(urls)} files, "
                f"fewer than the {MIN_LEAVES[name]} expected.\n"
                "       That is a redesigned or broken index, not a CA rotation.\n"
                "       Refusing to write a short corpus. Nothing was changed."
            )

    found: dict[str, dict] = {}
    for publisher, urls in sources.items():
        for url in urls:
            blob = fetch(url)
            ders = []
            if blob[:2] == b"PK":
                try:
                    zf = zipfile.ZipFile(io.BytesIO(blob))
                except zipfile.BadZipFile as e:
                    raise SystemExit(f"error: {url} is not a readable zip archive: {e}")
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    ders.extend(ders_from_file(zf.read(info)))
            else:
                ders = ders_from_file(blob)
            for der in ders:
                digest = hashlib.sha256(der).hexdigest()
                if digest in found:
                    continue
                t = text(der)
                not_before, not_after = validity_unix(der)
                sigalg = re.search(r"Signature Algorithm:\s*(\S+)", t)
                sig_oid, pk_oid, curve_oid = alg_oids(der)
                dn_types, dn_non_ascii = dn_facts(der)
                found[digest] = {
                    "der": der,
                    "sha256": digest,
                    "subject": field(der, "-subject"),
                    "issuer": field(der, "-issuer"),
                    "mappings": has_policy_mappings(t),
                    "policies": policy_oids_from_der(der),
                    "not_before": not_before,
                    "not_after": not_after,
                    "sigalg": sigalg.group(1) if sigalg else "",
                    "publisher": publisher,
                    "sigalg_oid": sig_oid,
                    "pubkey_alg_oid": pk_oid,
                    "curve_oid": curve_oid,
                    "dn_string_types": dn_types,
                    "dn_non_ascii": dn_non_ascii,
                }
    certs = list(found.values())
    if not certs:
        raise SystemExit("error: no certificates were collected. Nothing was changed.")
    depths(certs)
    certs.sort(key=lambda c: (c["depth"], c["sha256"]))
    return certs


def to_pem(der: bytes) -> str:
    b = base64.b64encode(der).decode()
    body = "\n".join(b[i : i + 64] for i in range(0, len(b), 64))
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----"


#: Appended after the shared COLUMNS. `publisher` says which of the three
#: CAs published the row. The algorithm OIDs are dotted rather than named
#: because the 1.2.156.10197 arc is the reason this store exists, and an
#: SM2 key is only identifiable from `curve_oid` -- `pubkey_alg_oid` reads
#: id-ecPublicKey for SM2 and conventional EC alike. The DN columns record
#: what `openssl x509 -text` discards.
EXTRA_COLUMNS = [
    "publisher",
    "sigalg_oid",
    "pubkey_alg_oid",
    "curve_oid",
    "dn_string_types",
    "dn_non_ascii",
]


def render(certs: list[dict]) -> tuple[str, str]:
    pem = "\n".join(to_pem(c["der"]) for c in certs) + "\n"
    lines = ["\t".join(COLUMNS + EXTRA_COLUMNS)]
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
                    c["publisher"],
                    c["sigalg_oid"],
                    c["pubkey_alg_oid"],
                    c["curve_oid"],
                    c["dn_string_types"],
                    c["dn_non_ascii"],
                ]
            )
        )
    return pem, "\n".join(lines) + "\n"


def render_fetch_status() -> str:
    lines = ["\t".join(["url", "status", "bytes"])]
    for url, status, size in FETCH_LOG:
        lines.append(f"{url}\t{status}\t{size}")
    return "\n".join(lines) + "\n"


SM2_SIGALG_OID = "1.2.156.10197.1.501"
SM2_CURVE_OID = "1.2.156.10197.1.301"


def summarise(certs: list[dict]) -> list[str]:
    by_depth: dict[int, int] = {}
    for c in certs:
        by_depth[c["depth"]] = by_depth.get(c["depth"], 0) + 1
    sm2 = sum(1 for c in certs if c["sigalg_oid"] == SM2_SIGALG_OID)
    curve = sum(1 for c in certs if c["curve_oid"] == SM2_CURVE_OID)
    han = sum(1 for c in certs if c["dn_non_ascii"] == "yes")
    pubs: dict[str, int] = {}
    for c in certs:
        pubs[c["publisher"]] = pubs.get(c["publisher"], 0) + 1
    return [
        "  " + ", ".join(f"depth {d}: {n}" for d, n in sorted(by_depth.items())),
        "  " + ", ".join(f"{p}: {n}" for p, n in sorted(pubs.items())),
        f"  {sm2} signed SM2-with-SM3 ({SM2_SIGALG_OID}), "
        f"{len(certs) - sm2} RSA/ECDSA",
        f"  {curve} carry an SM2 public key (curve {SM2_CURVE_OID})",
        f"  {han} carry a non-ASCII distinguished name",
    ]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="compare against the committed fixtures")
    args = ap.parse_args()

    certs = collect()
    pem, tsv = render(certs)
    # fetch-status.tsv is written either way and compared neither way; see
    # the module docstring on why it is outside the comparison.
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
                "Chinese CA data has drifted from the committed fixtures:",
                file=sys.stderr,
            )
            for d in drifted:
                print(f"  {d}", file=sys.stderr)
            print(
                f"\nRe-run this script without --check, read the {STORE}-cas.tsv diff,\n"
                "and commit it. A CA rotation is a reviewed change, not a failure.\n"
                "Read a shrinking corpus carefully: three independent publishers\n"
                "are involved and one of them being mid-redesign looks the same\n"
                "in the diff as a retired CA.",
                file=sys.stderr,
            )
            return EXIT_DRIFT
        print(f"Chinese CA data matches the committed fixtures ({len(certs)} CA certificates)")
        for line in summarise(certs):
            print(line)
        return EXIT_OK

    for name, data in files.items():
        (HERE / name).write_bytes(data)
    (HERE / "fetch-status.tsv").write_text(render_fetch_status(), encoding="utf-8")
    print(f"wrote {len(certs)} CA certificates from {len(FETCH_LOG)} URLs")
    for line in summarise(certs):
        print(line)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
