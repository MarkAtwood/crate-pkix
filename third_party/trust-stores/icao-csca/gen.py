#!/usr/bin/env python3
"""Vendor the ICAO CSCA certificates as a passport-PKI corpus.

WHO PUBLISHES THIS, AND WHY NOT ICAO ITSELF

These are Country Signing Certification Authority certificates: the roots
of the ePassport PKI. Each state issues one (or several, over time) and
uses it to certify the Document Signer certificates that sign the data
on its passport chips. ICAO Doc 9303 Part 12 defines the profile. A
border control system that wants to verify any passport but its own has
to obtain other states' CSCA certificates, which is what a CSCA Master
List is for: a CMS SignedData object whose content is
`CscaMasterList ::= SEQUENCE { version INTEGER, certList SET OF Certificate }`,
eContentType `2.23.136.1.1.2` (id-icao-cscaMasterList).

ICAO operates the Public Key Directory and publishes its own Master List.
This script does not fetch it, because ICAO's download is gated:

  * https://pkddownload1.icao.int/ answers 200 with a page titled
    "Accept Terms and Conditions".
  * The ICAO Master List page
    (https://www.icao.int/icao-pkd/icao-master-list) states "Download of
    the ICAO Master List and ICAO Health Master List is subject to the
    following terms and conditions. Please indicate your agreement in
    order to proceed with the download(s)."
  * The full PKD contents are "available for download by ICAO PKD
    participants", that is, behind membership.

A click-through agreement is a contract offer, not a property right, and
this project's position (see ../README.md) is about property rights. The
two are different problems: we do not concede that a web-page notice
restricts functional data, and we also do not accept agreements in order
to obtain data and then disregard them. Taking the file without agreeing
would be circumvention; taking it by agreeing would bind this repository
to terms nobody here has read in full. So neither.

There is no need to. Germany's Bundesamt fuer Sicherheit in der
Informationstechnik publishes the German CSCA Master List -- the same
class of object, assembled by a national CSCA from the certificates it
has obtained bilaterally and through the PKD -- openly, with no agreement
to accept, and with conditions of use that are stated and permissive:

  "Eine kommerzielle Nutzung der deutschen CSCA Masterliste darf
   erfolgen, sofern folgende Vorgaben beachtet werden:
     Mit der deutschen CSCA Masterliste darf nicht geworben werden.
     Die Nutzung der deutschen CSCA Masterliste darf nicht den Anschein
     einer Kooperation mit dem BSI erwecken."

  BSI's own English rendering: "Commercial use may be permitted provided
  that the following requirements are met: The German CSCA Master List
  must not be used for advertising. Use of the German CSCA Master List
  must not give the appearance of cooperation with the BSI."

Both conditions are met here and are easy to keep met: this is a test
corpus in a source repository, it is not advertising, and nothing in this
workspace claims any relationship with the BSI. For the avoidance of
doubt: the BSI has no involvement in this project and has not reviewed,
endorsed or cooperated with it.

The German list is also the larger of the two. ICAO's own page cited 450
certificates as of July 2024; the German list fetched here holds 609.

  https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/ElekAusweise/CSCA/GermanMasterList.html

WHAT IS COLLECTED

The ZIP holds exactly one file, a `.ml` whose name carries the build
timestamp (`DE_ML_2026-10-01-11-50-52.ml` when first vendored). The name
is therefore not stable across refreshes and nothing here keys on it; the
single-member assumption is asserted rather than assumed.

The `.ml` is CMS SignedData, signed with ecdsa-with-SHA512. Its eContent
is unwrapped with `openssl cms -verify -noverify`: the signature is not
checked against a trust anchor because this script has none to check it
against -- the German CSCA's own certificate would have to come from the
same publisher, which would make the check circular. What the fetch
protects is transport only (HTTPS to bsi.bund.de). That is stated plainly
rather than dressed up; a reader who needs the list's authenticity should
verify BSI's signature against the German CSCA certificate obtained
independently.

The eContent is then walked by hand -- SEQUENCE, version INTEGER, SET OF
Certificate -- because no stdlib parser will do it and the structure is
two levels deep. Each member is sliced out as raw DER, exactly as the
publisher encoded it, never re-encoded.

ROOTS AND LINK CERTIFICATES, AND WHY `subject == issuer` IS A TRAP HERE

This corpus breaks the test every other store in this directory can rely
on. A CSCA rolls its key by issuing a *link certificate*: the old CSCA
key signs a certificate for the new CSCA key, and because it is the same
authority, THE SUBJECT AND ISSUER DISTINGUISHED NAMES ARE IDENTICAL. So
`subject == issuer` is true for link certificates that are not
self-signed, and a depth computation written as a DN comparison -- which
is what the other generators here do, correctly, for their own data --
would classify every link certificate as a root.

The `kind` column therefore comes from an actual self-signature check
(`openssl verify -check_ss_sig -no_check_time`), not from a DN
comparison. `-no_check_time` is not optional: whether a certificate is
self-signed is a property of its bytes, and without it an expired
self-signed root verifies as nothing and is filed as a link certificate.
Three of the roots here were misclassified that way before the flag was
added, and the error would also have made the corpus change meaning as
certificates expired -- firing the monthly drift job with no publisher
change behind it.

As first vendored: 609 certificates, 528 of which share their subject and
issuer DN, of which only 385 actually self-verify. So 143 certificates
look like roots to a DN comparison and are link certificates, and a
further 81 differ in DN. A generator written the way the rest of this
directory is written would have reported 528 roots.

This is also why the corpus is worth having beyond its breadth. A
rollover pair sharing one DN with two different keys is exactly the shape
`pkix-path/tests/anchor_validity.rs` builds synthetically to prove that
an expired anchor does not shadow a live one sharing its name. Here it
is, at scale, in production, issued by sovereign states.

WHY THIS STORE IS WORTH VENDORING

  * Breadth no other store here approaches: 99 distinct country codes in
    one file, against 43 territories for eu-eidas. A DN-handling defect
    that only shows up in one state's encoding choices is reachable here.
  * `C = UN`. The United Nations CSCA is a member, four generations of
    it. "UN" is not an ISO 3166-1 alpha-2 code assigned to a country; it
    is exceptionally reserved. Code that validates a country attribute
    against a list of nations will reject a legitimate certificate, and
    the UN CSCA is the certificate that proves the case is real rather
     than theoretical.
  * The Doc 9303 profile is not the web PKI's. 495 of the 609
    certificates carry `privateKeyUsagePeriod` (2.5.29.16) -- a standard
    RFC 5280 extension that essentially nothing in the web PKI uses, so
    a validator meets it here or nowhere -- and 72 carry ICAO's private
    `nameChange` extension (2.23.136.1.1.6.1).

    `documentTypeList` (2.23.136.1.1.6.2) does NOT appear: zero of 609.
    It is a Document Signer extension, and a master list holds CSCA
    certificates only. This is recorded because the first draft of this
    header claimed it was here, on the strength of reading Doc 9303
    rather than the corpus.
  * 133 of the 609 are signed with `rsassaPss`. RSASSA-PSS carries its
    hash, mask-generation function and salt length as AlgorithmIdentifier
    parameters rather than fixing them in the OID, which is the part
    implementations get wrong; 133 real national roots exercise it.
  * Validity periods are long by passport necessity: a CSCA must outlive
    every passport it certified, so 10-to-20-year windows are normal and
    some certificates are signed with algorithms that were current when
    they were issued and are not now.

PROFILE NONCONFORMANCE TO EXPECT

ICAO says so itself, on the Master List page: "The Master List may
contain certificates that are not conformant with existing technical
standards." That is an unusually candid thing for a publisher to print,
and it is the reason to vendor this rather than a curated store. The
defects below are facts about sovereign passport PKIs, not criticism of
them.

AS FIRST VENDORED -- MEASURED, NOT ASSUMED

  609 certificates, no duplicates in the publisher's list
  385 roots (self-signature verifies), 224 link certificates
  121 distinct country codes in the `C` attribute
  177 of 609 assert `certificatePolicies`

  Signature algorithms:
    266 sha256WithRSAEncryption      64 ecdsa-with-SHA384
    133 rsassaPss                    50 ecdsa-with-SHA256
     37 ecdsa-with-SHA512            23 sha1WithRSAEncryption
     19 sha512WithRSAEncryption      13 ecdsa-with-SHA1
      4 sha384WithRSAEncryption

  36 certificates are SHA-1 signed and 34 OF THOSE 36 ARE STILL INSIDE
  THEIR VALIDITY WINDOW. These are live national passport roots, not
  archived ones.

  ASN.1 string types appearing anywhere in the certificate:
    PrintableString in all 609, UTF8String in 495, IA5String in 20.

  `C = UN`, the United Nations CSCA: 2 roots and 2 link certificates, a
  2017 generation and a 2022 generation with link certificates joining
  them. A complete, real CSCA key rollover.

  The anchor profile in this workspace refuses 11 of the 609, and TEN OF
  THE ELEVEN ARE LINK CERTIFICATES rather than roots:

    6 NotCa                       LU x2, TR x2, PT, CM
    3 BasicConstraintsNotCritical HU, CN, CI
    1 BasicConstraintsMissing     BE
    1 MalformedExtension          UA (a root)

  The six NotCa are the finding worth reading. Each asserts
  `basicConstraints` critical `cA=FALSE` AND `keyUsage` critical
  `Certificate Sign, CRL Sign` -- in the same certificate, both
  critical. It says it is not a CA and that its key signs certificates
  and CRLs. Portugal's and Cameroon's are even named for the job
  ("ECN Crosslink 007 - 008", "Cameroon CSCA Crosslink 001 002").

  A link certificate exists to carry trust across a CSCA key rollover,
  which means being used as an issuer. Issued with an end-entity
  profile it cannot do that, for any validator that enforces §4.2.1.9 --
  so these states have published rollover certificates that a
  conformant implementation must refuse to roll over with. Four
  countries, independently, so it is a profile misreading rather than
  one vendor's bug.

  The one refused root, Ukraine's CSCA, is a different and narrower
  defect. Its five extensions are all structurally sound and OpenSSL
  prints `CA:TRUE, pathlen:0` without complaint. Its `basicConstraints`
  value is `30 06 01 01 01 02 01 00`: the cA BOOLEAN's content octet is
  `0x01`. X.690 §11.1 requires a DER BOOLEAN TRUE to have every bit set,
  that is `0xFF`; `0x01` is valid BER and invalid DER. A strict DER
  parser therefore cannot read the extension, cannot learn whether the
  certificate claims to be a CA, and refuses it rather than guessing --
  which is the fail-closed behaviour working as intended.

  Across all twelve vendored stores, 1,923 certificates encode an
  explicit cA BOOLEAN and exactly 3 encode it as BER `0x01`:
  `eu-eidas[1]`, `eu-eidas[233]` and `icao-csca[248]`. Those three are
  precisely the corpus's three `MalformedExtension` refusals, so that
  defect has one root cause and it is this one.

  The other 598 here meet the profile. Notably `privateKeyUsagePeriod`,
  on 495 of them, never causes a refusal: it is non-critical throughout,
  so the §6.1.4 unrecognised-critical-extension rule is never reached
  by it.

DEPTH

  depth 0  self-signature verifies: a CSCA root
  depth 1  does not: a CSCA link certificate, or a certificate whose
           issuer is not itself in the list

Computed per certificate, independent of every other certificate, so a
refresh cannot shift one certificate's depth by changing another's.

COLUMN FORMATS ARE THE SIBLINGS'

not_before and not_after are Unix seconds, as in every other store
here. They were OpenSSL date strings when this store was first
vendored, which was simply a mistake on my part: the other generators
each say that a reader addresses these columns by name across stores
and that what they hold has to mean the same thing in every one, and
this store broke that in the one place it mattered most -- the corpus
with the widest span of dates, which is exactly what a clock-pinned
test wants to partition.

DETERMINISM

Output is sorted by SHA-256 over the DER. The publisher's `SET OF`
ordering is not relied on: DER requires a SET OF to be sorted by encoding
and real master lists are not always, so sorting here makes `--check`
report content changes rather than reordering. The consequence is that
the index column carries no publisher meaning, which is why `sha256` is
the identifier used everywhere else.

USAGE

  ./gen.py            fetch and regenerate the two data files
  ./gen.py --check    compare the committed files against a fresh fetch;
                      exit 1 on difference, 2 on a fetch or parse failure
"""

import argparse
import calendar
import datetime
import hashlib
import io
import pathlib
import subprocess
import sys
import tempfile
import time
import zipfile

# Shared with the other stores under this directory: a reader addresses
# these columns by name across stores, so what is derived from OpenSSL's
# text output has to mean the same thing in every one of them. Isolated
# mode drops this script's own directory from sys.path, hence the parent.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from tsvcommon import COLUMNS, has_policy_mappings, policy_oids_from_der

HERE = pathlib.Path(__file__).resolve().parent
STORE = "icao-csca"

# BSI's publication point. The `v=` query parameter is BSI's own cache
# buster and changes when they republish; it is kept because the URL
# without it has not been observed to work, and a refresh that 404s is a
# better failure than one that silently serves something stale.
ML_URL = (
    "https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/ElekAusweise/"
    "CSCA/GermanMasterList.zip?__blob=publicationFile&v=112"
)

# id-icao-cscaMasterList. Asserted against the container so that a
# publisher who changed what they ship fails here rather than producing a
# corpus of something else.
ML_ECONTENT_TYPE = "2.23.136.1.1.2"

AGENT = "pkix-fixture-fetch"

# A corpus that silently shrinks because one request failed is the worst
# outcome for a store like this, and it has happened in this directory
# before: a single dropped request among 113 shrank eu-eidas, and the
# drift check reported it as the publisher changing. One URL here, so the
# exposure is all-or-nothing rather than partial, but the retry is kept
# for the same reason.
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


def master_list_from_zip(blob: bytes) -> bytes:
    """The single `.ml` member of BSI's ZIP."""
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        names = [n for n in z.namelist() if n.lower().endswith(".ml")]
        if len(names) != 1:
            sys.exit(f"expected exactly one .ml in the archive, got {names}")
        return z.read(names[0])


def tlv(b: bytes, i: int) -> tuple[int, int, int]:
    """One DER tag-length-value header: `(tag, body_offset, length)`."""
    tag = b[i]
    i += 1
    n = b[i]
    i += 1
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(b[i : i + k], "big")
        i += k
    return tag, i, n


def certificates_from_master_list(ml: bytes) -> list[bytes]:
    """The DER certificates inside a CscaMasterList, in publisher order.

    The CMS wrapper is unwrapped by OpenSSL; the `CscaMasterList` inside
    it is walked here, because it is not a structure any stdlib module
    knows and OpenSSL will not descend into an unrecognised eContentType.
    """
    with tempfile.TemporaryDirectory() as tmp:
        d = pathlib.Path(tmp)
        (d / "ml.der").write_bytes(ml)

        info = subprocess.run(
            ["openssl", "cms", "-inform", "DER", "-in", str(d / "ml.der"),
             "-noout", "-cmsout", "-print"],
            capture_output=True, text=True,
        )
        if info.returncode != 0:
            sys.exit(f"the fetched file is not CMS: {info.stderr.strip()}")
        if ML_ECONTENT_TYPE not in info.stdout:
            sys.exit(
                f"eContentType is not {ML_ECONTENT_TYPE} "
                "(id-icao-cscaMasterList); the publisher is shipping "
                "something other than a CSCA master list"
            )

        # -noverify: there is no anchor to check BSI's signature against
        # that would not have come from BSI in the same fetch. See the
        # module docstring; transport is what HTTPS protects here.
        out = subprocess.run(
            ["openssl", "cms", "-verify", "-noverify", "-inform", "DER",
             "-in", str(d / "ml.der"), "-out", str(d / "content.der")],
            capture_output=True, text=True,
        )
        if out.returncode != 0:
            sys.exit(f"could not unwrap the CMS content: {out.stderr.strip()}")
        content = (d / "content.der").read_bytes()

    tag, i, _ = tlv(content, 0)
    if tag != 0x30:
        sys.exit("CscaMasterList is not a SEQUENCE")
    tag, body, length = tlv(content, i)
    if tag != 0x02:
        sys.exit("CscaMasterList does not begin with a version INTEGER")
    i = body + length
    tag, i, setlen = tlv(content, i)
    if tag != 0x31:
        sys.exit("CscaMasterList certList is not a SET OF")

    end = i + setlen
    certs: list[bytes] = []
    while i < end:
        start = i
        tag, body, length = tlv(content, i)
        if tag != 0x30:
            sys.exit(f"certList member {len(certs)} is not a SEQUENCE")
        i = body + length
        certs.append(content[start:i])
    return certs


def to_pem(der: bytes) -> str:
    import base64

    b = base64.b64encode(der).decode()
    body = "\n".join(b[i : i + 64] for i in range(0, len(b), 64))
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----"


def x509_text(pem: str) -> str:
    """`openssl x509 -text`, decoded leniently.

    Bytes rather than text mode: DN attributes are emitted as they were
    encoded, so a Latin-1 or TeletexString DN is not valid UTF-8 and a
    text-mode pipe raises. Only ASCII is read back out of this output.
    """
    proc = subprocess.run(
        ["openssl", "x509", "-noout", "-text"],
        input=pem.encode(), capture_output=True,
    )
    if proc.returncode != 0:
        return ""
    return proc.stdout.decode("utf-8", "replace")


def field(pem: str, *args: str) -> str:
    proc = subprocess.run(
        ["openssl", "x509", "-noout", *args],
        input=pem.encode(), capture_output=True,
    )
    if proc.returncode != 0:
        return ""
    line = proc.stdout.decode("utf-8", "replace").strip()
    return line.split("=", 1)[1].strip() if "=" in line else line


def is_self_signed(pem: str) -> bool:
    """Whether the certificate's signature verifies against its own key.

    Not a DN comparison. A CSCA link certificate shares its subject and
    issuer DN with the root whose key signed it, so the DN test that is
    right for every other store in this directory is wrong here.
    """
    with tempfile.TemporaryDirectory() as tmp:
        p = pathlib.Path(tmp) / "c.pem"
        p.write_text(pem)
        proc = subprocess.run(
            ["openssl", "verify", "-no-CApath", "-no-CAfile",
             # Whether a certificate is self-signed is a property of its
             # bytes, not of the clock. Without this, `openssl verify`
             # rejects an expired self-signed root and it is recorded as
             # a link certificate -- which was wrong for three of the
             # roots here when this was first written, and which would
             # have made the corpus change meaning as certificates
             # expired, firing the drift job with no publisher change
             # behind it.
             "-no_check_time",
             "-check_ss_sig", "-CAfile", str(p), str(p)],
            capture_output=True,
        )
        return proc.returncode == 0


def key_params(text: str) -> str:
    """`explicit`, `named` or `rsa`, for the TSV's `key_params` column.

    The one column here that records a *profile layering* rather than a
    property, so it is worth saying what it is for -- and worth not
    overstating, which the first draft of this docstring did.

    Almost every EC certificate in this store carries explicit domain
    parameters: 172 of 176, with 4 named curves. That is required of
    them, which makes the 4 the anomaly rather than the 172 -- they are
    the certificates whose issuer did not follow the profile it was
    issued under, and they are identifiable here by fingerprint for
    exactly that reason. ICAO Doc 9303 Part 12 section 4.1.6.3: "The
    elliptic curve domain parameters used to generate the ECDSA key pair
    MUST be described explicitly in the parameters of the public key,
    i.e. parameters MUST be of type ECParameters (no named curves, no
    implicit parameters) and MUST include the optional co-factor."

    OpenSSL refuses to verify such a certificate at all, with "error 94
    ... Certificate public key has explicit ECC parameters", and RFC 5480
    section 2.1.1 says `specifiedCurve` "MUST NOT be used". So it is
    tempting to record 176 violations of a MUST NOT. That would be true
    as stated and wrong in substance.

    The two specifications are layered, not opposed, and each knows
    where the other sits:

      * RFC 5480 section 5 says it "contains a conformant subset of the
        ASN.1 module defined in [X9.62]", and that "if an implementation
        needs to use these options, then use the [X9.62] ASN.1 module".
        Its ASN.1 comment scopes the prohibition out loud: "implicitCurve
        and specifiedCurve MUST NOT be used *in PKIX*".
      * Doc 9303 Part 12 section 4.1.6.3 cites X9.62 as its normative
        base -- "SHALL use [X9.62] or [ISO/IEC 15946]" -- and requires
        the option RFC 5480's subset leaves out.
      * RFC 3279, which RFC 5480 updates, permitted all three forms in
        2002. The narrowing came in 2009, after this PKI was specified.

    So these certificates are conformant to the module they cite, and
    outside the subset PKIX profiles. Nothing here is broken. What is
    true, and worth measuring rather than arguing, is that a verifier
    applying RFC 5480's subset cannot validate 172 of the 609 roots
    here, 28 percent of them -- which is a question about whose profile is being
    enforced, not a defect in the certificates. See non-negotiable #5 on
    the three policy classes and their different owners.

    AND THE COLUMN INVERTS THE FINDING, which is why it is worth a
    column rather than a sentence in this header. The four named-curve
    certificates are the non-conformant ones -- Doc 9303 says named
    curves MUST NOT be used, and these four use them. They are three
    Algerian (`C = DZ, O = Gov, OU = MICL, CN = CSCA-ALGERIA`: two roots
    and a link certificate) and one Israeli (`CN = EPPCSCA, C = IL,
    O = State of Israel, OU = PIBA` link certificate).

    So a verifier enforcing RFC 5480's subset against this corpus would
    accept exactly the four certificates that break their own profile
    and reject the 172 that honour it. That is not a hypothetical about
    profile layering; it is what `openssl verify` does to this file
    today, and it is the single best argument in this directory for
    keeping the question "whose profile?" separate from the question
    "is this certificate well-formed?".

    Per-certificate rather than counted, because that inversion is only
    actionable with fingerprints: `vendored_stores.rs` pins every
    certificate the profile refuses, and these four are the ones whose
    refusal would mean something different from the other 172's.

    Detected by the absence of openssl's `ASN1 OID:` line, which it
    prints only for a named curve. Explicit parameters print `Field
    Type`, `Prime`, `A`, `B`, `Generator`, `Order` and `Cofactor`
    instead.
    """
    if "rsaEncryption" in text:
        return "rsa"
    if "id-ecPublicKey" not in text and "ecPublicKey" not in text:
        return "other"
    return "named" if "ASN1 OID:" in text else "explicit"


def country_of(subject: str) -> str:
    for part in subject.split(","):
        k, _, v = part.partition("=")
        if k.strip().upper() == "C":
            return v.strip()
    return ""


def build() -> tuple[str, str]:
    """`(pem_text, tsv_text)` for the current publication."""
    certs = certificates_from_master_list(master_list_from_zip(fetch(ML_URL)))

    # Deduplicate on the DER. A master list is assembled from bilateral
    # exchange and the PKD, so the same certificate can arrive twice; the
    # count is reported either way so a refresh that changed the
    # duplication is visible rather than absorbed.
    seen: dict[bytes, None] = {}
    for der in certs:
        seen.setdefault(der, None)
    unique = sorted(seen, key=lambda d: hashlib.sha256(d).hexdigest())
    if len(unique) != len(certs):
        print(
            f"note: {len(certs) - len(unique)} duplicate certificate(s) in "
            f"the publisher's list, collapsed",
            file=sys.stderr,
        )

    pem_blocks: list[str] = []
    rows: list[str] = []
    header = COLUMNS + ["country", "kind", "key_params"]
    rows.append("\t".join(header))

    for index, der in enumerate(unique):
        pem = to_pem(der)
        text = x509_text(pem)
        if not text:
            sys.exit(
                f"certificate {index} "
                f"({hashlib.sha256(der).hexdigest()[:16]}) could not be "
                "parsed by openssl; investigate rather than dropping it"
            )
        subject = field(pem, "-subject")
        root = is_self_signed(pem)
        rows.append(
            "\t".join(
                [
                    str(index),
                    hashlib.sha256(der).hexdigest(),
                    "0" if root else "1",
                    str(unix_secs(field(pem, "-startdate"))),
                    str(unix_secs(field(pem, "-enddate"))),
                    sigalg(text),
                    has_policy_mappings(text),
                    policy_oids_from_der(der),
                    subject,
                    field(pem, "-issuer"),
                    country_of(subject),
                    "root" if root else "link",
                    key_params(text),
                ]
            )
        )
        pem_blocks.append(pem)

    return "\n".join(pem_blocks) + "\n", "\n".join(rows) + "\n"


def unix_secs(openssl_date: str) -> int:
    """`Dec 31 23:59:59 2049 GMT` to seconds since the Unix epoch.

    Every other store under this directory records not_before and
    not_after as Unix seconds, and the generators say that a column
    addressed by name has to mean the same thing in every store. This
    one shipped OpenSSL's own date strings in those columns, which broke
    that for the one store with the widest date range in the set -- so a
    test partitioning the corpus by a pinned clock, which is what
    `in-cca` documents the integer form for, could not include it.
    """
    dt = datetime.datetime.strptime(openssl_date, "%b %d %H:%M:%S %Y %Z")
    return calendar.timegm(dt.timetuple())


def sigalg(text: str) -> str:
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("Signature Algorithm:"):
            return line.split(":", 1)[1].strip()
    return ""


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--check",
        action="store_true",
        help="compare the committed files against a fresh fetch",
    )
    args = ap.parse_args()

    pem_path = HERE / f"{STORE}-cas.pem"
    tsv_path = HERE / f"{STORE}-cas.tsv"
    pem, tsv = build()

    if args.check:
        drift = []
        for path, fresh in ((pem_path, pem), (tsv_path, tsv)):
            if not path.exists():
                drift.append(f"{path.name}: not committed")
            elif path.read_text() != fresh:
                old = path.read_text()
                drift.append(
                    f"{path.name}: committed {old.count(chr(10))} lines, "
                    f"fetched {fresh.count(chr(10))} lines"
                )
        if drift:
            print(f"{STORE} has drifted:", file=sys.stderr)
            for d in drift:
                print(f"  {d}", file=sys.stderr)
            print(
                "\nBefore refreshing, decide whether a state rotated its "
                "CSCA or whether the fetch came back short. A CSCA roll "
                "adds a link certificate and a root; a short fetch just "
                "loses certificates.",
                file=sys.stderr,
            )
            sys.exit(1)
        print(f"{STORE}: no drift ({pem.count('BEGIN CERTIFICATE')} certificates)")
        return

    pem_path.write_text(pem)
    tsv_path.write_text(tsv)
    n = pem.count("BEGIN CERTIFICATE")
    # By column name, not by position. This counted `line.endswith("\troot")`
    # until `key_params` was appended after `kind`, at which point it
    # reported 0 roots while the data stayed correct -- a summary that
    # lied about a file it had just written.
    lines = tsv.splitlines()
    kind_at = lines[0].split("\t").index("kind")
    roots = sum(1 for line in lines[1:] if line.split("\t")[kind_at] == "root")
    print(f"{pem_path.name}  {n} certificates ({roots} roots, {n - roots} link)")
    print(f"{tsv_path.name}  {len(tsv.splitlines()) - 1} rows")


if __name__ == "__main__":
    main()
