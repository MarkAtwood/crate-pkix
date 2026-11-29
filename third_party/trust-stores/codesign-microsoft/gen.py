#!/usr/bin/env python3
"""Vendor the code-signing half of the Microsoft Trusted Root Program.

WHO PUBLISHES THIS

Microsoft runs the Trusted Root Program whose membership Windows uses to
validate every signature it checks: TLS, S/MIME, EFS, document signing
and -- the reason this store exists -- Authenticode. Membership is a
merit determination against Microsoft's published programme
requirements and an audit, and Windows does not carry the list in the
operating-system image. It downloads it, which is what makes the
programme's own statement of trust retrievable rather than inferred.

PUBLICATION POINT

Windows' automatic-root-update client fetches a signed Certificate
Trust List from

  http://ctldl.windowsupdate.com/msdownload/update/v3/static/trustedr/en/authroot.stl

and then fetches each member certificate it does not already hold from
the same directory, named by the uppercase hex of its SHA-1 thumbprint:

  .../trustedr/en/<THUMBPRINT>.crt

Both were confirmed live and unauthenticated over plain HTTP. At the
time of writing the STL answered 200 with content-type
`application/vnd.ms-pki.stl` and 201808 bytes, and every one of the 306
per-certificate fetches answered 200 with content-type
`application/x-x509-ca-cert` and a DER certificate body. The
per-certificate URL shape is not taken on trust: this script derives
each thumbprint from the signed CTL and then checks that what came back
hashes to it, so a wrong or substituted download fails rather than
quietly entering the corpus.

Nothing here is served over HTTPS. That is Microsoft's choice and it
does not matter, because the CTL carries its own CMS signature and
every certificate under it is bound to a thumbprint inside that
signature. See INTEGRITY.

WHY A CTL IS NOT A CERTIFICATE BUNDLE

A Certificate Trust List holds no certificates. Each of its entries is
a `TrustedSubject`: a SHA-1 thumbprint plus a bag of Microsoft
attributes, and the attributes are the interesting part, because that is
where the programme says what a root is trusted *for*. So assembling a
PEM bundle takes two stages -- read the list, then fetch what it names
-- and the store's defining data is metadata that lives nowhere in the
certificates themselves.

THE CONTAINER, AND WHY OpenSSL CANNOT OPEN IT

An `.stl` is a PKCS#7 SignedData whose `eContentType` is
1.3.6.1.4.1.311.10.1 (szOID_CTL) and whose `eContent` is a bare
`CertificateTrustList` SEQUENCE rather than an OCTET STRING. RFC 5652
defines `eContent` as `[0] EXPLICIT OCTET STRING OPTIONAL`, so OpenSSL
rejects the file outright:

  $ openssl cms -inform DER -in authroot.stl -cmsout
  Error reading SMIME Content Info
  ...asn1_check_tlen:wrong tag:...Field=eContent,
  Type=CMS_EncapsulatedContentInfo

That is measured, not predicted. Every `openssl cms`, `openssl pkcs7`
and `openssl smime` path therefore fails on this input, and this script
walks the DER TLVs by hand. The hand-walking is confined to
`tlv`/`children`/`oid` below and to the field selection in `parse_ctl`
and `signed_data`; nothing else in the file knows about ASN.1.

The CTL's own shape, as it actually arrives:

  CertificateTrustList ::= SEQUENCE {
    subjectUsage     SEQUENCE OF OBJECT IDENTIFIER,
    listIdentifier   INTEGER,          -- not the OCTET STRING some
                                       -- descriptions give
    thisUpdate       UTCTime,
    subjectAlgorithm AlgorithmIdentifier,   -- sha1, for the thumbprints
    trustedSubjects  SEQUENCE OF TrustedSubject,
    ctlExtensions    [0] EXPLICIT Extensions }

  TrustedSubject ::= SEQUENCE {
    subjectIdentifier OCTET STRING,   -- the SHA-1 thumbprint
    subjectAttributes SET OF Attribute }

`trustedSubjects` is selected as the largest SEQUENCE among the CTL's
fields rather than by position, so a publisher that starts emitting an
optional field this script does not model does not silently shift the
selection onto the wrong one.

THE ATTRIBUTES, WHICH ARE THE POINT

Each attribute's OID is `1.3.6.1.4.1.311.10.11.<n>`, where `<n>` is a
Windows `CERT_*_PROP_ID`. Counted over all 545 entries in the list as
fetched:

  prop  29  545  subject-name MD5 hash
  prop  20  545  key identifier
  prop  98  545  SHA-256 hash of the certificate
  prop  11  545  friendly name, UTF-16LE
  prop   9  539  CERT_ENHKEY_USAGE_PROP_ID -- the EKU designation
  prop 126  302  CERT_NOT_BEFORE_FILETIME_PROP_ID
  prop 104  207  CERT_DISALLOWED_FILETIME_PROP_ID
  prop 127  166  CERT_NOT_BEFORE_ENHKEY_USAGE_PROP_ID
  prop  83  159  CERT_ROOT_PROGRAM_CERT_POLICIES_PROP_ID
  prop 122   27  CERT_DISALLOWED_ENHKEY_USAGE_PROP_ID
  prop 105    8  CERT_ROOT_PROGRAM_CHAIN_POLICIES_PROP_ID

Property 9 holds a DER `SEQUENCE OF OID`: the key purposes Windows will
accept from this root. Across the whole list those OIDs are

  1.3.6.1.5.5.7.3.2  446  id-kp-clientAuth
  1.3.6.1.5.5.7.3.1  400  id-kp-serverAuth
  1.3.6.1.5.5.7.3.4  395  id-kp-emailProtection
  1.3.6.1.5.5.7.3.8  322  id-kp-timeStamping
  1.3.6.1.5.5.7.3.3  300  id-kp-codeSigning
  1.3.6.1.4.1.311.10.3.4 134  Microsoft EFS
  1.3.6.1.4.1.311.10.3.12 126 Microsoft document signing
  1.3.6.1.5.5.7.3.7   95  id-kp-ipsecTunnel
  1.3.6.1.5.5.7.3.6   91  id-kp-ipsecEndSystem
  1.3.6.1.5.5.7.3.9   67  id-kp-OCSPSigning
  1.3.6.1.5.5.8.2.2   22  iKEIntermediate
  1.3.6.1.5.5.7.3.5    4  id-kp-ipsecUser

WHAT IS COLLECTED

Every entry the programme designates for code signing, which is

  - the 300 entries whose property 9 lists 1.3.6.1.5.5.7.3.3, plus
  - the 6 entries that carry no property 9 at all, which in Windows'
    model means no EKU restriction -- all purposes, code signing
    included. All six are Microsoft's own roots: Microsoft Root
    Authority, Microsoft Root Certificate Authority, Microsoft Root
    Certificate Authority 2010, Microsoft Root Certificate Authority
    2011, Microsoft ECC Product Root Certificate Authority 2018 and
    Microsoft ECC TS Root Certificate Authority 2018.

306 certificates. The TSV distinguishes the two cases: `ctl_ekus` holds
the designated OIDs, or `*` when the property is absent, so "trusted
for everything" is never confused with "trusted for nothing".

Four further properties ride along as trailing TSV columns, because they
are the programme narrowing its own designation and there is no RFC 5280
equivalent of any of them -- a relying party constraining a CA out of
band, the same kind of fact `adobe-aatl` records in its header about
Adobe's `<PolicyRestrictions>`:

  ctl_disallowed_ekus  property 122: purposes withdrawn from this root.
                       18 of the 306 carry it. Where it is present,
                       property 104 is the time the withdrawal takes
                       effect; where it is absent and 104 is present,
                       104 withdraws the root entirely.
  ctl_disallowed_after property 104 as Unix seconds. 168 of the 306.
  ctl_notbefore_ekus   property 127: purposes accepted only on
                       certificates issued before `ctl_notbefore`.
                       126 of the 306, and for 126 of those the list
                       includes code signing itself.
  ctl_notbefore        property 126 as Unix seconds. 228 of the 306.

FILETIME is 100-nanosecond ticks since 1601-01-01; both columns are
converted to Unix seconds so a test can compare them against
`not_before` and `not_after` without a second time base.

Two sentinels, because three states have to be told apart. A blank cell
means the property is absent. The literal `empty` means the property is
present with a zero-length value, designating no time at all -- which
Microsoft does emit: 6 of the 306 carry both 104 and 126 with exactly
one of the pair zero-length (thawte and VeriSign have an empty 104
beside a populated 126; the four Certplus and OpenTrust roots have an
empty 126 beside a populated 104). So the property is being written as
a placeholder when only its partner applies, and a parser that read a
zero-length FILETIME as the value 0 would date the withdrawal to
1601-01-01 and distrust the root outright.

Properties 83 and 105 -- the programme's own certificate-policy and
chain-policy OID lists -- are read and counted but not recorded. The
uniform TSV has no column for a relying party's policy allowlist, and
inventing two more trailing columns for a fact no test here consumes
would be clutter. Re-read the CTL if they ever matter.

WHAT IS NOT HERE

  - The 239 entries the programme designates for other purposes only.
    This is the code-signing store; `authroot.stl` is the whole root
    programme and a TLS corpus is not what is missing from this
    workspace.
  - Microsoft's own issuing CAs: the code-signing, driver-signing and
    third-party component PCAs beneath the roots above. Microsoft
    publishes no list of them. They are retrievable one at a time from
    the AIA of a certificate that happens to chain through them, and
    reaching them from here would mean guessing file names in
    www.microsoft.com/pkiops/certs, which is not a publication point
    this store is willing to invent.

    This is where 1.3.6.1.4.1.311.10.3.6 (NT5 crypto),
    1.3.6.1.4.1.311.10.3.13 (lifetime signing) and
    1.3.6.1.4.1.311.10.3.21 (Windows kernel driver) are usually said to
    live -- and none of those three occurs anywhere in this corpus, in
    any certificate or in any CTL property. That absence is measured.
    Where they do occur is not: no certificate asserting them was
    fetched while this store was built, so treat their attribution to
    Microsoft's issuing CAs as received knowledge rather than as
    something this header establishes.

    `uefi-secureboot` next door does reach Microsoft's PKI repository,
    but it gets there by following AIA out of certificates Microsoft
    publishes as a set, which is a provenance this store has no
    equivalent of.
  - The CTL's own signing chain: Microsoft Certificate List CA 2024 and
    Microsoft Certificate Trust List Publisher. Both are verified on
    every run (see INTEGRITY) and neither is vendored. The publisher
    certificate is `CA:FALSE`, so it is not a CA at all; and it carries
    a one-year validity window -- the one in use at the time of writing
    runs 2026-09-24 to 2027-09-22 -- so vendoring it would make
    `--check` fail on each reissue for a reason that is not a CA
    rotation. The Certificate List CA is the more tempting of the two,
    since it is a real CA asserting id-kp-codeSigning alongside
    1.3.6.1.4.1.311.10.3.1, .9 and .19; it is still left out, because
    it is a signer of the container and not a member of the list the
    container carries.

INTEGRITY

The CTL is verified before any certificate is fetched, with the
publisher's own signature, anchored outside the file:

  1. Microsoft Root Certificate Authority 2010 is fetched by thumbprint
     and required to hash to PINNED_SIGNING_ROOT_SHA256. Only that
     certificate anchors the check; the two certificates travelling
     inside the STL are supplied as untrusted intermediates, so a
     substituted container cannot vouch for itself.
  2. The signer chain is verified against that anchor with
     `openssl verify`.
  3. The `messageDigest` signed attribute (1.2.840.113549.1.9.4) is
     required to equal the SHA-256 of the eContent. Note *which* bytes:
     the digest covers the CTL SEQUENCE's value octets, not its
     tag and length. Measured both ways --

       full TLV     9eac3e61f2b63afa7fb023961c51b2531e3d80f4c83783cf...
       value octets 1633cc5018d619e309fb0c5bfec221f9c3f350b4d6319d7b...

     -- and the attribute holds the second. That is RFC 5652 §5.4's
     rule for an OCTET STRING eContent ("the message digest is computed
     on the value of the eContent") carried over to a SEQUENCE
     eContent, and it is the only reading under which the signature
     verifies.
  4. The `contentType` signed attribute is required to be
     1.3.6.1.4.1.311.10.1, so a signature over some other Microsoft
     payload cannot be replayed onto a CTL.
  5. The signature over the DER re-encoding of `signedAttrs` as a
     SET OF -- the CMS rule, since the field travels tagged `[0]` --
     is verified with `openssl dgst -verify`.

Then each certificate is fetched and required to satisfy both hashes
the signed list gives for it: SHA-1 equal to the thumbprint it was
named by, and SHA-256 equal to property 98. All 306 did.

Exit statuses, as in `eca/gen.py`:

  0  the committed fixtures match the publisher
  1  ordinary drift -- a root was added, rotated, removed or
     redesignated
  2  integrity failure -- the pinned root changed, the CMS signature
     did not verify, a signed attribute was wrong, or a fetched
     certificate did not match its thumbprint
  3  the CTL is authentic but its signing certificate is outside its
     validity window

3 is separate from 2 because the publisher certificate is reissued
every year and a lapse between issue and publication says nothing about
whether the bytes are intact.

DEPTH

Every certificate here is self-signed -- checked, all 306 -- so the
`depth` column is 0 throughout. A root programme's membership is
anchors, unlike the AATL, which admits intermediates.

WHY THIS STORE IS WORTH VENDORING

  - It is the code-signing trust decision of the platform that checks
    more code signatures than any other, taken from the programme's own
    signed statement rather than from a scrape of somebody's
    description of it.
  - The designation is out of band. 301 of the 306 certificates carry
    no extendedKeyUsage extension at all. The other 5 do -- EE
    Certification Centre, USERTRUST, UCA Root, UCA Global Root and the
    Swedish Social Insurance Agency's root -- and all 5 of those
    include id-kp-codeSigning, so where a certificate says anything it
    happens to agree with the CTL -- but it is not what Windows reads.
    The corpus is therefore a worked example of a relying party
    deciding key purpose by a side channel the certificate knows
    nothing about: the shape RFC 5280's EKU text does not describe, and
    one an implementation that reads trust purposes only out of
    certificates cannot represent at all.
  - The partial-distrust metadata has no analogue anywhere else in this
    directory: 168 roots with a disallowed-after time, 18 with specific
    purposes withdrawn, 228 with a not-before cutoff. Together they are
    a real trust store in mid-retirement, which no snapshot of
    certificates alone can show.
  - It is old. The programme still designates for code signing two
    roots signed with md2WithRSAEncryption and five signed with
    md5WithRSAEncryption, and one of the MD2 ones does not expire until
    2028. A corpus of live, published CA certificates that reaches back
    to MD2 is not easy to come by.

PROFILE NONCONFORMANCE TO EXPECT

Measured over the 306, at a pinned clock of 2026-11-28:

  - Signature algorithms: sha1WithRSAEncryption 142,
    sha256WithRSAEncryption 94, ecdsa-with-SHA384 30,
    sha384WithRSAEncryption 16, sha512WithRSAEncryption 11,
    ecdsa-with-SHA256 6, md5WithRSAEncryption 5, md2WithRSAEncryption 2.
  - 149 of the 306 are signed with SHA-1, MD5 or MD2, and 83 of those
    149 are still inside their validity window at that clock -- among
    them one of the two MD2 certificates, `VeriSign, Inc.` Class 3
    Public Primary Certification Authority, whose notAfter is
    2028-08-01. All five MD5 ones are out of window; the other MD2 one
    expired in 2004 and the programme still carries it.
  - 230 of the 306 are in window at that clock, so a quarter of the
    corpus is expired-but-published, which is the partition a test
    with a pinned clock exists to make.
  - 7 certificates carry no basicConstraints extension at all, so
    nothing in them says they are CAs. RFC 5280 §4.2.1.9 requires it in
    a CA certificate and requires it critical. The seven are five
    VeriSign roots, one GTE CyberTrust root, and Microsoft Root
    Authority itself, whose subject DN begins
    `OU = Copyright (c) 1997 Microsoft Corp.` -- so the programme's
    operator ships one of them.
  - 22 carry basicConstraints non-critical.
  - 18 carry no keyUsage extension, so nothing in them says they may
    sign certificates.
  - pathLenConstraint appears on roots, which is unusual in a root
    store, and reaches 12 (four AC Camerfirma roots).
  - Subject DN attribute string types: PrintableString 937, UTF8String
    218, IA5String 20, TeletexString 1. The IA5Strings are all in
    `emailAddress` (15) and `DC` (5), where IA5String is what RFC 5280
    §A.1 specifies. The single TeletexString is an `OU` in an
    Entrust.net root, where RFC 5280 §4.1.2.4 says a conforming CA MUST
    use PrintableString or UTF8String, so it is a genuine deviation and
    the only non-ASCII-capable DirectoryString encoding in the corpus.
    Every DN in the store is nonetheless pure ASCII -- checked, all 306
    subjects and all 306 issuers -- so this corpus does not exercise
    non-ASCII DN handling.

A VENDORED CORPUS OF REAL CERTIFICATES EXPIRES

Every certificate here has a real validity window and the programme
keeps members well past it, because Windows has to keep validating
signatures made while a root was current. A test that validated against
the system clock would therefore pass or fail on a date nobody chose.
So the TSV carries `not_before` and `not_after` as Unix seconds and a
test pins its own clock and partitions the corpus by what is in window
at that clock. It also carries `sigalg`, so a certificate signed with an
algorithm this workspace does not implement is distinguished from one
that fails to verify.

DETERMINISM

Output is sorted by SHA-256 fingerprint, never by the order the CTL
lists entries in, so an unchanged programme produces a byte-identical
file and `--check` can treat any difference as real drift. Nothing
derived from the container reaches the committed files: not the CTL's
`thisUpdate`, not its `listIdentifier`, not the signing chain, none of
which is stable across publications even when membership is.

USAGE

  gen.py            fetch, verify and rewrite the fixtures
  gen.py --check    fetch, verify and compare against the committed
                    fixtures, exiting non-zero on any difference

`--check` exists so the drift job and the generator cannot disagree
about where the data comes from. Microsoft admitting, retiring or
redesignating a root is not a repository bug, so drift is a reviewed
diff rather than a failure to paper over: re-run without --check, read
what moved, commit.

Standard library plus the `openssl` CLI only.
"""

import argparse
import base64
import calendar
import datetime
import hashlib
import pathlib
import re
import struct
import subprocess
import sys
import tempfile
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
STORE = "codesign-microsoft"

BASE = "http://ctldl.windowsupdate.com/msdownload/update/v3/static/trustedr/en"
STL_URL = f"{BASE}/authroot.stl"

# Microsoft Root Certificate Authority 2010, the anchor of the credential that
# signs the CTL. Pinned so the signature check does not rest on the two
# certificates travelling inside the container it is checking. Its SHA-1
# thumbprint, which is also its name at the publication point, is
# 3B1EFD3A66EA28B16697394703A72CA340A05BD5; the CTL's own property 98 for that
# entry gives the SHA-256 below, and the two agree on every run.
# If this constant stops matching, Microsoft's CTL signing root has changed.
PINNED_SIGNING_ROOT = "3B1EFD3A66EA28B16697394703A72CA340A05BD5"
PINNED_SIGNING_ROOT_SHA256 = "df545bf919a2439c36983b54cdfc903dfa4f37d3996d8d84b4c31eec6f3c163e"

# szOID_CTL: the eContentType an .stl carries.
OID_CTL = "1.3.6.1.4.1.311.10.1"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"

# id-kp-codeSigning. An entry is in this store when property 9 lists it, or
# when property 9 is absent entirely -- see WHAT IS COLLECTED.
OID_CODE_SIGNING = "1.3.6.1.5.5.7.3.3"

# CERT_*_PROP_ID values, as the last arc of 1.3.6.1.4.1.311.10.11.<n>.
PROP_ENHKEY_USAGE = "9"
PROP_FRIENDLY_NAME = "11"
PROP_SHA256 = "98"
PROP_DISALLOWED_FILETIME = "104"
PROP_CHAIN_POLICIES = "105"
PROP_DISALLOWED_EKU = "122"
PROP_NOT_BEFORE_FILETIME = "126"
PROP_NOT_BEFORE_EKU = "127"

#: What `ctl_ekus` holds when the entry carries no property 9: Windows applies
#: no EKU restriction at all. Distinct from the empty string, which would be
#: indistinguishable from "designated for nothing".
NO_EKU_RESTRICTION = "*"

#: What `ctl_disallowed_after` and `ctl_notbefore` hold when the property is
#: present but carries a zero-length value instead of a FILETIME. Distinct
#: from the empty string, which means the property is absent.
EMPTY_FILETIME = "empty"

AGENT = "pkix-fixture-fetch"
# A corpus that silently shrinks because one request failed would make
# --check report drift that is not drift. Retry before giving up.
ATTEMPTS = 3
BACKOFF_SECONDS = 2.0

# FILETIME is 100ns ticks since 1601-01-01; this is that epoch's offset.
FILETIME_EPOCH_OFFSET = 11644473600

EXIT_OK, EXIT_DRIFT, EXIT_INTEGRITY, EXIT_SIGNER_VALIDITY = 0, 1, 2, 3


class Integrity(Exception):
    """The CTL's own signature or a certificate's thumbprint did not check out."""


class SignerValidity(Exception):
    """The CTL is authentic but its signing certificate is out of window."""


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": AGENT})
    for attempt in range(1, ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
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


def openssl(args: list[str], data: bytes | None = None) -> bytes:
    r = subprocess.run(["openssl", *args], input=data, capture_output=True)
    if r.returncode != 0:
        raise RuntimeError(f"openssl {' '.join(args)}: {r.stderr.decode()[:200]}")
    return r.stdout


# --- DER, walked by hand, because no OpenSSL subcommand opens an .stl -------


def tlv(buf: bytes, i: int) -> tuple[int, int, int]:
    """One TLV at `i`: its tag, and the start and end of its value."""
    tag = buf[i]
    i += 1
    n = buf[i]
    i += 1
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(buf[i : i + k], "big")
        i += k
    return tag, i, i + n


def children(buf: bytes, start: int, end: int) -> list[tuple[int, int, int, int]]:
    """Every TLV in [start, end) as (header start, tag, value start, value end).

    The header start is kept because re-serialising a child -- a certificate
    out of the signer bag, say -- needs its tag and length, not just its value.
    """
    out = []
    i = start
    while i < end:
        tag, vs, ve = tlv(buf, i)
        out.append((i, tag, vs, ve))
        i = ve
    return out


def oid(buf: bytes, start: int, end: int) -> str:
    b = buf[start:end]
    parts = [str(b[0] // 40), str(b[0] % 40)]
    v = 0
    for byte in b[1:]:
        v = (v << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(v))
            v = 0
    return ".".join(parts)


def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def oid_sequence(blob: bytes) -> list[str]:
    """A DER `SEQUENCE OF OBJECT IDENTIFIER`, as properties 9, 122 and 127 hold."""
    _, s, e = tlv(blob, 0)
    return [oid(blob, vs, ve) for _, _, vs, ve in children(blob, s, e)]


def filetime_unix(blob: bytes) -> str:
    """A Windows FILETIME property value as Unix seconds, or `empty`.

    Six of the 306 entries carry one of the pair as a zero-length value: the
    property is present and designates no time at all. See WHAT IS COLLECTED.
    """
    if not blob:
        return EMPTY_FILETIME
    if len(blob) != 8:
        raise Integrity(f"a FILETIME property is {len(blob)} bytes, not 8 or 0")
    return str(struct.unpack("<Q", blob)[0] // 10**7 - FILETIME_EPOCH_OFFSET)


def signed_data(stl: bytes) -> dict:
    """The SignedData fields this script needs, out of the PKCS#7 ContentInfo."""
    _, s, e = tlv(stl, 0)
    ci = children(stl, s, e)
    if len(ci) != 2 or oid(stl, ci[0][2], ci[0][3]) != "1.2.840.113549.1.7.2":
        raise Integrity("the STL is not a PKCS#7 SignedData")
    sd = children(stl, ci[1][2], ci[1][3])[0]
    fields = children(stl, sd[2], sd[3])
    # version, digestAlgorithms, encapContentInfo, [0] certificates, signerInfos
    eci = children(stl, fields[2][2], fields[2][3])
    if oid(stl, eci[0][2], eci[0][3]) != OID_CTL:
        raise Integrity(
            f"the STL's eContentType is {oid(stl, eci[0][2], eci[0][3])}, not {OID_CTL}"
        )
    # eContent is a bare SEQUENCE inside the [0], not an OCTET STRING: the
    # inner TLV's header start and value bounds are both wanted, because the
    # signature covers the value octets alone. See INTEGRITY.
    inner = children(stl, eci[1][2], eci[1][3])[0]
    bags = [f for f in fields if f[1] == 0xA0]
    sets = [f for f in fields if f[1] == 0x31]
    if not bags or len(sets) < 2:
        raise Integrity("the STL's SignedData has no certificate bag or no signerInfos")
    signer_certs = [stl[hs:ve] for hs, _, _, ve in children(stl, bags[0][2], bags[0][3])]
    signers = children(stl, sets[-1][2], sets[-1][3])
    if len(signers) != 1:
        raise Integrity(f"the STL carries {len(signers)} signerInfos, expected 1")
    si = children(stl, signers[0][2], signers[0][3])
    attrs_field = [f for f in si if f[1] == 0xA0]
    sig_field = [f for f in si if f[1] == 0x04]
    if not attrs_field or not sig_field:
        raise Integrity("the STL's signerInfo has no signedAttrs or no signature")
    _, _, avs, ave = attrs_field[0]
    attrs = {}
    for _, _, vs, ve in children(stl, avs, ave):
        kids = children(stl, vs, ve)
        # The attribute's single value, its own tag and length stripped: a
        # contentType is then the OID's content octets and a messageDigest the
        # hash itself, which is what both checks in `verify_ctl` compare.
        values = children(stl, kids[1][2], kids[1][3])
        attrs[oid(stl, kids[0][2], kids[0][3])] = (values[0][2], values[0][3])
    return {
        "ctl_header_start": inner[0],
        "ctl_value": stl[inner[2] : inner[3]],
        "signer_certs": signer_certs,
        # signedAttrs travels tagged [0]; CMS signs its DER re-encoding as a
        # SET OF, which is the tag swapped and the length recomputed.
        "signed_attrs_der": b"\x31" + der_len(ave - avs) + stl[avs:ave],
        "signed_attrs": {k: stl[v[0] : v[1]] for k, v in attrs.items()},
        "raw": stl,
        "signature": stl[sig_field[0][2] : sig_field[0][3]],
    }


def parse_ctl(sd: dict) -> list[dict]:
    """The CTL's trustedSubjects: a thumbprint and a property bag each."""
    blob = sd["raw"]
    _, s, e = tlv(blob, sd["ctl_header_start"])
    fields = children(blob, s, e)
    seqs = [f for f in fields if f[1] == 0x30]
    if not seqs:
        raise Integrity("the CTL carries no SEQUENCE fields")
    # trustedSubjects by size, not by position: see THE CONTAINER.
    subjects_field = max(seqs, key=lambda f: f[3] - f[2])
    entries = []
    for _, _, vs, ve in children(blob, subjects_field[2], subjects_field[3]):
        fs = children(blob, vs, ve)
        props: dict[str, bytes] = {}
        if len(fs) > 1:
            for _, _, avs, ave in children(blob, fs[1][2], fs[1][3]):
                kids = children(blob, avs, ave)
                value = children(blob, kids[1][2], kids[1][3])[0]
                prop = oid(blob, kids[0][2], kids[0][3]).rsplit(".", 1)[-1]
                props[prop] = blob[value[2] : value[3]]
        entries.append({"thumbprint": blob[fs[0][2] : fs[0][3]].hex().upper(), "props": props})
    if not entries:
        raise Integrity("the CTL lists no trusted subjects")
    return entries


def verify_ctl(sd: dict, anchor_der: bytes) -> None:
    """Check the CTL's CMS signature against the pinned anchor.

    Raises Integrity, or SignerValidity when the payload is authentic but the
    signing certificate is out of window.
    """
    got = hashlib.sha256(anchor_der).hexdigest()
    if got != PINNED_SIGNING_ROOT_SHA256:
        subject = openssl(["x509", "-inform", "DER", "-noout", "-subject"], anchor_der)
        raise Integrity(
            "the CTL's pinned signing root is not what was fetched.\n"
            f"    pinned:  {PINNED_SIGNING_ROOT_SHA256}\n"
            f"    fetched: {got}  ({subject.decode().strip()})\n"
            "    This is a changed signing key or a substituted download, not a\n"
            "    root rotation. Confirm the new root before updating\n"
            "    PINNED_SIGNING_ROOT_SHA256."
        )

    attrs = sd["signed_attrs"]
    if OID_CONTENT_TYPE not in attrs or OID_MESSAGE_DIGEST not in attrs:
        raise Integrity("the CTL's signedAttrs lack contentType or messageDigest")
    content_type = oid(attrs[OID_CONTENT_TYPE], 0, len(attrs[OID_CONTENT_TYPE]))
    if content_type != OID_CTL:
        raise Integrity(
            f"the signed contentType is {content_type}, not {OID_CTL}: this signature\n"
            "    is over some other Microsoft payload, not over a trust list."
        )
    want = attrs[OID_MESSAGE_DIGEST].hex()
    # The digest covers the eContent SEQUENCE's value octets, not its TLV.
    have = hashlib.sha256(sd["ctl_value"]).hexdigest()
    if want != have:
        raise Integrity(
            "the signed messageDigest does not cover the trust list:\n"
            f"    signed:   {want}\n"
            f"    computed: {have}"
        )

    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        (td / "anchor.pem").write_bytes(openssl(["x509", "-inform", "DER"], anchor_der))
        pems = [openssl(["x509", "-inform", "DER"], c) for c in sd["signer_certs"]]
        # The signer is the certificate the signature actually verifies with;
        # the rest of the bag is chain material.
        (td / "untrusted.pem").write_bytes(b"".join(pems))
        (td / "attrs.der").write_bytes(sd["signed_attrs_der"])
        (td / "sig.bin").write_bytes(sd["signature"])

        signer = None
        for der, pem in zip(sd["signer_certs"], pems):
            (td / "cand.pem").write_bytes(pem)
            pub = openssl(["x509", "-in", str(td / "cand.pem"), "-noout", "-pubkey"])
            (td / "cand.pub").write_bytes(pub)
            r = subprocess.run(
                [
                    "openssl", "dgst", "-sha256",
                    "-verify", str(td / "cand.pub"),
                    "-signature", str(td / "sig.bin"),
                    str(td / "attrs.der"),
                ],
                capture_output=True,
            )
            if r.returncode == 0:
                signer = (der, pem)
                break
        if signer is None:
            raise Integrity(
                "no certificate in the STL verifies its signature over signedAttrs"
            )

        (td / "signer.pem").write_bytes(signer[1])
        cmd = [
            "openssl", "verify",
            "-CAfile", str(td / "anchor.pem"),
            "-untrusted", str(td / "untrusted.pem"),
            str(td / "signer.pem"),
        ]
        r = subprocess.run(cmd, capture_output=True)
        if r.returncode != 0:
            lax = subprocess.run([*cmd[:1], "verify", "-no_check_time", *cmd[2:]],
                                 capture_output=True)
            if lax.returncode == 0:
                raise SignerValidity(
                    "the trust list is authentic, but its signing certificate is\n"
                    "    outside its validity window:\n"
                    f"    {r.stdout.decode()[:300].strip()} {r.stderr.decode()[:200].strip()}"
                )
            raise Integrity(
                "the CTL's signer does not chain to the pinned Microsoft root:\n"
                f"    {r.stdout.decode()[:300].strip()} {r.stderr.decode()[:200].strip()}"
            )


def designated_for_code_signing(entries: list[dict]) -> list[dict]:
    out = []
    for e in entries:
        raw = e["props"].get(PROP_ENHKEY_USAGE)
        ekus = oid_sequence(raw) if raw is not None else None
        if ekus is None or OID_CODE_SIGNING in ekus:
            e["ctl_ekus"] = NO_EKU_RESTRICTION if ekus is None else ";".join(sorted(ekus))
            out.append(e)
    return out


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


def fetch_member(entry: dict) -> bytes:
    """One certificate, checked against both hashes the signed CTL gives it."""
    thumb = entry["thumbprint"]
    der = fetch(f"{BASE}/{thumb}.crt")
    if der[:1] != b"\x30":
        raise Integrity(f"{thumb}.crt did not answer a DER certificate")
    sha1 = hashlib.sha1(der).hexdigest().upper()
    if sha1 != thumb:
        raise Integrity(
            f"{thumb}.crt hashes to {sha1}: the download does not match the\n"
            "    thumbprint the signed trust list named it by."
        )
    want = entry["props"].get(PROP_SHA256)
    if want is not None and hashlib.sha256(der).hexdigest() != want.hex():
        raise Integrity(
            f"{thumb}.crt does not match the SHA-256 the signed trust list\n"
            f"    records for it (property 98): {want.hex()}"
        )
    return der


def collect() -> list[dict]:
    stl = fetch(STL_URL)
    sd = signed_data(stl)
    anchor = fetch(f"{BASE}/{PINNED_SIGNING_ROOT}.crt")
    verify_ctl(sd, anchor)

    entries = designated_for_code_signing(parse_ctl(sd))
    certs = []
    for entry in entries:
        der = fetch_member(entry)
        t = text(der)
        not_before, not_after = validity_unix(der)
        sigalg = re.search(r"Signature Algorithm:\s*(\S+)", t)
        props = entry["props"]
        disallowed = props.get(PROP_DISALLOWED_EKU)
        notbefore_eku = props.get(PROP_NOT_BEFORE_EKU)
        certs.append(
            {
                "der": der,
                "sha256": hashlib.sha256(der).hexdigest(),
                "subject": field(der, "-subject"),
                "issuer": field(der, "-issuer"),
                "mappings": has_policy_mappings(t),
                "policies": policy_oids_from_der(der),
                "not_before": not_before,
                "not_after": not_after,
                "sigalg": sigalg.group(1) if sigalg else "",
                "ctl_ekus": entry["ctl_ekus"],
                "ctl_disallowed_ekus": ";".join(sorted(oid_sequence(disallowed)))
                if disallowed is not None
                else "",
                "ctl_disallowed_after": filetime_unix(props[PROP_DISALLOWED_FILETIME])
                if PROP_DISALLOWED_FILETIME in props
                else "",
                "ctl_notbefore_ekus": ";".join(sorted(oid_sequence(notbefore_eku)))
                if notbefore_eku is not None
                else "",
                "ctl_notbefore": filetime_unix(props[PROP_NOT_BEFORE_FILETIME])
                if PROP_NOT_BEFORE_FILETIME in props
                else "",
            }
        )
    certs.sort(key=lambda c: c["sha256"])
    return certs


def to_pem(der: bytes) -> str:
    b = base64.b64encode(der).decode()
    body = "\n".join(b[i : i + 64] for i in range(0, len(b), 64))
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----"


#: This store's own trailing columns, after the shared ones. See WHAT IS
#: COLLECTED for what each holds and why the certificates cannot carry it.
EXTRA_COLUMNS = [
    "ctl_ekus",
    "ctl_disallowed_ekus",
    "ctl_disallowed_after",
    "ctl_notbefore_ekus",
    "ctl_notbefore",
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
                    # Every member of a root programme is an anchor; checked
                    # below, and a subordinate would be a finding, not a row.
                    "0",
                    str(c["not_before"]),
                    str(c["not_after"]),
                    c["sigalg"],
                    c["mappings"],
                    c["policies"],
                    c["subject"],
                    c["issuer"],
                    c["ctl_ekus"],
                    c["ctl_disallowed_ekus"],
                    c["ctl_disallowed_after"],
                    c["ctl_notbefore_ekus"],
                    c["ctl_notbefore"],
                ]
            )
        )
    return pem, "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="compare against the committed fixtures")
    args = ap.parse_args()

    try:
        certs = collect()
    except Integrity as e:
        print(f"INTEGRITY FAILURE: {e}", file=sys.stderr)
        return EXIT_INTEGRITY
    except SignerValidity as e:
        print(f"SIGNER VALIDITY: {e}", file=sys.stderr)
        return EXIT_SIGNER_VALIDITY

    not_self_signed = [c for c in certs if c["subject"] != c["issuer"]]
    if not_self_signed:
        print(
            f"note: {len(not_self_signed)} of {len(certs)} members are not self-signed;\n"
            "      the depth column assumes a root programme carries only anchors.",
            file=sys.stderr,
        )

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
                "the Microsoft Trusted Root Program's code-signing designations have "
                "drifted from the committed fixtures:",
                file=sys.stderr,
            )
            for d in drifted:
                print(f"  {d}", file=sys.stderr)
            print(
                f"\nRe-run this script without --check, read the {STORE}-cas.tsv diff,\n"
                "and commit it. A root rotation or a changed designation is a reviewed\n"
                "change, not a failure to paper over. The trust list's signature\n"
                "verified and every certificate matched its thumbprint, so the data\n"
                "is authentic.",
                file=sys.stderr,
            )
            return EXIT_DRIFT
        print(
            f"the Microsoft code-signing designations match the committed fixtures "
            f"({len(certs)} root certificates)"
        )
        return EXIT_OK

    for name, data in files.items():
        (HERE / name).write_bytes(data)
    unrestricted = sum(1 for c in certs if c["ctl_ekus"] == NO_EKU_RESTRICTION)
    print(f"verified and wrote {len(certs)} code-signing root certificates")
    print(f"  {unrestricted} carry no EKU designation at all (all purposes)")
    print(f"  {sum(1 for c in certs if c['ctl_disallowed_after'])} have a disallowed-after time")
    print(f"  {sum(1 for c in certs if c['ctl_disallowed_ekus'])} have purposes withdrawn")
    print(f"  {sum(1 for c in certs if c['ctl_notbefore'])} have a not-before cutoff")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
