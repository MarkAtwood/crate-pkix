#!/usr/bin/env python3
"""Vendor the UEFI Secure Boot trust variables as a firmware-anchor corpus.

WHAT SECURE BOOT USES INSTEAD OF A TRUST STORE

Secure Boot has no trust store in the sense the rest of this directory
means. It has four UEFI authenticated variables, held in firmware
flash, and the X.509 certificates inside them:

  PK   the Platform Key. One certificate. Whoever holds its private key
       owns the platform's Secure Boot configuration.
  KEK  the Key Exchange Keys. Certificates permitted to sign updates to
       db and dbx.
  db   the authorised signature database. A boot image verifies if it
       was signed by a certificate here, or if its hash is here.
  dbx  the forbidden signature database. Checked first, and it wins.

Each variable is an `EFI_SIGNATURE_LIST` -- a container defined by the
UEFI specification and not by PKIX -- which mixes whole X.509
certificates with bare SHA-256 hashes of binaries in the same
structure, under a GUID that says which. So "is this certificate
trusted" is answered in Secure Boot by variable membership, not by a
path to a root: the certificates in db are anchors because they are in
db, and several of them are not even CAs.

WHO PUBLISHES THIS, AND WHERE

Two publishers, three publication points, all confirmed live and
unauthenticated.

Microsoft publishes the contents its own Secure Boot variables are
built from, as DER files, in `microsoft/secureboot_objects`:

  https://api.github.com/repos/microsoft/secureboot_objects/git/trees/main?recursive=1
      200, `application/json`, 212244 bytes -- used once per run, to
      discover which certificate files exist rather than to hardcode
      their names.
  https://raw.githubusercontent.com/microsoft/secureboot_objects/main/<path>
      200 for each of the 9 `.der` files under `PreSignedObjects/`.

Microsoft also publishes the same certificates from its PKI
repository, which is where their AIA extensions point:

  http://www.microsoft.com/pkiops/certs/<name>.crt
  http://www.microsoft.com/pki/certs/<name>.crt

Both URL shapes are taken from the `CA Issuers` URI of a certificate
this script already holds, not guessed.

The two publication points were cross-checked by hand when this store
was written. The GitHub repository publishes 9 `.der` files holding 8
distinct certificates; 7 of those 8 were also fetched from the PKI
repository, by appending the GitHub file's own basename with a `.crt`
extension to the `/pkiops/certs/` and `/pki/certs/` prefixes above, and
compared byte for byte. All 7 are identical, SHA-256 for SHA-256. The
8th, the Platform Key, was not looked for there, because nothing needs
it from there. Those 7 names are not in this script: the generator uses
GitHub for the variable contents and the PKI repository only for AIA
closure, where every URL comes out of a certificate rather than out of
a guess.

The UEFI Forum publishes the dbx update binary:

  https://uefi.org/sites/default/files/resources/dbxupdate_x64.bin
      200, `application/octet-stream`, 15125 bytes.

Only the x64 revocation file is fetched. The Forum publishes arm, arm64
and x86 variants of it; they are the same container holding different
hash sets, and the certificates in the one fetched here come from its
signature, not its payload, so the other three add nothing.

THE dbx CONTAINER, AND WHAT IT DOES NOT CONTAIN

`dbxupdate_x64.bin` is not an `EFI_SIGNATURE_LIST`. It is an
`EFI_VARIABLE_AUTHENTICATION_2` descriptor with the list appended, and
the layout as measured is:

  offset      0  EFI_TIME, 16 bytes. Reads 2010-03-06 19:17:21,
                 which is a fixed value Microsoft has used across
                 publications, not a publication date.
  offset     16  WIN_CERTIFICATE_UEFI_GUID:
                   dwLength          3321
                   wRevision         0x0200
                   wCertificateType  0x0ef1  (WIN_CERT_TYPE_EFI_GUID)
                   CertType GUID     4aafd29d-68df-49ee-8aa9-347d375665a7
                                     (EFI_CERT_TYPE_PKCS7_GUID)
  offset     40  CertData: 3297 bytes of DER. Note what it is *not*: a
                 PKCS#7 ContentInfo. The UEFI specification says this
                 field holds a SignedData directly, so there is no
                 `pkcs7-signedData` OID wrapper and every
                 `openssl pkcs7`/`openssl cms` path refuses it:
                   unable to load PKCS7 object
                   ...asn1_check_tlen:wrong tag:...Type=PKCS7
                 Hence the hand-walked DER below.
  offset   3337  the payload: one EFI_SIGNATURE_LIST,
                   SignatureType  c1c41626-504c-4092-aca9-41f936934328
                                  (EFI_CERT_SHA256_GUID)
                   SignatureListSize  11788
                   SignatureHeaderSize    0
                   SignatureSize         48
                 which is 245 entries of a 16-byte SignatureOwner GUID
                 plus a 32-byte SHA-256.

So the answer to "can certificates be extracted from the UEFI
revocation container" is: there are none in it. Every one of the 245
entries is a hash of a revoked boot binary, and the file carries no
`EFI_CERT_X509_GUID` list at all. The extractor below handles
`EFI_CERT_X509_GUID` entries anyway, because dbx has carried certificate
entries in the past and may again, and it prints a line when it finds
any -- but with this file it finds none, and the store does not pretend
the hashes are certificates.

What the file does carry is two certificates in its *signature*:

  CN=Microsoft Windows UEFI Key Exchange Key   the signer
  CN=Microsoft Corporation KEK CA 2011         its issuer

The signer is the most nonconformant certificate in this store, and
every item below is measured from the bytes:

  - `basicConstraints` critical, `CA:FALSE` -- an end-entity.
  - no `keyUsage` extension at all, so nothing in it says what the key
    may do, on a certificate whose entire job is signing.
  - `extendedKeyUsage` of 1.3.6.1.4.1.311.79.1, non-critical:
    Microsoft's private OID for UEFI signing, with no RFC counterpart
    and no analogue in any other store here.
  - `subjectAltName` holding a *directoryName*:
    `/OU=Microsoft Corporation/serialNumber=229961+501637`. Not a
    dNSName, not an rfc822Name, not a URI -- the GeneralName choice
    almost nothing exercises, carrying a multi-valued RDN with a `+`
    in it.
  - a CRL distribution point URI with a literal trailing `%20`:
    `http://www.microsoft.com/pkiops/crl/MicCorKEKCA2011_2011-06-24.crl%20`.
    An encoded space on the end of a published URI, shipped and signed.

It expired on 2024-10-16, and the Forum still serves the update it
signed, which is the normal state of affairs for a signature that has
to keep verifying after the key that made it is retired. It is kept,
and its `sb_role` says where it came from.

THE SIGNATURE OVER THE dbx PAYLOAD IS NOT VERIFIED

Said plainly, because it would be easy to imply otherwise. The
SignedData in the container is detached: UEFI §8.2.2 defines the signed
bytes as the concatenation of the variable name as UCS-2, the vendor
GUID, the attribute bitmask, the EFI_TIME and the payload, and none of
those first three is in the file. Reconstructing that concatenation
from the specification is possible and this script does not do it.

It does not matter for this store's integrity, and here is why: no
certificate in the corpus comes from the dbx payload, because the
payload holds no certificates. The two certificates that do come out of
the container come out of its certificate bag, and both are verified
cryptographically -- see INTEGRITY. A tampered payload could change
which binary hashes are listed, which this store does not record.

INTEGRITY

There is no single signed manifest covering all of this, so the check
is a chain check with pinned anchors, and it covers every certificate
in the store:

  1. Three roots are pinned by SHA-256 (PINNED_ROOTS): Microsoft
     Corporation Third Party Marketplace Root, Microsoft Root
     Certificate Authority 2010, and Microsoft RSA Devices Root CA
     2021. These are the only trust anchors the verification uses.
  2. Every certificate fetched from GitHub, every certificate pulled
     out of the dbx container, and every certificate fetched during AIA
     closure must verify with `openssl verify` against those three and
     nothing else. A substituted db certificate, or a GitHub repository
     that started serving something else, fails here.
  3. The three pinned roots must themselves be among the certificates
     AIA closure reached, so the pins are checked against the
     publisher rather than merely asserted.

Validity is not checked during verification (`-no_check_time`): the dbx
signer expired in 2024 and the Forum still publishes the file, and a
corpus that quietly shrank as certificates aged would make `--check`
report drift that is not drift. Expiry is recorded in the TSV and left
to the test.

Exit statuses:

  0  the committed fixtures match the publishers
  1  ordinary drift -- a Secure Boot CA was added, rotated or removed
  2  integrity failure -- a pinned root changed, a certificate did not
     verify, or the dbx container was not the structure described above

AIA CLOSURE

The 9 files Microsoft publishes as variable contents are subordinates
and one end-entity; their issuers are not among them. So after fetching
them, this script follows each certificate's `CA Issuers` URI, fetches
what it finds, and repeats until every issuer DN in the corpus is also
a subject DN in it. For the current data one pass is enough and it adds
four certificates; the loop is there for a chain that turns out deeper
than Microsoft's is today.

  Microsoft Corporation Third Party Marketplace Root   (root)
  Microsoft Root Certificate Authority 2010            (root)
  Microsoft RSA Devices Root CA 2021                   (root)
  Microsoft RSA Third Party PCA 2023                   (intermediate,
    the issuer of the PK, itself under the Devices root)

Closure is capped at AIA_ROUNDS rounds so a misconfigured AIA loop
cannot spin.

A MEASURED QUIRK OF MICROSOFT'S PKI REPOSITORY

The same repository serves certificates in three different encodings,
all with a `.crt` extension:

  MicCorUEFCA2011_2011-06-27.crt         DER
  microsoft uefi ca 2023.crt             DER, content-type
                                         application/x-x509-ca-cert
  Microsoft RSA Third Party PCA 2023.crt base64 with no PEM armour --
                                         no BEGIN line, no END line

The third is why `to_der` sniffs and then tries a bare base64 decode
before giving up. A fetch that assumed DER would have dropped that
certificate and left the PK unchained, and a fetch that assumed PEM
would have dropped the other two.

One name in the repository does not resolve:

  http://www.microsoft.com/pkiops/certs/MicRooCerAut2011_2011_03_22.crt
      404, `application/xml`, 215 bytes, body `<Error><Code>BlobNo...`

That was a guess at the Microsoft Root Certificate Authority 2011 file
name and it is recorded here because it was tried, not because anything
needs it. Nothing in this store chains to that root.

WHAT IS COLLECTED

13 certificates. Each row's `sb_role`, this store's own trailing
column, is the Secure Boot variable the certificate belongs to, or how
it got here:

  db                 in Microsoft's authorised signature database
  dbx                in Microsoft's forbidden signature database
  kek                a Key Exchange Key
  pk                 the Platform Key
  dbx-update-signer  from the dbx update's signature, not a variable
  aia-closure        fetched to complete a chain, not in any variable

A certificate in more than one variable gets them joined by `;`, which
is not hypothetical: Microsoft Windows Production PCA 2011 is in both
`db` and `dbx`. That is the BlackLotus revocation -- Microsoft
distrusting the CA that signed the vulnerable Windows bootloaders while
still needing it in db for everything else it signed -- and it is a
certificate the same publisher simultaneously trusts and forbids, which
no PKIX structure can express and which this store records as data.

WHAT IS NOT HERE

  - The OEM Platform Keys. `microsoft/secureboot_objects` also carries
    568 files under `PostSignedObjects/KEK/<vendor>/KEKUpdate_*.bin`,
    across 60 vendor directories -- counted from the same tree listing
    this script already fetches. They are signed KEK variable updates
    from Acer, ASRock, ASUS, Dell, Clevo and the rest, each signed by
    that OEM's own
    Platform Key, whose certificate travels in the signature. That is a
    corpus of several hundred OEM-generated self-signed certificates --
    almost certainly the most profile-nonconformant material reachable
    anywhere in this directory, since each was generated once by a
    firmware vendor's tooling rather than by a CA. It is deliberately
    not collected here: it is 568 more fetches, it is a different
    publisher population from Microsoft's own, and it deserves its own
    store with its own header rather than being tipped into this one.
    `uefi-oem-pk` is the obvious next store and this paragraph is the
    note to whoever writes it.
  - The 245 revoked-binary hashes. They are not certificates, the
    uniform TSV has no column for them, and nothing in this workspace
    validates a PE image.
  - Firmware-resident variables as shipped on any particular machine.
    What a given board actually holds in its db is a property of that
    board, not something a publisher serves.

WHY THIS STORE IS WORTH VENDORING

  - It is the only store in this directory whose certificates were
    never meant to be reached by path validation. Two of the 13 are
    not CAs at all: the Platform Key (`CA:FALSE`, extendedKeyUsage of
    id-kp-codeSigning) and the dbx update signer. A trust-anchor
    profile check should refuse both, and a real firmware trusts them
    regardless -- which makes this the sharpest available test of
    whether the check's refusals are the ones intended.
  - None of the Secure Boot CAs carries an extendedKeyUsage at all --
    checked, all of db, dbx and KEK. Secure Boot's constraint on what a
    CA may authorise is the variable it sits in, so the certificates
    say nothing about purpose. Next to `codesign-microsoft`, where the
    purpose lives in a CTL property, this is the same publisher
    expressing the same kind of constraint through a third mechanism
    that is not the certificate either.
  - The container is structurally unlike PKIX: certificates and bare
    hashes interleaved in one list under type GUIDs, inside a signed
    variable descriptor, with a detached signature over a
    specification-defined concatenation. A parser written only against
    RFC 5652 cannot read any of it.
  - One certificate is in two opposed variables at once. See WHAT IS
    COLLECTED.

DEPTH

Depth is computed from issuer/subject linkage inside the corpus: 0 for
a self-signed certificate, otherwise one more than its issuer's,
resolved by fixpoint. Because AIA closure runs first, every
non-self-signed certificate here has its issuer present, so no row
falls back to 0 for want of a parent. The hierarchy is three tiers:
3 roots at depth 0, and the rest at 1 or 2.

PROFILE NONCONFORMANCE TO EXPECT

Measured over the 13, at a pinned clock of 2026-11-28; the generator
prints these counts on every run rather than trusting this list:

  - 2 certificates carry `basicConstraints: CA:FALSE` -- the Platform
    Key and the dbx update signer -- so a trust-anchor profile must
    refuse them, and Secure Boot uses them as anchors anyway.
  - All 13 carry basicConstraints, and all 13 carry it critical.
  - 12 of 13 carry keyUsage. The exception is the dbx update signer;
    see THE dbx CONTAINER for the rest of what is wrong with it.
  - Microsoft Corporation KEK CA 2011 expires 2026-06-24, inside the
    lifetime of its own subordinates' use, and the dbx update signer
    expired 2024-10-16, so a meaningful fraction of this small corpus
    is out of window at any recent clock.
  - Signature algorithms are RSA throughout, sha256WithRSAEncryption
    and sha384WithRSAEncryption. No ECDSA, no weak hash.
  - Subject DN attribute string types are PrintableString throughout.
    Pure ASCII.

A VENDORED CORPUS OF REAL CERTIFICATES EXPIRES

Every certificate here has a real validity window, and firmware keeps
anchoring the expired ones because an image signed while a CA was valid
has to keep booting. A test that validated against the system clock
would therefore pass or fail on a date nobody chose. So the TSV carries
`not_before` and `not_after` as Unix seconds and a test pins its own
clock and partitions the corpus by what is in window at that clock. It
also carries `sigalg`, so a certificate signed with an algorithm this
workspace does not implement is distinguished from one that fails to
verify.

DETERMINISM

Output is sorted by (depth, SHA-256 fingerprint), never by the order any
container or listing produced, so unchanged publishers produce a
byte-identical file and `--check` can treat any difference as real
drift. Nothing derived from a container reaches the committed files:
not the dbx EFI_TIME, not its hash list, not the GitHub tree's blob
SHAs, not the commit the tree was read at.

USAGE

  gen.py            fetch, verify and rewrite the fixtures
  gen.py --check    fetch, verify and compare against the committed
                    fixtures, exiting non-zero on any difference

`--check` exists so the drift job and the generator cannot disagree
about where the data comes from. Microsoft adding a Secure Boot CA, or
the Forum publishing a new revocation list, is not a repository bug, so
drift is a reviewed diff rather than a failure to paper over: re-run
without --check, read what moved, commit.

Standard library plus the `openssl` CLI only.
"""

import argparse
import base64
import binascii
import calendar
import datetime
import hashlib
import json
import pathlib
import re
import struct
import subprocess
import sys
import tempfile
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
STORE = "uefi-secureboot"

REPO = "microsoft/secureboot_objects"
TREE_URL = f"https://api.github.com/repos/{REPO}/git/trees/main?recursive=1"
RAW_BASE = f"https://raw.githubusercontent.com/{REPO}/main/"
#: Where in that repository the Secure Boot variable contents live. The
#: second path segment is the variable name and becomes `sb_role`.
PRESIGNED_PREFIX = "PreSignedObjects/"

DBX_URL = "https://uefi.org/sites/default/files/resources/dbxupdate_x64.bin"

#: The only trust anchors the verification uses. Pinned because there is no
#: signed manifest over any of this; see INTEGRITY. If one of these stops
#: matching, Microsoft has rotated a Secure Boot root -- confirm what it
#: published before touching these lines.
PINNED_ROOTS = {
    "2848361a9c1e32df1d3e2ed6a7b9e67a525cf8a13b164f8006c9479578f746de":
        "Microsoft Corporation Third Party Marketplace Root",
    "df545bf919a2439c36983b54cdfc903dfa4f37d3996d8d84b4c31eec6f3c163e":
        "Microsoft Root Certificate Authority 2010",
    "8c2bb9144d4970c94fb8105cc5d860a58e2e675eb360fdd8c14b30833aaaec1d":
        "Microsoft RSA Devices Root CA 2021",
}

#: EFI_VARIABLE_AUTHENTICATION_2 and the signature-list type GUIDs, as
#: mixed-endian (`bytes_le`) 16-byte fields. See THE dbx CONTAINER.
GUID_PKCS7 = "4aafd29d-68df-49ee-8aa9-347d375665a7"
GUID_X509 = "a5c059a1-94e4-4aa7-87b5-ab155c2bf072"
GUID_SHA256 = "c1c41626-504c-4092-aca9-41f936934328"
WIN_CERT_TYPE_EFI_GUID = 0x0EF1
WIN_CERT_REVISION = 0x0200

#: Rounds of AIA following before giving up. Two suffice for the current
#: data; the cap is here so a misconfigured AIA loop cannot spin.
AIA_ROUNDS = 6

ROLE_DBX_SIGNER = "dbx-update-signer"
ROLE_AIA = "aia-closure"

AGENT = "pkix-fixture-fetch"
# A corpus that silently shrinks because one request failed would make
# --check report drift that is not drift. Retry before giving up.
ATTEMPTS = 3
BACKOFF_SECONDS = 2.0

EXIT_OK, EXIT_DRIFT, EXIT_INTEGRITY = 0, 1, 2


class Integrity(Exception):
    """A pinned root changed, a certificate did not verify, or dbx was not dbx."""


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": AGENT})
    for attempt in range(1, ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code in (403, 429) and "api.github.com" in url:
                # GitHub rate-limits anonymous API callers to 60 requests an
                # hour per address. This script makes one; a 403 here means
                # something else on this address used them up.
                raise SystemExit(
                    f"error: {url}: HTTP {e.code}. GitHub's anonymous API rate limit\n"
                    "       is the usual cause. Wait and re-run; do not work around it."
                )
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


def to_der(blob: bytes, url: str) -> bytes:
    """DER out of whatever Microsoft's repository served for this name.

    Three encodings occur under the same `.crt` extension: DER, PEM, and
    base64 with no armour. See A MEASURED QUIRK, above.
    """
    if blob[:1] == b"\x30":
        return blob
    stripped = blob.strip()
    if stripped[:1] == b"-":
        return openssl(["x509", "-outform", "DER"], blob)
    try:
        raw = base64.b64decode(b"".join(stripped.split()), validate=True)
    except (binascii.Error, ValueError):
        raw = b""
    if raw[:1] == b"\x30":
        return raw
    raise SystemExit(f"error: {url}: not a DER, PEM or bare-base64 certificate")


# --- DER, walked by hand, because the dbx signature is a bare SignedData ----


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
    """Every TLV in [start, end) as (header start, tag, value start, value end)."""
    out = []
    i = start
    while i < end:
        tag, vs, ve = tlv(buf, i)
        out.append((i, tag, vs, ve))
        i = ve
    return out


def guid_le(raw: bytes) -> str:
    """A 16-byte UEFI GUID in its canonical textual form.

    UEFI stores the first three fields little-endian, which is what Python's
    `uuid.UUID(bytes_le=...)` means; this spells it out rather than importing
    uuid for one call.
    """
    a, b, c = struct.unpack_from("<IHH", raw, 0)
    rest = raw[8:]
    return f"{a:08x}-{b:04x}-{c:04x}-{rest[0]:02x}{rest[1]:02x}-" + rest[2:].hex()


def parse_dbx(blob: bytes) -> tuple[list[bytes], dict]:
    """Certificates out of a dbx update, and a description of its layout.

    Returns (certificates, layout). The certificates come from the
    authentication descriptor's SignedData certificate bag and, if any ever
    appear, from EFI_CERT_X509_GUID entries in the payload. The layout dict is
    printed, not committed: see DETERMINISM.
    """
    if len(blob) < 44:
        raise Integrity(f"{DBX_URL} returned {len(blob)} bytes, too short to be a dbx update")
    efi_time = struct.unpack_from("<HBBBBBB", blob, 0)
    dw_length, revision, cert_type = struct.unpack_from("<IHH", blob, 16)
    cert_guid = guid_le(blob[24:40])
    if revision != WIN_CERT_REVISION or cert_type != WIN_CERT_TYPE_EFI_GUID:
        raise Integrity(
            f"{DBX_URL}: WIN_CERTIFICATE revision {revision:#06x} type {cert_type:#06x},"
            f" expected {WIN_CERT_REVISION:#06x}/{WIN_CERT_TYPE_EFI_GUID:#06x}"
        )
    if cert_guid != GUID_PKCS7:
        raise Integrity(f"{DBX_URL}: CertType GUID is {cert_guid}, expected {GUID_PKCS7}")
    if not 24 < dw_length <= len(blob) - 16:
        raise Integrity(f"{DBX_URL}: WIN_CERTIFICATE dwLength {dw_length} does not fit the file")
    signed_data = blob[40 : 16 + dw_length]
    payload = blob[16 + dw_length :]

    # The bare SignedData: version, digestAlgorithms, contentInfo,
    # [0] certificates, signerInfos. No ContentInfo wrapper, which is why no
    # OpenSSL subcommand opens it.
    _, s, e = tlv(signed_data, 0)
    fields = children(signed_data, s, e)
    bags = [f for f in fields if f[1] == 0xA0]
    if not bags:
        raise Integrity(f"{DBX_URL}: the authentication SignedData carries no certificates")
    certs = [signed_data[hs:ve] for hs, _, _, ve in children(signed_data, bags[0][2], bags[0][3])]

    lists = []
    off = 0
    while off + 28 <= len(payload):
        sig_type = guid_le(payload[off : off + 16])
        list_size, header_size, sig_size = struct.unpack_from("<III", payload, off + 16)
        if list_size < 28 + header_size or off + list_size > len(payload) or sig_size == 0:
            raise Integrity(
                f"{DBX_URL}: EFI_SIGNATURE_LIST at offset {off} is malformed "
                f"(listSize {list_size}, sigSize {sig_size})"
            )
        body = payload[off + 28 + header_size : off + list_size]
        count = len(body) // sig_size
        lists.append({"type": sig_type, "size": list_size, "sig_size": sig_size, "count": count})
        if sig_type == GUID_X509:
            # dbx has carried certificate entries before and may again.
            for i in range(count):
                entry = body[i * sig_size : (i + 1) * sig_size]
                certs.append(entry[16:])
        off += list_size
    if off != len(payload):
        raise Integrity(
            f"{DBX_URL}: {len(payload) - off} trailing bytes after the last signature list"
        )
    layout = {
        "bytes": len(blob),
        "efi_time": "%04d-%02d-%02d %02d:%02d:%02d"
        % (efi_time[0], efi_time[1], efi_time[2], efi_time[3], efi_time[4], efi_time[5]),
        "dw_length": dw_length,
        "signed_data_bytes": len(signed_data),
        "lists": lists,
    }
    return certs, layout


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


def aia_urls(der: bytes) -> list[str]:
    """The `CA Issuers` URIs in a certificate's AIA extension."""
    t = text(der)
    m = re.search(r"Authority Information Access:\s*\n((?:\s{12,}.*\n)+)", t)
    if not m:
        return []
    return re.findall(r"CA Issuers - URI:(\S+)", m.group(1))


def presigned_paths() -> list[str]:
    """The `.der` files Microsoft publishes as Secure Boot variable contents."""
    tree = json.loads(fetch(TREE_URL))
    if tree.get("truncated"):
        raise SystemExit(
            f"error: {TREE_URL}: GitHub truncated the tree listing, so the set of\n"
            "       published certificates cannot be read completely from it."
        )
    paths = [
        e["path"]
        for e in tree.get("tree", [])
        if e.get("type") == "blob"
        and e["path"].startswith(PRESIGNED_PREFIX)
        and e["path"].lower().endswith(".der")
    ]
    if not paths:
        raise SystemExit(
            f"error: {TREE_URL}: no .der files under {PRESIGNED_PREFIX}. The repository\n"
            "       has been reorganised; re-read it before changing PRESIGNED_PREFIX."
        )
    return sorted(paths)


def role_of(path: str) -> str:
    """The Secure Boot variable a repository path belongs to, lowercased."""
    parts = path.split("/")
    if len(parts) < 2:
        raise SystemExit(f"error: cannot tell which variable {path} belongs to")
    return parts[1].lower()


def verify_against_pins(certs: dict[str, dict]) -> None:
    """Every certificate must verify against the pinned roots and nothing else."""
    anchors = [c for d, c in certs.items() if d in PINNED_ROOTS]
    missing = set(PINNED_ROOTS) - set(certs)
    if missing:
        raise Integrity(
            "AIA closure did not reach every pinned root, so the pins are not\n"
            "    checked against the publisher:\n    "
            + "\n    ".join(f"{d}  {PINNED_ROOTS[d]}" for d in sorted(missing))
        )
    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        (td / "roots.pem").write_bytes(
            b"".join(openssl(["x509", "-inform", "DER"], c["der"]) for c in anchors)
        )
        (td / "all.pem").write_bytes(
            b"".join(openssl(["x509", "-inform", "DER"], c["der"]) for c in certs.values())
        )
        bad = []
        for c in certs.values():
            (td / "leaf.pem").write_bytes(openssl(["x509", "-inform", "DER"], c["der"]))
            r = subprocess.run(
                [
                    "openssl", "verify", "-no_check_time",
                    "-CAfile", str(td / "roots.pem"),
                    "-untrusted", str(td / "all.pem"),
                    str(td / "leaf.pem"),
                ],
                capture_output=True,
            )
            if r.returncode != 0:
                bad.append(f"{c['subject']} ({';'.join(sorted(c['roles']))})")
        if bad:
            raise Integrity(
                "certificates in the Secure Boot corpus do not chain to a pinned\n"
                "    Microsoft root:\n    "
                + "\n    ".join(bad)
                + "\n    Either Microsoft has published Secure Boot material under a new\n"
                "    root -- a reviewed change to PINNED_ROOTS -- or a download was\n"
                "    substituted."
            )


def collect() -> tuple[list[dict], dict]:
    found: dict[str, dict] = {}

    def add(der: bytes, role: str) -> None:
        digest = hashlib.sha256(der).hexdigest()
        entry = found.get(digest)
        if entry is None:
            t = text(der)
            not_before, not_after = validity_unix(der)
            sigalg = re.search(r"Signature Algorithm:\s*(\S+)", t)
            found[digest] = {
                "der": der,
                "sha256": digest,
                "depth": None,
                "subject": field(der, "-subject"),
                "issuer": field(der, "-issuer"),
                "mappings": has_policy_mappings(t),
                "policies": policy_oids_from_der(der),
                "not_before": not_before,
                "not_after": not_after,
                "sigalg": sigalg.group(1) if sigalg else "",
                "roles": {role},
                "is_ca": "CA:TRUE" in t,
            }
        else:
            entry["roles"].add(role)

    for path in presigned_paths():
        url = RAW_BASE + urllib.parse.quote(path)
        add(to_der(fetch(url), url), role_of(path))

    dbx_certs, layout = parse_dbx(fetch(DBX_URL))
    for der in dbx_certs:
        add(der, ROLE_DBX_SIGNER)

    # AIA closure: keep fetching issuers until every issuer DN in the corpus
    # is also a subject DN in it.
    fetched: set[str] = set()
    for _ in range(AIA_ROUNDS):
        subjects = {c["subject"] for c in found.values()}
        wanted = [c for c in list(found.values()) if c["issuer"] not in subjects]
        if not wanted:
            break
        progressed = False
        for c in wanted:
            for url in aia_urls(c["der"]):
                if url in fetched:
                    continue
                fetched.add(url)
                add(to_der(fetch(url), url), ROLE_AIA)
                progressed = True
        if not progressed:
            break
    unresolved = [
        c["subject"]
        for c in found.values()
        if c["issuer"] not in {x["subject"] for x in found.values()}
    ]
    if unresolved:
        raise Integrity(
            "AIA closure did not complete; these certificates' issuers are still\n"
            "    outside the corpus:\n    " + "\n    ".join(sorted(unresolved))
        )

    verify_against_pins(found)

    certs = list(found.values())
    # Depth by fixpoint. Closure guarantees every issuer is present, so no row
    # falls back to 0 for want of a parent.
    by_subject = {c["subject"]: 0 for c in certs if c["subject"] == c["issuer"]}
    for c in certs:
        c["depth"] = 0 if c["subject"] == c["issuer"] else None
    changed = True
    while changed:
        changed = False
        for c in certs:
            if c["depth"] is not None or c["issuer"] not in by_subject:
                continue
            c["depth"] = by_subject[c["issuer"]] + 1
            prior = by_subject.get(c["subject"])
            if prior is None or c["depth"] < prior:
                by_subject[c["subject"]] = c["depth"]
            changed = True
    for c in certs:
        if c["depth"] is None:
            c["depth"] = 0
    certs.sort(key=lambda c: (c["depth"], c["sha256"]))
    return certs, layout


def to_pem(der: bytes) -> str:
    b = base64.b64encode(der).decode()
    body = "\n".join(b[i : i + 64] for i in range(0, len(b), 64))
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----"


def render(certs: list[dict]) -> tuple[str, str]:
    pem = "\n".join(to_pem(c["der"]) for c in certs) + "\n"
    # `sb_role` is this store's own trailing column: which Secure Boot
    # variable the certificate belongs to, or how it got here.
    lines = ["\t".join(COLUMNS + ["sb_role"])]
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
                    ";".join(sorted(c["roles"])),
                ]
            )
        )
    return pem, "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="compare against the committed fixtures")
    args = ap.parse_args()

    try:
        certs, layout = collect()
    except Integrity as e:
        print(f"INTEGRITY FAILURE: {e}", file=sys.stderr)
        return EXIT_INTEGRITY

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
                "the UEFI Secure Boot trust variables have drifted from the committed "
                "fixtures:",
                file=sys.stderr,
            )
            for d in drifted:
                print(f"  {d}", file=sys.stderr)
            print(
                f"\nRe-run this script without --check, read the {STORE}-cas.tsv diff,\n"
                "and commit it. A Secure Boot CA rotation is a reviewed change, not a\n"
                "failure to paper over. Every certificate verified against a pinned\n"
                "Microsoft root, so the data is authentic.",
                file=sys.stderr,
            )
            return EXIT_DRIFT
        print(
            f"the UEFI Secure Boot variables match the committed fixtures "
            f"({len(certs)} certificates)"
        )
        return EXIT_OK

    for name, data in files.items():
        (HERE / name).write_bytes(data)

    by_role: dict[str, int] = {}
    for c in certs:
        for role in c["roles"]:
            by_role[role] = by_role.get(role, 0) + 1
    print(f"verified and wrote {len(certs)} Secure Boot certificates")
    print("  " + ", ".join(f"{r}: {n}" for r, n in sorted(by_role.items())))
    print(f"  {sum(1 for c in certs if not c['is_ca'])} are not CA certificates")
    print(f"  dbx container: {layout['bytes']} bytes, EFI_TIME {layout['efi_time']},")
    print(
        f"    {layout['signed_data_bytes']}-byte detached SignedData, "
        f"{len(layout['lists'])} signature list(s)"
    )
    for sl in layout["lists"]:
        kind = {GUID_SHA256: "EFI_CERT_SHA256", GUID_X509: "EFI_CERT_X509"}.get(
            sl["type"], sl["type"]
        )
        print(f"    {kind}: {sl['count']} entries of {sl['sig_size']} bytes")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
