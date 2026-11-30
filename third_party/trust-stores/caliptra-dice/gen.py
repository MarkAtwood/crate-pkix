#!/usr/bin/env python3
"""Vendor the Caliptra DICE certificates. TEST KEY MATERIAL, NOT ROOTS.

READ THIS FIRST

Nothing in this store is a trust anchor, a production CA, or key
material any relying party should accept. Every certificate here was
generated from a published test or development key -- Caliptra ships
"fake keys" for exactly this purpose and says so in
`image/fake-keys/keys/README.md` -- and two of the nine have had their
signature and several fields overwritten with the filler byte 0x44, so
their signatures are not signatures at all. The `key_status` column says
`test` on every row and the `kind` column says which of the two kinds
each one is. The production hardware-attestation material in this
directory is in `attest-tee`, `tpm-ek-roots` and `android-attest`; this
store is deliberately separate from all three so that no reader or test
can mistake a Caliptra test vector for a vendor root.

What it *is* is the only published certificate corpus this project could
find that actually carries TCG DICE extensions.

WHO PUBLISHES THIS

Caliptra is the Open Compute Project's open-source silicon root of
trust: an RTL block plus firmware that a datacentre SoC integrates to
get a hardware identity and a measured boot chain. It is developed in
the open under the `chipsalliance` GitHub organisation, and its
certificate layout follows the TCG DICE specifications -- so the test
vectors its own regression suites parse are real DER certificates
carrying real DICE extensions, published under an open-source licence by
the project that defines the layout.

Two repositories contribute:

  chipsalliance/caliptra-sw
      the firmware. Its integration smoke tests compare the
      certificates the ROM and FMC actually emit against committed
      golden DER files, so those files are the Caliptra DICE chain:
      LDevID, FMC Alias and RT Alias.
  chipsalliance/caliptra-dpe
      the DPE (DICE Protection Environment) implementation. Its
      `dpe/src/x509_testdata/` goldens are produced by a separate
      encoder -- an xtask driving the OpenSSL CLI, deliberately *not*
      DPE's own encoder, so that a break in either side is caught --
      and its own README says the tests "never write to disk and never
      regenerate these files".

PUBLICATION POINTS

Fetched raw from the default branch, so `--check` sees an upstream
regeneration as drift:

  https://raw.githubusercontent.com/chipsalliance/caliptra-sw/main/
      test/tests/caliptra_integration_tests/smoke_testdata/
          ldevid_cert_ecc.der
          ldevid_cert_mldsa.der
          fmc_alias_cert_ecc.der
          fmc_alias_cert_mldsa.der
          rt_alias_cert_redacted.der
          rom-latest/fmc_alias_cert_redacted.der

  https://raw.githubusercontent.com/chipsalliance/caliptra-dpe/main/
      dpe/src/x509_testdata/
          golden_cert_p256.der
          golden_cert_p384.der
          golden_cert_mldsa87.der

Every path is required. A 404 aborts the run rather than shrinking the
store, because upstream moving a file and upstream deleting a fixture
look identical in a diff and only one of them is a data change.

Upstream also ships `idevid_csr_ecc.der`, `idevid_csr_mldsa.der`,
`fmc_alias_csr_redacted.der` and three `golden_csr_*.der`. Those are
PKCS#10 certification requests, not certificates: a different ASN.1
structure with no validity period, no issuer and no extensions field,
and `openssl x509` cannot read them. They are not in this store, and
they are named here so a reader who counts files upstream and rows here
can see why the numbers differ.

WHY THIS STORE IS WORTH VENDORING: CRITICAL EXTENSIONS NOBODY KNOWS

RFC 5280 section 6.1.4(a) and the certificate-processing rules in
section 6.1.3 require a validator that meets a critical extension it
does not recognise to reject the certificate. The TCG DICE extensions
are precisely that extension for every generic X.509 implementation, and
here they are, in published certificates:

  2.23.133.5.4.4   tcg-dice-UeidExtension   on all 9 certificates
                   critical on the 3 caliptra-dpe goldens,
                   NON-critical on the 6 caliptra-sw certificates
  2.23.133.5.4.5   tcg-dice-MultiTcbInfo    on 6, never critical
  2.23.133.5.4.1   tcg-dice-TcbInfo         on 1, not critical

The split on UeidExtension is the finding. Two implementations of the
same specification, in the same GitHub organisation, disagree about
whether the UEID is critical -- so a validator that rejects unrecognised
critical extensions accepts the caliptra-sw chain and rejects every
caliptra-dpe leaf, and one that does not accepts both. That is a real
interoperability fork, not a hypothetical.

It is reproducible with the stock tool. Over a committed DPE golden:

    $ openssl verify -no_check_time -CAfile golden_cert_p256.pem \\
          golden_cert_p256.pem
    CN = DPE Leaf
    error 34 at 0 depth lookup: unhandled critical extension
    error golden_cert_p256.pem: verification failed

OpenSSL 3.0 refuses it, by X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION, on
account of 2.23.133.5.4.4 alone. Nothing else in this directory produces
that error.

The TCG arc also turns up as extendedKeyUsage key purposes on four of
the caliptra-sw certificates -- 2.23.133.5.4.100.7, .100.9 and .100.12,
the tcg-kp-* DICE key purposes -- which is a different claim from a DICE
*extension* and is kept in a different column for that reason. A census
that conflated the two would report the Infineon TPM manufacturer CAs in
`tpm-ek-roots` as DICE certificates, which they are not.

POST-QUANTUM: THREE CERTIFICATES OPENSSL 3.0 CANNOT FULLY PARSE

Three of the nine are signed with ML-DSA-87 and carry an ML-DSA-87
public key: `ldevid_cert_mldsa.der`, `fmc_alias_cert_mldsa.der` and
`golden_cert_mldsa87.der`. OpenSSL 3.0.13 has no ML-DSA provider, so it
prints the algorithm as the bare OID

    Signature Algorithm: 2.16.840.1.101.3.4.3.19

which is id-ml-dsa-87 from NIST's 2.16.840.1.101.3.4.3 arc, and then
fails on the key itself:

    Public Key Algorithm: 2.16.840.1.101.3.4.3.19
    Unable to load Public Key
    error:03000072:digital envelope routines:X509_PUBKEY_get0:decode error

They are kept, not dropped. The `sigalg` column records the OID exactly
as OpenSSL prints it, so a test can tell "this build does not implement
the algorithm" apart from "this signature does not verify" -- the
distinction the whole directory's `sigalg` column exists for.

THIS WORKSPACE NOW IMPLEMENTS IT. pkix-path verifies ML-DSA-87 behind
its `ml-dsa` feature, which is on by default, and all three of these
certificates verify. This store used to be the only one whose
unimplemented algorithm made that `sigalg` distinction matter; it is not
now, because every algorithm in every vendored store is either
implemented or is MD2/MD5, declined because the primitive is broken
rather than because nobody looked.

The column still earns its place: a `--no-default-features` build
reaches the distinction, and the next unknown OID to arrive will need
it.

The certificates still parse structurally: `openssl x509 -noout
-subject -dates` works, the extension list walks, and the DER
round-trips. A validator that treats an unknown SubjectPublicKeyInfo as
a parse failure rather than as an unverifiable path gets a different
answer here -- and OpenSSL 3.0 still cannot load these keys, so that
remains the oracle's limitation rather than a shared one.

These also make the store large for its row count. An ML-DSA-87 public
key is 2592 bytes and a signature 4627, so three of nine certificates
account for the great majority of the PEM.

MORE CONFORMANCE FINDINGS, ALL REPRODUCIBLE FROM THE COMMITTED DATA

  - Serial number zero. All three caliptra-dpe goldens have
    serialNumber 0. RFC 5280 section 4.1.2.2 says "The serial number
    MUST be a positive integer", and zero is not positive. This is a
    clean MUST violation in a published test vector, which is a fixture
    this project otherwise has to construct by hand.
  - A self-signed end-entity certificate. The same three caliptra-dpe
    goldens are
    basicConstraints critical CA:FALSE with keyUsage critical
    digitalSignature, subject and issuer both `CN = DPE Leaf`, and an
    authorityKeyIdentifier equal to their own subjectKeyIdentifier. So
    they are self-signed and simultaneously forbidden from signing
    certificates: they cannot serve as their own anchor under section
    6.1.4(n), and they are the shape a naive "self-signed means root"
    heuristic gets wrong.
  - notAfter 9999-12-31 23:59:59Z on all nine, encoded
    GENERALIZEDTIME, the RFC 5280 section 4.1.2.5 "no well-defined
    expiration" value. The sibling `matter-paa` store has the same
    value from an unrelated publisher, so a validator that overflows on
    year 9999 fails in two stores rather than one.
  - notBefore encoded two ways, and the split falls exactly where the
    UeidExtension criticality split falls. The six caliptra-sw
    certificates encode notBefore 2023-01-01 as GENERALIZEDTIME
    (`20230101000000Z`), which section 4.1.2.5.1 forbids: dates through
    2049 MUST be UTCTime. The three caliptra-dpe goldens encode
    2023-02-27 as UTCTime (`230227000000Z`), correctly. Both
    implementations had to use GENERALIZEDTIME for the year-9999
    notAfter, and one of them then used it for notBefore as well rather
    than switch encodings mid-field. That is the same mistake, for the
    same reason, that AMD's Venice parts make in the sibling
    `attest-tee` store and that Intel's IAS root makes on its notAfter:
    three unrelated publishers, one rule, and in each case the field
    that did *not* need GENERALIZEDTIME is the one that got it.
  - Four distinct pathLenConstraint values in six CA certificates: 6 on
    both LDevIDs, 3 on both FMC Aliases, 5 on the redacted FMC Alias
    and 4 on the redacted RT Alias. A corpus with one pathlen cannot
    test section 6.1.4(m) decrementing; this one can.
  - The names do not chain. `fmc_alias_cert_ecc.der` names its issuer
    `CN = Caliptra 2.0 Ecc384 LDevID`, while `ldevid_cert_ecc.der`'s
    subject is `CN = Caliptra 2.1 Ecc384 LDevID`: upstream's fixtures
    were captured from two firmware generations, and the serialNumber
    attribute in the DN matches while the commonName does not. Name
    chaining under section 6.1.3(a)(4) is an exact match of the encoded
    name, so these do not link, and the depth column says so. This is a
    property of the fixture set, not a defect in it, and the generator
    reports which certificates have no issuer present rather than
    hiding it.

THE TWO REDACTED ARTIFACTS

`rt_alias_cert_redacted.der` and `rom-latest/fmc_alias_cert_redacted.der`
are `kind = redacted`. Upstream overwrites every field that varies
between runs -- the serial number, the DN's serialNumber attribute, the
subject and authority key identifiers, the TcbInfo measurement and the
whole ECDSA signature -- with repeated 0x44. The results are:

    serial     = 4444444444444444444444444444444444444444
    subject    = CN = Caliptra 2.1 Ecc384 Rt Alias,
                 serialNumber = DDDDDDDD...  (64 'D' characters)
    signature  = 48 octets of 0x44

So the signature on these two is a constant, not a signature over
anything, and no validator will ever verify them. They are kept because
their *structure* is a real Caliptra certificate -- the redacted RT
Alias is the only certificate in this directory carrying
tcg-dice-TcbInfo (2.23.133.5.4.1) at all -- and because a corpus of
certificates whose signatures cannot verify is useful in its own right,
as long as nothing pretends otherwise. The `kind` column is how a test
tells them apart; a test that measures signature verification must
exclude `kind = redacted`.

DEPTH

Computed from issuer/subject linkage: 0 for a self-signed certificate,
otherwise one more than its issuer's. Four of the nine have no issuer
in the set -- both LDevIDs, whose IDevID issuers are not published, and
both non-redacted FMC Aliases, whose 2.0-generation LDevID issuers are
not here -- so they are recorded at depth 0 and flagged in the
generator's output. The redacted FMC Alias does link, to the ECC
LDevID, at depth 1, and the redacted RT Alias to that at depth 2. So
the committed data is seven rows at depth 0, one at 1 and one at 2, and
depth here is a statement about this collection rather than about the
position a certificate occupies in a live Caliptra boot chain.

A VENDORED CORPUS OF REAL CERTIFICATES EXPIRES -- EXCEPT THIS ONE

Every certificate here runs from 2023-01-01 or 2023-02-27 to
9999-12-31, so nothing falls out of window and the monthly drift job
will never fire on validity. What it *will* fire on is upstream
regenerating a golden file, which is a deliberate reviewed action
upstream and a reviewed diff here.

TSV COLUMNS

The shared columns, then seven this store adds. The first five match the
sibling hardware-attestation stores column for column:

  key_status  `production` or `test`. Always `test` here.
  publisher   `Caliptra`.
  tcg_exts    TCG arc (2.23.133.*) extension OIDs, `!`-suffixed when
              critical, sorted. Non-empty on every row here.
  crit_exts   every critical extension OID, sorted.
  eku_oids    the key-purpose OIDs in extendedKeyUsage, sorted.
  kind        `golden` for a certificate whose fields and signature are
              real, `redacted` for one whose varying fields and
              signature upstream replaced with 0x44.
  artifact    `<repo>/<path>` the certificate was fetched from, so a
              row can be traced to its upstream file without matching
              on the subject.

`tcg_exts`, `crit_exts` and `eku_oids` come from a hand-walk of the DER
rather than from OpenSSL's text rendering. That is not a stylistic
preference here: OpenSSL 3.0 cannot load the ML-DSA public keys in this
store, and its text output for those certificates is a partial render
with an error in the middle of it. The DER walk reads the extension list
of all nine regardless.

DETERMINISM

Output is sorted by (depth, SHA-256 fingerprint), never by fetch order,
so an unchanged upstream produces a byte-identical file.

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
STORE = "caliptra-dice"

RAW = "https://raw.githubusercontent.com/chipsalliance"

# (repo, branch, directory, filename, kind). Certificates only: the
# PKCS#10 requests upstream ships alongside these are not certificates
# and are listed in the module docstring rather than here.
ARTIFACTS = [
    ("caliptra-sw", "main", "test/tests/caliptra_integration_tests/smoke_testdata",
     "ldevid_cert_ecc.der", "golden"),
    ("caliptra-sw", "main", "test/tests/caliptra_integration_tests/smoke_testdata",
     "ldevid_cert_mldsa.der", "golden"),
    ("caliptra-sw", "main", "test/tests/caliptra_integration_tests/smoke_testdata",
     "fmc_alias_cert_ecc.der", "golden"),
    ("caliptra-sw", "main", "test/tests/caliptra_integration_tests/smoke_testdata",
     "fmc_alias_cert_mldsa.der", "golden"),
    ("caliptra-sw", "main", "test/tests/caliptra_integration_tests/smoke_testdata",
     "rt_alias_cert_redacted.der", "redacted"),
    ("caliptra-sw", "main", "test/tests/caliptra_integration_tests/smoke_testdata",
     "rom-latest/fmc_alias_cert_redacted.der", "redacted"),
    ("caliptra-dpe", "main", "dpe/src/x509_testdata",
     "golden_cert_p256.der", "golden"),
    ("caliptra-dpe", "main", "dpe/src/x509_testdata",
     "golden_cert_p384.der", "golden"),
    ("caliptra-dpe", "main", "dpe/src/x509_testdata",
     "golden_cert_mldsa87.der", "golden"),
]

AGENT = "pkix-fixture-fetch"
# A corpus that silently shrinks because one request failed would make
# --check report drift that is not drift. Retry before giving up.
ATTEMPTS = 3
BACKOFF_SECONDS = 2.0

EXIT_OK, EXIT_DRIFT = 0, 1


def fetch(url: str) -> bytes:
    """The body, or a fatal exit.

    Every artifact in ARTIFACTS is required. A 404 means upstream moved
    or removed a fixture, which wants a human reading the diff rather
    than a quietly smaller store.
    """
    req = urllib.request.Request(url, headers={"User-Agent": AGENT})
    for attempt in range(1, ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            # A 4xx is an answer, not a glitch; retrying will not change it.
            if 400 <= e.code < 500:
                raise SystemExit(
                    f"error: {url}: HTTP {e.code}. Every artifact in this store is\n"
                    "    required, so this is upstream having moved or removed a\n"
                    "    fixture rather than an optional file being absent."
                )
            last = f"HTTP {e.code}"
        except (urllib.error.URLError, OSError) as e:
            last = f"{type(e).__name__}: {str(e)[:120]}"
        if attempt < ATTEMPTS:
            time.sleep(BACKOFF_SECONDS * attempt)
    raise SystemExit(f"error: {url}: gave up after {ATTEMPTS} attempts: {last}")


def openssl(args: list[str], data: bytes) -> tuple[int, bytes, bytes]:
    r = subprocess.run(["openssl", *args], input=data, capture_output=True)
    return r.returncode, r.stdout, r.stderr


def openssl_ok(args: list[str], data: bytes) -> bytes:
    code, out, err = openssl(args, data)
    if code != 0:
        raise SystemExit(f"error: openssl {' '.join(args)}: {err.decode()[:200]}")
    return out


# -- DER extension walk ----------------------------------------------------
#
# Criticality is read out of the certificate rather than out of
# `openssl x509 -text`. In this store that is necessary rather than
# merely tidier: OpenSSL 3.0 cannot load an ML-DSA-87 public key, so its
# text rendering of three of these nine certificates breaks off partway.
# The structure walked is RFC 5280 section 4.1:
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
    # arc 2 runs past 39 and so is recovered as first - 80. The TCG arc
    # 2.23.133 is in that second case, so this store depends on it.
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
    both places and they are not the same claim: 2.23.133.5.4.100.7 is a
    DICE key *purpose* inside 2.5.29.37, whereas 2.23.133.5.4.1
    (tcg-dice-TcbInfo) is an extension in its own right.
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
    """`openssl x509 -text`, tolerating a partial render.

    OpenSSL 3.0 exits 0 on an ML-DSA certificate but writes an error
    where the public key would go, so the output is still the best
    source for the signature algorithm and policy rendering while not
    being a guarantee that everything parsed. The extension list comes
    from the DER walk above instead, which is why a partial render is
    survivable here.
    """
    code, out, err = openssl(["x509", "-inform", "DER", "-noout", "-text"], der)
    if code != 0:
        raise SystemExit(f"error: openssl x509 -text refused a certificate: {err.decode()[:200]}")
    return out.decode("utf-8", "replace")


def field(der: bytes, flag: str) -> str:
    v = openssl_ok(["x509", "-inform", "DER", "-noout", flag], der).decode("utf-8", "replace")
    return " ".join(v.split("=", 1)[1].split()) if "=" in v else ""


def validity_unix(der: bytes) -> tuple[int, int]:
    """notBefore and notAfter as Unix seconds, via OpenSSL's own parser.

    Every certificate here asserts notAfter 99991231235959Z, which is
    well past what `datetime.timestamp` can hold on some platforms, so
    the conversion goes through `calendar.timegm` on the parsed fields.
    """
    out = openssl_ok(["x509", "-inform", "DER", "-noout", "-dates"], der).decode()
    stamps = []
    for line in out.splitlines():
        _, _, value = line.partition("=")
        dt = datetime.datetime.strptime(value.strip(), "%b %d %H:%M:%S %Y %Z")
        stamps.append(calendar.timegm(dt.timetuple()))
    return stamps[0], stamps[1]


def depths(certs: list[dict]) -> None:
    """Set each certificate's `depth` from issuer/subject linkage.

    0 for a self-signed certificate *and* for one whose issuer is not in
    the set, otherwise one more than its issuer's. Several certificates
    here have no issuer present, because upstream's fixtures span two
    firmware generations whose DNs differ; they are recorded at depth 0,
    flagged `orphan`, and listed on stdout as a note rather than a
    warning, since it is a documented property of the collection.

    Seeding the orphans at 0 rather than leaving them unresolved is what
    the sibling stores' version of this function does not do, because in
    a store fetched as complete hierarchies it cannot arise. It has to
    happen here: the redacted FMC Alias is issued by the ECC LDevID,
    whose own issuer (an IDevID) is not published, so an algorithm that
    only propagates from a resolved parent would leave the whole
    LDevID/FMC/RT chain unresolved and flatten three real tiers to one.
    """
    by_subject = {c["subject"]: c for c in certs}
    for c in certs:
        self_signed = c["subject"] == c["issuer"]
        c["orphan"] = not self_signed and c["issuer"] not in by_subject
        c["depth"] = 0 if self_signed or c["orphan"] else None
    for _ in range(len(certs)):
        for c in certs:
            if c["depth"] is None:
                parent = by_subject.get(c["issuer"])
                if parent is not None and parent["depth"] is not None:
                    c["depth"] = parent["depth"] + 1
    for c in certs:
        if c["depth"] is None:
            # An issuer loop that is not a self-signed certificate. Not
            # possible in this data; recorded rather than crashed on.
            print(f"  warn: {c['subject']} sits in an issuer cycle", file=sys.stderr)
            c["depth"] = 0
            c["orphan"] = True


def collect() -> tuple[list[dict], list[tuple[str, int]]]:
    found: dict[str, dict] = {}
    sizes: list[tuple[str, int]] = []

    for repo, branch, directory, name, kind in ARTIFACTS:
        url = f"{RAW}/{repo}/{branch}/{directory}/{name}"
        der = fetch(url)
        sizes.append((f"{repo}/{directory}/{name}", len(der)))
        if der[:1] != b"\x30":
            raise SystemExit(
                f"error: {url}: answered 200 with {len(der)} bytes that do not "
                "begin with a DER SEQUENCE tag"
            )
        # Round-trip through OpenSSL so a PKCS#10 request or a truncated
        # file is caught here rather than committed as a fixture.
        code, out, err = openssl(["x509", "-inform", "DER", "-outform", "DER"], der)
        if code != 0:
            raise SystemExit(
                f"error: {url} is not a certificate `openssl x509` can read: "
                f"{err.decode()[:160]}"
            )
        if out != der:
            raise SystemExit(f"error: {url}: DER does not round-trip through openssl x509")

        digest = hashlib.sha256(der).hexdigest()
        if digest in found:
            # Two upstream paths holding the same bytes: keep the first
            # and record both provenances, so the row count matches the
            # certificate count rather than the file count.
            found[digest]["artifacts"].add(f"{repo}/{directory}/{name}")
            continue
        t = text(der)
        exts = extensions(der)
        not_before, not_after = validity_unix(der)
        sigalg = re.search(r"Signature Algorithm:\s*(\S+)", t)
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
            "key_status": "test",
            "publisher": "Caliptra",
            "tcg": tcg_exts(exts),
            "crit": crit_exts(exts),
            "eku": eku_oids(exts),
            "kind": kind,
            "artifacts": {f"{repo}/{directory}/{name}"},
        }

    certs = list(found.values())
    if len(certs) != len(ARTIFACTS):
        print(
            f"  note: {len(ARTIFACTS)} upstream files yielded {len(certs)} distinct "
            "certificates",
            file=sys.stderr,
        )
    depths(certs)
    certs.sort(key=lambda c: (c["depth"], c["sha256"]))
    return certs, sizes


def to_pem(der: bytes) -> str:
    b = base64.b64encode(der).decode()
    body = "\n".join(b[i : i + 64] for i in range(0, len(b), 64))
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----"


def render(certs: list[dict]) -> tuple[str, str]:
    pem = "\n".join(to_pem(c["der"]) for c in certs) + "\n"
    # `key_status`, `publisher`, `tcg_exts`, `crit_exts`, `eku_oids`,
    # `kind` and `artifact` are this store's own trailing columns.
    rows = [
        "\t".join(
            COLUMNS
            + [
                "key_status",
                "publisher",
                "tcg_exts",
                "crit_exts",
                "eku_oids",
                "kind",
                "artifact",
            ]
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
                    c["kind"],
                    ";".join(sorted(c["artifacts"])),
                ]
            )
        )
    return pem, "\n".join(rows) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(
        description="vendor the Caliptra DICE test certificates (TEST key material)"
    )
    ap.add_argument("--check", action="store_true", help="compare against the committed fixtures")
    args = ap.parse_args()

    certs, sizes = collect()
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
            print("Caliptra DICE fixtures have drifted from the committed data:", file=sys.stderr)
            for d in drifted:
                print(f"  {d}", file=sys.stderr)
            for name, size in sizes:
                print(f"  {size:>6}  {name}", file=sys.stderr)
            print(
                f"\nRe-run this script without --check, read the {STORE}-cas.tsv diff,\n"
                "and commit it. Upstream regenerating a golden certificate is a\n"
                "deliberate reviewed action there and a reviewed diff here.",
                file=sys.stderr,
            )
            return EXIT_DRIFT
        print(f"Caliptra DICE fixtures match the committed data ({len(certs)} certificates)")
        return EXIT_OK

    for name, data in files.items():
        (HERE / name).write_bytes(data)
    print(f"wrote {len(certs)} TEST certificates -- none of these is a trust anchor")
    for name, size in sizes:
        print(f"  {size:>6}  {name}")
    by_ext: dict[str, int] = {}
    for c in certs:
        for e in c["tcg"].split(";"):
            if e:
                by_ext[e] = by_ext.get(e, 0) + 1
    print("  TCG DICE extensions (`!` = critical):")
    for e, n in sorted(by_ext.items()):
        print(f"    {e:<20} {n}")
    orphans = [c["subject"] for c in certs if c["orphan"]]
    print(f"  {len(orphans)} certificates have no issuer in the set:")
    for s in sorted(orphans):
        print(f"    {s[:100]}")
    pq = [c for c in certs if c["sigalg"].startswith("2.16.840.1.101.3.4.3")]
    print(f"  {len(pq)} signed with an ML-DSA OID OpenSSL cannot name")
    print(f"  {sum(1 for c in certs if c['kind'] == 'redacted')} are redacted templates "
          "whose signature is 0x44 filler")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
