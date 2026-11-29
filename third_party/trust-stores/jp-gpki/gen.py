#!/usr/bin/env python3
"""Vendor the Japanese Government PKI (GPKI) as a cross-certification corpus.

WHO PUBLISHES THIS

GPKI -- 政府認証基盤, the Government Public Key Infrastructure of Japan --
is run by the Digital Agency (デジタル庁). It is the government's own
trust fabric for official seals and organisational signatures, not a web
PKI: none of these CAs issue TLS server certificates for the public
internet, and only the newest root (JGCA, 2023) has a WebTrust audit.

It currently operates three CAs, plus two more that appear only in the
repository:

  BridgeCA (ブリッジ認証局)           the cross-certification hub
  OfficialStatusCA (官職認証局)        certificates bound to an office,
                                       not a person -- "the Minister of
                                       Finance" rather than a named human
  Japanese Government Root CA (JGCA)   the 2023 ECDSA hierarchy, with
                                       OfficialStatus Sub CA and
                                       Organization Sub CA beneath it
  Registrar of Tokyo Legal Affairs Bureau
                                       the Ministry of Justice commercial
                                       registration CA (商業登記認証局)
  InternalServerCA                     an internal TLS CA

WHY THIS CORPUS IS WORTH VENDORING

The Bridge CA is the reason. It exists to splice the government's policy
OID arcs onto those of private Japanese CAs and of the local-government
PKIs, and it does that with the RFC 5280 extensions the public web PKI
never emits. Measured on what this script collects: of 24
55 certificates, 24 carry `policyMappings`, all of them critical, and 23
of those 24 also carry a critical `policyConstraints` -- typically
`requireExplicitPolicy:0, inhibitPolicyMapping:1`. (The odd one out is
the BridgeCA certificate issued by the Ministry of Justice registrar,
which maps policies but constrains nothing.) The mappings are real -- a
certificate mapping
JPKI's `1.2.392.200149.8.5.1.1.20` onto the government's
`0.2.440.100145.8.1.1.1.110`, for instance -- and they come in matched
pairs, one certificate in each direction, so a validator can be made to
walk a path *into* the bridge and back *out* of it.

The counterparties are the interesting part, because they are not
government CAs: LGPKI2 (the local-authority PKI), JPKI (the
individual-number-card PKI, via `Japan Agency for Local Authority
Information Systems`), SECOM Passport for G-ID, e-Probatio PS2 and PSA,
DIACERT and DIACERT-PLUS, Teikoku Databank, AOSign G2 and TOiNX. So the
corpus holds complete cross-certified paths between distinct
organisations' policy arcs, which is exactly the §6.1.3(d) and §6.1.4
machinery that browser roots leave untested.

Twenty distinct policy OIDs appear. Nineteen are organisation-specific,
on four unrelated arcs: `0.2.440.x` (ITU-T data, country 440 = Japan),
`1.2.392.x` (JISC, the Japanese national arc), `0.3.4401.x`, and the
JGCA arc `0.2.440.100290.x`. The twentieth is anyPolicy, asserted by 16
of the 55 -- which, combined with the `requireExplicitPolicy:0` on the
cross-certificates, is what makes the §6.1.3(d)(2) and §6.1.4 anyPolicy
handling reachable here. None of the nineteen is a CA/Browser Forum OID,
so a validator that special-cases known policy OIDs learns nothing here
and one that implements the actual tree learns a lot.

NON-LATIN NAMES

This is the other reason to vendor Japan. Every GPKI certificate carries
its *distinguished name* in ASCII -- `OU=OfficialStatusCA` -- but the
newer ones also carry a `subjectAltName` of type `directoryName` holding
the same DN in Japanese as UTF8String:

  C=JP, O=日本国政府, OU=官職認証局
  C=JP, O=日本国政府, organizationIdentifier=NTRJP-8000012010038,
        CN=日本政府ルート認証局

So a single certificate holds two parallel DNs, one Latin and one not,
and a name-comparison implementation has to treat the SAN directoryName
as a DN -- with UTF8String components -- rather than as a string. Across
every Name structure in the corpus (subject, issuer, and the
directoryNames inside subjectAltName, cRLDistributionPoints and
authorityKeyIdentifier) there are 240 UTF8String and 116 PrintableString
components, so the mixed-encoding case is the common one here, not the
exception.

The DNs also use `organizationIdentifier` (2.5.4.97) carrying Japan's
corporate number, `NTRJP-8000012010038`. A validator whose DN comparison
only knows the RFC 5280 §4.1.2.4 "standard set" of attribute types has
to fall back to octet comparison for that RDN.

The TSV columns themselves are pure ASCII for this store: every
`subject` and `issuer` decodes cleanly, and nothing was replaced. The
Japanese text lives only in subjectAltName, which the uniform column set
does not carry -- read it out of the PEM if you want it.

WHERE THE DATA COMES FROM, AND WHY IT IS TWO PLACES

Two publication points, both documented by the publisher.

1. The HTTPS download pages. Found by following the GPKI front page
   (https://www.gpki.go.jp/) to each CA's section and then to its
   certificate page -- not by guessing paths:

     https://www.gpki.go.jp/selfcert/self_cert.html   BCA and OSCA
     https://www.gpki.go.jp/selfcert/jgca_cert.html   JGCA
     https://www.gpki.go.jp/selfcert/finger_print.html
                                                      SHA-1 and SHA-256
                                                      for every CA cert

   Those pages link the six files fetched below. The publisher asks you
   to check what you downloaded against the fingerprint page, and also
   publishes the fingerprints in 官報 (the official gazette) and on the
   e-Gov portal, so the fingerprint page is a second channel rather than
   a restatement. VERIFY_SHA256 below holds the fingerprints as that
   page gave them, and this script refuses to write a file whose digest
   does not match.

2. The integrated repository (統合リポジトリ), an X.500 directory, over
   anonymous LDAPv3 on dir2.gpki.go.jp:389, naming context `c=JP`. This
   is where the cross-certificates live: the HTTPS pages publish only
   self-signed and subordinate certificates, so a web-only fetch misses
   every `policyMappings` certificate in GPKI -- that is, all of the
   reason to vendor this store. The repository is authoritative: the
   JGCA subordinate certificates name it in their own
   `authorityInfoAccess` as http://dir2.gpki.go.jp/JGRootCA.crt, which
   is the RFC 5280 §4.2.2.1 pointer, and it serves that URL.

   The repository is read with a hand-rolled LDAP client (`_ldap_search`
   below) because no LDAP library may be added. It is about 200 lines of
   BER and it only has to do an anonymous simple bind and one subtree
   search, so this is less fragile than it sounds.

ACCESS QUIRKS A FUTURE READER WILL HIT

  * dir2.gpki.go.jp HAS NO A RECORD. It is IPv6-only --
    2403:9400:1:201::3 -- so `curl -4`, an IPv4-only container or a
    network without IPv6 egress cannot reach the repository at all, and
    fails with a connection error rather than a DNS error. The HTTPS
    site www.gpki.go.jp is IPv4 and is unaffected. If this script
    reports that the repository is unreachable, check IPv6 first.

  * Attributes must be requested as `cACertificate;binary` and
    `crossCertificatePair;binary`. Without the `;binary` option an X.500
    directory may answer with a string syntax or with nothing.

  * `crossCertificatePair` is not a certificate. It is
    `SEQUENCE { issuedToThisCA [0] Certificate OPTIONAL,
                issuedByThisCA [1] Certificate OPTIONAL }`
    and both halves are usually present, so one attribute value yields
    two certificates -- the pair of mapping certificates in the two
    directions. `_split_pair` unwraps it.

  * The GPKI pages are UTF-8 with a BOM and declare no charset, despite
    this being a Japanese government site where Shift_JIS would be the
    historical guess. They are only read to confirm the links; the
    certificate files themselves are DER.

  * Application CA (アプリケーション認証局) and Application CA 2 were
    GPKI's TLS CAs and are gone: 廃局 ("CA abolished") on 2016-12-20 and
    2019-06-27 respectively, per
    https://www.gpki.go.jp/documents/kakonoca.html, which says the
    archives are now released only through the administrative
    document-disclosure procedure. Their directories still answer with a
    notice page, so a guessed certificate path under /apca2/ returns 404
    because the certificate is not published anywhere, not because the
    path is wrong. Do not go looking for it.

DEPTH

GPKI is a mesh, not a tree -- that is the whole point of a bridge -- so
"depth" is a convenience, not a property of the certificate. It is
computed here by breadth-first search over issuer-DN-to-subject-DN
within the corpus, starting from the self-signed certificates:

  depth 0  self-signed (subject == issuer)
  depth n  issued by a subject that first appears at depth n-1

Where several paths reach a certificate, the shortest wins, so the
bridge's cross-certificates sit at depth 1 and the CAs on the far side
at depth 2. A certificate whose issuer is not in the corpus gets depth
0, which is a sentinel and not a claim that it is a root -- read the
`subject` and `issuer` columns if the distinction matters. Depth is
only ever a sort key and a way to partition the corpus; nothing about
validation should be inferred from it.

As first vendored the split was depth 0: 29, depth 1: 16, depth 2: 10,
and every depth-0 certificate was genuinely self-signed -- the sentinel
case did not arise, because the repository publishes each CA's own
self-signed certificate alongside the cross-certificates naming it. The
29 is large because an X.500 repository is an archive: each of BridgeCA,
OfficialStatusCA and the Ministry of Justice registrar has several
superseded self-signed certificates from past key rollovers, all still
served under the same subject DN.

PROFILE NONCONFORMANCE TO EXPECT

Three certificates -- the Ministry of Justice commercial-registration CA,
`CN=Registrar of Tokyo Legal Affairs Bureau` -- carry
`basicConstraints` WITHOUT the critical bit, which RFC 5280 §4.2.1.9
makes a MUST for a CA certificate. The same three assert
`digitalSignature`, `keyEncipherment` and `dataEncipherment` alongside
`keyCertSign` and `cRLSign`, which is far wider than a CA needs. They
are genuinely published and genuinely in use, so they are the real
article for a conformant-CA-profile test rather than a synthesised
vector. Every other certificate here has critical `basicConstraints`
with `cA=TRUE`, a `keyUsage` including `keyCertSign`, and a
subjectKeyIdentifier.

One certificate is signed with `sha1WithRSAEncryption`: the 2011
BridgeCA self-signed certificate, expired 2021-04-11. Everything else is
`sha256WithRSAEncryption` (51) or `ecdsa-with-SHA384` (3, the JGCA
hierarchy, on secp384r1). No key is weaker than RSA-2048.

A VENDORED CORPUS OF REAL CERTIFICATES EXPIRES

Nine certificates were already outside their validity window when this
was first vendored -- superseded BridgeCA and OfficialStatusCA keys from
2011 and 2014, which the repository keeps so that old signatures stay
verifiable. That is a feature of this corpus, not a defect: an X.500
repository is an archive, so GPKI hands you expired and current
certificates for the same subject DN and a path builder has to choose.
But it means a test that validates against the system clock would start
failing on a date nobody chose. So the TSV carries `not_before` and
`not_after` as Unix seconds and a test pins its own clock and partitions
the corpus by what is in window at that clock. It also carries `sigalg`,
so a certificate signed with an algorithm this workspace does not
implement is distinguished from one that fails to verify.

DETERMINISM

Output is sorted by (depth, SHA-256 fingerprint), never by fetch order
and never by LDAP return order, so an unchanged GPKI produces a
byte-identical file and `--check` can treat any difference as real
drift.

USAGE

  gen.py            fetch and rewrite the fixtures
  gen.py --check    fetch and compare against the committed fixtures,
                    exiting 1 on any difference and printing it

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
import pathlib
import re
import socket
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
AGENT = "pkix-fixture-fetch"
# A corpus that silently shrinks because one request failed would make
# --check report drift that is not drift. Retry before giving up.
ATTEMPTS = 3
BACKOFF_SECONDS = 2.0

# The six files the documented download pages link, with the SHA-256 the
# publisher's own fingerprint page gives for each. A mismatch is either
# tampering or a rotation the fingerprint page has not caught up with;
# either way it stops the run rather than being written out.
#   https://www.gpki.go.jp/selfcert/self_cert.html
#   https://www.gpki.go.jp/selfcert/jgca_cert.html
#   https://www.gpki.go.jp/selfcert/finger_print.html
VERIFY_SHA256 = {
    "https://www.gpki.go.jp/bca/BCAself.der":
        "6049e9398253f9c6c4477d5b990c121c1d686bda0be2457973b2a94d0eb0e20f",
    "https://www.gpki.go.jp/osca/OSCAroot.der":
        "b54db5ab375147951e0e51b6230559d96edb535e7f1180e5ef4319e2ed6d0c1c",
    "https://www.gpki.go.jp/osca/OSCAroot_1.der":
        "fa6336bbc778ca241a59facf07470123426556046c3cbff08ab860b281f55763",
    "https://www.gpki.go.jp/jgca/jgrootca.cer":
        "d7a5514d93f7d53bd27de2051f8e1ff71ca0ac78facfe46a8bcca4589984ae64",
    "https://www.gpki.go.jp/jgca/ossubca.cer":
        "fad90eb633099ecf2bf227d0e4a71cd95773e68b21b6f436508d425b39901275",
    "https://www.gpki.go.jp/jgca/osubca.cer":
        "dabbb7dd7c1186d9cf677b559c29de50fa3dda252bfb6b134a95659444a01458",
}

LDAP_HOST = "dir2.gpki.go.jp"   # IPv6-only: 2403:9400:1:201::3, no A record
LDAP_PORT = 389
LDAP_BASE = "c=JP"
LDAP_ATTRS = ("cACertificate;binary", "crossCertificatePair;binary")


# ---------------------------------------------------------------- fetching


def fetch(url: str) -> bytes | None:
    req = urllib.request.Request(url, headers={"User-Agent": AGENT})
    for attempt in range(1, ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(req, timeout=90) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            # A 4xx is an answer, not a glitch; retrying will not change it.
            if 400 <= e.code < 500:
                print(f"  warn: {url}: HTTP {e.code}", file=sys.stderr)
                return None
            last = f"HTTP {e.code}"
        except (urllib.error.URLError, OSError) as e:
            last = f"{type(e).__name__}: {str(e)[:70]}"
        if attempt < ATTEMPTS:
            time.sleep(BACKOFF_SECONDS * attempt)
    print(f"  warn: {url}: gave up after {ATTEMPTS} attempts: {last}", file=sys.stderr)
    return None


# ------------------------------------------------- minimal LDAPv3 over BER
#
# Only what one anonymous subtree search needs. BER lengths are
# definite-form; tags are the LDAP application tags from RFC 4511 §4.


def _ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(value)) + value


def _int(n: int) -> bytes:
    body = n.to_bytes(max(1, (n.bit_length() // 8) + 1), "big") if n else b"\x00"
    return _tlv(0x02, body)


def _octet(s: str | bytes) -> bytes:
    return _tlv(0x04, s.encode() if isinstance(s, str) else s)


def _header(buf: bytes, off: int) -> tuple[int, int, int]:
    """(tag, header length, value length) of the TLV starting at off."""
    tag = buf[off]
    n = buf[off + 1]
    hlen = 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(buf[off + 2 : off + 2 + k], "big")
        hlen = 2 + k
    return tag, hlen, n


def _next(buf: bytes, off: int) -> tuple[int, bytes, int]:
    """(tag, value, offset past this TLV)."""
    tag, hlen, n = _header(buf, off)
    return tag, buf[off + hlen : off + hlen + n], off + hlen + n


def _ldap_search(host, port, base, attrs, timeout=90):
    """Anonymous LDAPv3 whole-subtree search. Yields (dn, {attr: [values]}).

    The filter is a hard-coded `(objectClass=*)` presence test, which is
    all this corpus needs; `attrs` does the selecting.
    """
    sock = socket.create_connection((host, port), timeout)
    sock.settimeout(timeout)
    try:
        # BindRequest [APPLICATION 0]: version 3, empty DN, simple [0] "".
        bind = _tlv(0x60, _int(3) + _octet("") + _tlv(0x80, b""))
        sock.sendall(_tlv(0x30, _int(1) + bind))
        resp = sock.recv(4096)
        if not resp:
            raise RuntimeError("the directory closed the connection on bind")

        # SearchRequest [APPLICATION 3]: wholeSubtree(2), neverDerefAliases(0),
        # no size or time limit, typesOnly FALSE, present filter [7].
        req = _tlv(
            0x63,
            _octet(base)
            + _tlv(0x0A, bytes([2]))
            + _tlv(0x0A, bytes([0]))
            + _int(0)
            + _int(0)
            + _tlv(0x01, b"\x00")
            + _tlv(0x87, b"objectClass")
            + _tlv(0x30, b"".join(_octet(a) for a in attrs)),
        )
        sock.sendall(_tlv(0x30, _int(2) + req))

        buf = b""
        while True:
            # Frame exactly one LDAPMessage before parsing it.
            while True:
                if len(buf) >= 2:
                    try:
                        _, hlen, n = _header(buf, 0)
                        if len(buf) >= hlen + n:
                            break
                    except IndexError:
                        pass
                chunk = sock.recv(65536)
                if not chunk:
                    # A close before SearchResultDone truncates the result.
                    # Yielding what arrived would shrink the corpus silently and
                    # read downstream as the repository holding fewer
                    # certificates, so the caller retries this instead.
                    raise RuntimeError("the directory closed the connection mid-search")
                buf += chunk
            _, hlen, n = _header(buf, 0)
            msg, buf = buf[hlen : hlen + n], buf[hlen + n :]

            _, _, off = _next(msg, 0)           # messageID
            op, body, _ = _next(msg, off)
            if op == 0x65:                      # SearchResultDone
                return
            if op != 0x64:                      # not a SearchResultEntry
                continue
            _, dn, off2 = _next(body, 0)
            _, attrseq, _ = _next(body, off2)
            out: dict[str, list[bytes]] = {}
            ao = 0
            while ao < len(attrseq):
                _, attr, ao = _next(attrseq, ao)
                _, name, no = _next(attr, 0)
                _, vals, _ = _next(attr, no)
                vo = 0
                collected = []
                while vo < len(vals):
                    _, v, vo = _next(vals, vo)
                    collected.append(v)
                out[name.decode("utf-8", "replace")] = collected
            yield dn.decode("utf-8", "replace"), out
    finally:
        sock.close()


def _split_pair(blob: bytes) -> list[bytes]:
    """crossCertificatePair -> the DER certificates it wraps.

    SEQUENCE { issuedToThisCA [0] Certificate OPTIONAL,
               issuedByThisCA [1] Certificate OPTIONAL }
    Both halves are normally present, giving the mapping certificate in
    each direction.
    """
    out = []
    try:
        tag, seq, _ = _next(blob, 0)
    except (IndexError, ValueError):
        return out
    if tag != 0x30:
        return out
    off = 0
    while off < len(seq):
        try:
            tag, hlen, n = _header(seq, off)
        except IndexError:
            break
        if tag in (0xA0, 0xA1):
            out.append(seq[off + hlen : off + hlen + n])
        off += hlen + n
    return out


# ------------------------------------------------------------ certificates


def openssl(args: list[str], data: bytes) -> bytes:
    r = subprocess.run(["openssl", *args], input=data, capture_output=True)
    if r.returncode != 0:
        raise RuntimeError(f"openssl {' '.join(args)}: {r.stderr.decode()[:200]}")
    return r.stdout


def text(der: bytes) -> str:
    return openssl(
        ["x509", "-inform", "DER", "-noout", "-text", "-nameopt", "utf8"], der
    ).decode("utf-8", "replace")


def field(der: bytes, flag: str) -> str:
    v = openssl(
        ["x509", "-inform", "DER", "-noout", flag, "-nameopt", "utf8"], der
    ).decode("utf-8", "replace")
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


def to_pem(der: bytes) -> str:
    b = base64.b64encode(der).decode()
    body = "\n".join(b[i : i + 64] for i in range(0, len(b), 64))
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----"


def assign_depths(certs: list[dict]) -> None:
    """Breadth-first depth over issuer-DN-to-subject-DN. See DEPTH above."""
    by_subject: dict[str, list[dict]] = {}
    for c in certs:
        by_subject.setdefault(c["subject"], []).append(c)

    frontier = []
    for c in certs:
        if c["subject"] == c["issuer"]:
            c["depth"] = 0
            frontier.append(c)
        else:
            c["depth"] = None

    depth = 0
    while frontier:
        depth += 1
        nxt = []
        subjects = {c["subject"] for c in frontier}
        for c in certs:
            if c["depth"] is None and c["issuer"] in subjects:
                c["depth"] = depth
                nxt.append(c)
        frontier = nxt

    # Issuer not in the corpus: sentinel 0, not a claim of rootness.
    for c in certs:
        if c["depth"] is None:
            c["depth"] = 0


def describe(der: bytes) -> dict:
    t = text(der)
    not_before, not_after = validity_unix(der)
    sigalg = re.search(r"Signature Algorithm:\s*(\S+)", t)
    return {
        "der": der,
        "sha256": hashlib.sha256(der).hexdigest(),
        "subject": field(der, "-subject"),
        "issuer": field(der, "-issuer"),
        "mappings": has_policy_mappings(t),
        "policies": policy_oids_from_der(der),
        "not_before": not_before,
        "not_after": not_after,
        "sigalg": sigalg.group(1) if sigalg else "",
    }


def collect() -> list[dict]:
    found: dict[str, dict] = {}

    def add(der: bytes, where: str) -> None:
        if der[:1] != b"\x30":
            print(f"  warn: {where}: not DER, skipped", file=sys.stderr)
            return
        digest = hashlib.sha256(der).hexdigest()
        if digest in found:
            return
        try:
            found[digest] = describe(der)
        except RuntimeError as e:
            print(f"  warn: {where}: {e}", file=sys.stderr)

    # 1. The documented HTTPS download pages, fingerprint-checked.
    for url, want in VERIFY_SHA256.items():
        der = fetch(url)
        if der is None:
            raise SystemExit(f"error: {url} could not be fetched")
        got = hashlib.sha256(der).hexdigest()
        if want is not None and got != want:
            raise SystemExit(
                f"error: {url}\n"
                f"  the publisher's fingerprint page gives {want}\n"
                f"  what was downloaded digests to    {got}\n"
                "  Check https://www.gpki.go.jp/selfcert/finger_print.html;\n"
                "  a rotation needs VERIFY_SHA256 updated, not bypassed."
            )
        add(der, url)
    web_count = len(found)

    # 2. The integrated repository, where the cross-certificates are.
    entries = None
    for attempt in range(1, ATTEMPTS + 1):
        try:
            entries = list(_ldap_search(LDAP_HOST, LDAP_PORT, LDAP_BASE, LDAP_ATTRS))
            break
        except (OSError, RuntimeError) as e:
            last = f"{type(e).__name__}: {str(e)[:80]}"
            if attempt < ATTEMPTS:
                time.sleep(BACKOFF_SECONDS * attempt)
    if entries is None:
        raise SystemExit(
            f"error: the GPKI integrated repository at "
            f"ldap://{LDAP_HOST}:{LDAP_PORT} did not answer in {ATTEMPTS} "
            f"attempts: {last}\n"
            "  That host is IPv6-only (2403:9400:1:201::3, no A record).\n"
            "  Check IPv6 egress before concluding the repository is down."
        )
    for dn, attrs in entries:
        for name, values in attrs.items():
            for v in values:
                if name.startswith("crossCertificatePair"):
                    for der in _split_pair(v):
                        add(der, f"{dn} {name}")
                else:
                    add(der=v, where=f"{dn} {name}")

    certs = list(found.values())
    assign_depths(certs)
    certs.sort(key=lambda c: (c["depth"], c["sha256"]))
    print(
        f"  {web_count} from the download pages, "
        f"{len(certs) - web_count} more from the repository",
        file=sys.stderr,
    )
    return certs


def render(certs: list[dict]) -> tuple[str, str]:
    pem = "\n".join(to_pem(c["der"]) for c in certs) + "\n"
    lines = ["\t".join(COLUMNS)]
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
                ]
            )
        )
    return pem, "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="compare against the committed fixtures")
    args = ap.parse_args()

    certs = collect()
    pem, tsv = render(certs)
    files = {
        "jp-gpki-cas.pem": pem.encode(),
        "jp-gpki-cas.tsv": tsv.encode(),
    }

    if args.check:
        drifted = []
        for name, want in files.items():
            path = HERE / name
            if not path.exists():
                drifted.append(f"{name}: not committed")
            elif path.read_bytes() != want:
                old = path.read_bytes().decode("utf-8", "replace").splitlines()
                new = want.decode("utf-8", "replace").splitlines()
                drifted.append(
                    f"{name}: differs from the published data "
                    f"({len(old)} committed lines, {len(new)} published)"
                )
        if drifted:
            print("Japanese GPKI data has drifted from the committed fixtures:", file=sys.stderr)
            for d in drifted:
                print(f"  {d}", file=sys.stderr)
            print(
                "\nRe-run this script without --check, read the jp-gpki-cas.tsv\n"
                "diff, and commit it. A CA rotation is a reviewed change, not a\n"
                "failure.",
                file=sys.stderr,
            )
            return 1
        print(f"Japanese GPKI matches the committed fixtures ({len(certs)} CA certificates)")
        return 0

    for name, data in files.items():
        (HERE / name).write_bytes(data)
    by_depth: dict[int, int] = {}
    for c in certs:
        by_depth[c["depth"]] = by_depth.get(c["depth"], 0) + 1
    mapped = sum(1 for c in certs if c["mappings"] == "yes")
    print(
        f"{len(certs)} CA certificates: "
        + ", ".join(f"depth {d}: {n}" for d, n in sorted(by_depth.items()))
    )
    print(f"{mapped} of {len(certs)} carry policyMappings")
    return 0


if __name__ == "__main__":
    sys.exit(main())
