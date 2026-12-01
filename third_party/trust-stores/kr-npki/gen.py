#!/usr/bin/env python3
"""Vendor South Korea's national PKI roots and CAs as a policy-constraint corpus.

South Korea throughout: the Republic of Korea, C=KR. The DPRK (C=KP)
publishes no PKI this corpus or any of the other 28 stores contains.
Worth stating because the certificates themselves do not: their subjects
read `O = Government of Korea` and `CN = GPKIRootCA`, unqualified, so
`C = KR` is the only field that settles it.

WHO PUBLISHES THIS

행정전자서명 인증관리센터 -- the Government Public Key Infrastructure
Certificate Management Centre, run by the Ministry of the Interior and
Safety (행정안전부) and operated by KLID -- publishes the Republic of
Korea's administrative digital signature PKI at https://www.gpki.go.kr/
(`.go.kr` being the ROK government's own domain). That
PKI, GPKI, issues to government officials, government organisations
(기관 전자관인, the electronic official seal), government servers and
G-SSL, through a registration-authority process: no end-entity
certificate here is obtainable by download, so this corpus is CA
certificates only.

The directory is named `kr-npki` because the store spans the two
national hierarchies the ROK runs -- not two countries. GPKI is the
government one. NPKI -- the accredited (공인) PKI whose root is KISA's,
run by the Korea Internet & Security Agency -- is the civilian one, and
two KISA roots arrive here inside GPKI's own trust list.

NPKI is industry usage rather than the statutory name. Korean sources
say 공인인증서, and the legal instrument that ended it speaks of the
"certified digital signature system"; one academic treatment argues that
is the only precise term. NPKI is kept here because it is what the
certificates and the tooling are called in English, with this note so
the imprecision is deliberate.

THAT REGIME IS OVER. The amended Electronic Signature Act, Act No.
17354, passed Korea's National Assembly in May 2020 and took effect on
10 December 2020, ending the accredited certificate's superior legal
standing -- the stated reason being that its privileged status had
stopped institutions from adopting anything else. So the accredited
hierarchy this store collects is a historical artefact, which is why
every accredited-CA certificate in it is expired and the newest expires
in 2020. That is the shape of the thing, not a gap in the collection.

The successor regime, 전자서명인증사업자 (electronic signature
certification providers), is NOT in this store. Whether it is worth
adding is tracked separately; it is a different corpus and should not
inherit this one's assumptions.

WHY THIS CORPUS IS WORTH VENDORING

Two reasons, and neither is policy mapping -- Korea does not use it.

First, `policyConstraints` with `requireExplicitPolicy:0`. All six
subordinate CAs carry it, critical, with a skip of zero, which means
every path through them must end with a non-empty valid_policy_tree
starting at the certificate immediately below the root. RFC 5280 §6.1.3
and §6.1.5 then actually bite: a validator that ignores
`certificatePolicies`, or that treats the policy tree as advisory,
accepts paths it must reject. There is no `policyMappings` and no
`nameConstraints` anywhere in this store, so it isolates the
require-explicit-policy mechanism from the mapping mechanism -- which is
useful precisely because the Japanese bridge corpus (`jp-gpki`) tangles
the two together.

Thirteen of the fourteen distinct policy OIDs are on Korea's national
arc, `1.2.410.100001.x`: `1.2.410.100001.2.1.1` through `.2.1.6`,
`.2.2.1`, `.2.2.2`, and `1.2.410.100001.5.3.1.{1,3,5,7,9}`. None of them
is a CA/Browser Forum OID. The fourteenth is anyPolicy, on one
certificate -- which matters here precisely because of the
`requireExplicitPolicy:0` above: anyPolicy in a path that must produce
an explicit policy is the §6.1.3(d)(2) case, and getting it wrong in
either direction changes the answer.

Second, and more bluntly: these are old government roots that predate
current profile norms, and several of them fail a conformant-CA profile.
See PROFILE NONCONFORMANCE below. That is the point of vendoring them.

NAMES ARE ASCII HERE -- DO NOT EXPECT OTHERWISE

Worth stating because it is the opposite of what a Korean national PKI
suggests, and the opposite of what the Japanese store does. Every
subject and issuer DN in this corpus is pure ASCII: `C=KR,
O=Government of Korea, OU=GPKI, CN=CA131100001`. No certificate here
carries a `subjectAltName` at all, so there is no Hangul anywhere in
the corpus and nothing to mis-decode. The DN components are 60
UTF8String and 28 PrintableString, so the UTF8String encoding is used
for ASCII content -- which is itself worth a test, since a DN comparison
that short-circuits on matching ASN.1 string types will get the right
answer for the wrong reason, and RFC 5280 §7.1 requires PrintableString
and UTF8String to compare equal after the LDAP StringPrep profile.

The *web pages* are a different matter: www.gpki.go.kr is EUC-KR
throughout and declares `charset=euc-kr`. This script decodes the
scraped pages as EUC-KR explicitly. Decoding them as UTF-8 raises
UnicodeDecodeError; decoding them as Shift_JIS or EUC-JP succeeds and
produces plausible-looking Chinese characters, which is the worst
failure mode available -- so do not let the decode fall back.

WHERE THE DATA COMES FROM

Three publication points, all documented pages on the publisher's own
site, reached by navigation rather than by guessing paths. The trail is
https://www.gpki.go.kr/ -> 인증서안내 (certificate guidance) ->
인증서 종류 및 용도, which is:

  .../jsp/certInfo/certIntro/certKind/searchCertkind.jsp
      the index. Its two "자세히 보기" buttons are the only route to the
      certificates, and neither appears in the site's own sitemap.jsp.

  .../jsp/certInfo/certIntro/certKind/searchCertkind_detail.jsp
      ROOT_PAGE below. "현, 최상위 인증기관 인증서 보기" -- the current
      root CA certificates, with issue date, expiry, key algorithm and a
      published SHA-1 fingerprint for each. Links three roots.

  .../jsp/certInfo/certIntro/certKind/searchCertkind_download.jsp
      CA_PAGE below. "현, 인증기관 인증서 보기" -- the CA certificates
      one level below the root. Links 25 files.

  .../jsp/certInfo/certIntro/certKind/searchCertkind_1.jsp
      CTL_URL's home: 인증서 폐지 목록, which links the root's
      Certificate Trust List and its Authority Revocation List.

This script scrapes the two certificate pages for their
`/upload/download/...` links rather than hard-coding them, so that a
certificate the publisher adds or withdraws shows up as reviewable drift
instead of as a silently stale list. VERIFY_SHA1 holds the three root
fingerprints as the root page printed them, and the script refuses to
write a root whose SHA-1 does not match.

THE TRUST LIST IS WHERE THE ROOTS ACTUALLY COME FROM

https://www.gpki.go.kr/upload/crl/CTL/ctl.zip is GPKIRootCA1's
Certificate Trust List. It is a PKCS#7 SignedData whose content type is
`1.3.6.1.4.1.311.10.1` -- Microsoft's `szOID_CTL`, not an RFC 5280 or
ETSI structure -- carrying a sequence of SHA-256 subject identifiers and
an identifier OID on the Korean arc `1.2.410.200004.8.1.1.1`, with a
three-month validity. The identifiers themselves are only hashes, so
they are not useful here; what *is* useful is that the SignedData's
`certificates` field carries five complete root CA certificates:

  CN=GPKIRootCA1   (2011-2031, the current government root)
  CN=GPKIRootCA    (2008-2028, the previous one, still in window)
  CN=Root CA       (2009-2014, expired)
  CN=KISA RootCA 1 (2005-2025, expired)
  CN=KISA RootCA 4 (2010-2030, the NPKI root)

That is the only route this script found to the two KISA roots, and it
is also the only working route to two of the three roots the root page
links (see below). So the CTL is the only route, not a bonus.

ACCESS QUIRKS A FUTURE READER WILL HIT

  * SOFT 404s. This site answers a missing file with HTTP 200, an
    `EUC-KR` HTML page of exactly 3296 bytes, and no error anywhere. A
    generator that trusts the status code writes an HTML error page into
    the corpus as if it were a certificate. So `_payload` below checks
    for DER (0x30), ZIP (`PK`) or gzip (0x1f8b) magic and treats
    anything else as absent. Do not relax that check.

    This is not a rare edge: of the 25 files CA_PAGE links, 19 are soft
    404s, and all 19 are byte-identical. The dead ones are the legacy
    `CAnnnnnnnnn.cer` links and the `Cert_27nn.zip` links, and the
    `Cert_27nn` numbers are the serial numbers that appear as revoked in
    the root's own ARL -- 2714, 2715 and 2716 are all in it. So the
    publisher withdrew the files for revoked CAs and left the links on
    the page. Two of the three roots on ROOT_PAGE -- `RootCA.zip` and
    `GPKIRootCA.zip` -- are soft 404s too, which is why the CTL matters.

  * `ctl.zip` IS NOT A ZIP. It is gzip, wrapping a single member named
    `ctl.stl`, and it is served as `Content-Type: application/zip`. The
    ARL alongside it, `arl.zip`, is likewise gzip wrapping `arl.crl`.
    The CA certificate files under `/upload/download/` *are* real ZIP
    archives, each holding one DER certificate -- named `.der` in two of
    them and `.cer` in the other four. `_payload` sniffs the magic
    rather than trusting any of that.

  * No certificate in this corpus has an `authorityInfoAccess`
    extension, so there is no RFC 5280 §4.2.2.1 pointer to follow and no
    authoritative route to more CAs. Six carry `cRLDistributionPoints`.
    What the pages link is all there is.

  * www.gpki.go.kr's front page is a frameset that redirects by
    `window.location.href` in JavaScript, and the whole navigation is
    `javascript:goAction(...)`, so a link-following crawler sees almost
    nothing. The four `.jsp` paths above are stable and are fetched
    directly.

WHAT IS NOT HERE, AND WHY

KISA's own portal at https://rootca.kisa.or.kr/ is reachable, and this
file used to call it "the authoritative publisher for NPKI". It is not,
and its own title says so: 전자서명 통합지원포털, "Electronic Signature
Integrated Support Portal". That is the SUCCESSOR regime's name --
전자서명, electronic signature -- and not the accredited one, 공인인증.
Whatever it serves, it was never going to be the hierarchy this store
collects, which the Electronic Signature Act abolished in 2020.

So the 500s recorded below are a real outage and beside the point. The
earlier diagnosis on this file was right about the symptom and wrong
about what the symptom was blocking.

Measured 2026-11-30, with the controls that make it readable:

  /api/trust-list/trust-list/latest        500
  /api/trust-list/cert/paged               500
  /api/trust-list/trust-list/{id}/download 500
  /api/esp/list                            401
  /api/definitely-not-a-real-endpoint      401   <- control
  /notapi/zzz                              404   <- control

A blanket security filter covers `/api/**`, so a 401 says nothing about
whether a route exists; two invented paths return it too. What IS
informative is that the trust-list endpoints answer 500 rather than 401:
they are exempt from that filter, so they are meant to be public, and
they fail inside. Public data behind a broken backend, everything else
behind authentication.

It is a Vue
single-page application; its certificate data comes from a JSON API
under `/api/trust-list/...`, with endpoints including
`/api/trust-list/trust-list/latest`, `/api/trust-list/rootca` and
`/api/trust-list/cert/paged`, plus per-certificate download endpoints
`/api/trust-list/trust-list/{id}/download`. Those names are read out of
the portal's own JavaScript bundle, not guessed. They were not fetched,
so the NPKI certificates beyond the two KISA roots in the CTL are not
vendored here. If that portal is to be added, those are the endpoints to
start from.

The legacy KISA site paths that search engines still index --
`https://www.rootca.or.kr/kor/accredited/accredited03_01View.jsp` and
`http://rootca.kisa.or.kr/kcac/jsp/kcac_1010_list.jsp` -- return 404.
That is evidence those paths are retired, not that the data is gone; the
SPA API above replaced them.

Those endpoints were tried on 2026-11-30 and every one of them answers
500, including the per-certificate `/download` shape above for several
ids. `/api/trust-list/rootca` and `/api/trust-list/trust-list/{id}`
answer 404, which says the routes exist and the backend throws rather
than the paths being wrong. The body is Spring's generic
`{"errorCode":500,"errorMessage":"Internal Server Error"}` and the
response carries an `X-Request-Id`, so the application is reached and
fails inside -- not the 403, redirect or WAF interstitial a
geo-restriction produces. The portal's own index answers 200.

The maintainer could not reach it from an ordinary web browser either,
which rules out both this sandbox's egress specifically and a session
the single-page application establishes that `curl` does not, since a
browser *is* that application. KISA's API is broken for outside
callers. Nothing here needs retrying from a different address.

ONE ACCREDITED NPKI ROOT IS ALREADY IN THE CORPUS, from a different
publisher: Adobe's AATL carries KICA_ROOT_CA, whose `OU=AccreditedCA`
marks it as one of the accredited civilian CAs this store says it
lacks. It is self-signed, valid 2018-07-18 to 2038-07-18, signed
sha256WithRSAEncryption, and is pinned by fingerprint because a DN
names several different certificates across these stores:

  sha256 24:C3:BA:46:A5:CC:B4:81:F3:16:F3:FD:25:19:E1:4D:
         49:0A:30:18:F0:7E:68:6D:87:24:C2:D3:DE:D9:EB:8D
         third_party/trust-stores/adobe-aatl/adobe-aatl-cas.pem

It does NOT carry the 1.2.410.100001.x national policy OIDs, so it adds
a root without adding the policy shape that makes this store
interesting. Of the other accredited CAs -- CrossCert, KOSCOM,
TradeSign, yessign/KFTC, Signgate, Initech, NCASign -- none appears
anywhere in the vendored corpus, checked by name across all 29 stores.

DEPTH

  depth 0  self-signed (subject == issuer): the five roots
  depth 1  issued by a depth-0 subject: the six subordinate CAs

This is a strict two-level hierarchy -- no bridge, no cross-certificates
-- so depth is unambiguous, computed by breadth-first search over
issuer-DN-to-subject-DN. A certificate whose issuer is not in the corpus
would get depth 0 as a sentinel; as first vendored that case did not
arise. All six subordinate CAs are issued by GPKIRootCA1 and carry
`basicConstraints` `cA=TRUE, pathlen:0`, so no third level can exist
under them.

PROFILE NONCONFORMANCE TO EXPECT

This is the part worth reading. These are genuinely published, in-use
certificates, so they are the real article for a conformant-CA-profile
test rather than a synthesised vector.

  * KISA RootCA 1 and KISA RootCA 4 CARRY NO `keyUsage` EXTENSION AT
    ALL. RFC 5280 §4.2.1.3 makes it a MUST for a certificate whose
    public key validates signatures on other certificates, which a root
    CA's does by definition. KISA RootCA 4 is not expired, so this is a
    current defect and not a historical one. A validator that requires
    `keyCertSign` before using a certificate as an issuer will reject
    both of Korea's NPKI roots; one that treats an absent `keyUsage` as
    "all usages permitted", which is the conventional reading, will
    accept them. This corpus does not settle which is right -- it just
    guarantees the case is reachable with real data.

  * GPKIRootCA (2008-2028, still in window) asserts `digitalSignature`,
    `keyEncipherment`, `keyAgreement`, `keyCertSign` and `cRLSign`
    together. `keyEncipherment` and `keyAgreement` on a root CA are
    meaningless and §4.2.1.3's profile does not contemplate them.

  * Three certificates are signed with `sha1WithRSAEncryption`:
    GPKIRootCA, KISA RootCA 1 and `CN=Root CA`. GPKIRootCA's notAfter is
    2028, so a SHA-1 signature is live in this corpus, not merely
    archived. The other eight are `sha256WithRSAEncryption`. Every key
    is RSA; there is no ECDSA anywhere, so unlike `jp-gpki` this store
    exercises no elliptic-curve path.

  * `CN=Root CA` is the whole common name of a national root. A
    validator or a UI that assumes a root's CN identifies it
    distinguishably is wrong here, and the DN is only made unique by its
    `O` and `OU`.

Everything else holds: all eleven have critical `basicConstraints` with
`cA=TRUE`, all eleven have a `subjectKeyIdentifier`, and nothing has
`cA=FALSE`.

A VENDORED CORPUS OF REAL CERTIFICATES EXPIRES

Two certificates were already outside their validity window when this
was first vendored: `CN=Root CA` (expired 2014-12-23) and KISA RootCA 1
(expired 2025-08-24, i.e. recently, which makes it the interesting one
-- a test pinned to a clock before that date sees a valid NPKI root and
after it sees an expired one). Two more, CA128200001 and CA128200002,
have a notBefore in August 2026, so a clock pinned earlier than that
sees them as not yet valid. Both subordinate-CA generations are present
simultaneously.

So a test that validates against the system clock would start failing on
a date nobody chose. The TSV carries `not_before` and `not_after` as
Unix seconds and a test pins its own clock and partitions the corpus by
what is in window at that clock. It also carries `sigalg`, so a
certificate signed with an algorithm this workspace does not implement
is distinguished from one that fails to verify.

Note also that every subordinate CA's notAfter is clamped to its
issuer's: all six expire no later than GPKIRootCA1's 2031-08-03.

DETERMINISM

Output is sorted by (depth, SHA-256 fingerprint), never by fetch order
and never by the order the pages happen to link things, so an unchanged
GPKI produces a byte-identical file and `--check` can treat any
difference as real drift.

USAGE

  gen.py            fetch and rewrite the fixtures
  gen.py --check    fetch and compare against the committed fixtures,
                    exiting 1 on any difference and printing it

`--check` exists so the drift job and the generator cannot disagree
about where the data comes from. A certificate authority rotating a CA
is not a repository bug, so drift is a reviewed diff rather than a
failure to paper over: re-run without --check, read what moved, commit.

Note that the CTL is reissued every three months, so its *bytes* change
routinely while the five certificates inside it do not. This script
keeps only the certificates, never the CTL itself, so a reissue does not
show up as drift.
"""

import argparse
import base64
import calendar
import datetime
import gzip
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
AGENT = "pkix-fixture-fetch"
# A corpus that silently shrinks because one request failed would make
# --check report drift that is not drift. Retry before giving up.
ATTEMPTS = 3
BACKOFF_SECONDS = 2.0
SITE = "https://www.gpki.go.kr"
PAGE_ENCODING = "euc_kr"   # declared by the pages; never fall back

ROOT_PAGE = f"{SITE}/jsp/certInfo/certIntro/certKind/searchCertkind_detail.jsp"
CA_PAGE = f"{SITE}/jsp/certInfo/certIntro/certKind/searchCertkind_download.jsp"
CTL_URL = f"{SITE}/upload/crl/CTL/ctl.zip"

# SHA-1 fingerprints as ROOT_PAGE prints them, for the three roots it
# links, keyed by the CN the page gives alongside each. Two of the three
# files are soft 404s and those roots arrive from the CTL instead, so
# these are checked against the whole collected corpus at the end rather
# than against a particular download -- which also proves the CTL really
# did supply what the page promises.
VERIFY_SHA1 = {
    "Root CA": "b9cd0cf69835eabf3f137f2049e4c924878477db",
    "GPKIRootCA": "4a100ac6c0050435a75a4fdd96d611b707348ba9",
    "GPKIRootCA1": "7612ed9e49b365b4dad3120c01e603748dae8cf0",
}

# Certificate Transparency, reached through crt.sh, is the second source
# this script uses, and the only one that yields the NPKI accredited CAs.
# See WHERE THE ACCREDITED CAs COME FROM.
CRTSH = "https://crt.sh/?d={}"
# crt.sh answers 502 under load far more often than GPKI does, so it gets
# its own retry budget rather than the shared ATTEMPTS.
CRTSH_ATTEMPTS = 6
CRTSH_BACKOFF_SECONDS = 6.0

# crt.sh certificate id -> (SHA-256 of the DER, subject CN, issuer CN).
# Generated from the fetched certificates, never hand-transcribed.
CT_PINS: dict[int, tuple[str, str, str]] = {
      12722613: ("956057517ff3bb35049342288c1c9dce852daca652b465e9747253b5f93b1f5e",
                 "CertRSA01",
                 "CertRSA01"),  # self-signed root
           151: ("6fdb3f76c8b801a75338d8a50a7c02879f6198b57e594d318d3832900fedcd79",
                 "KISA RootCA 1",
                 "KISA RootCA 1"),  # self-signed root
        848375: ("8fdd298d1c93b22bfc42aab1c3a15f0d01832ca0a1aef28d5680f06e6c7fd4ef",
                 "KISA RootCA 3",
                 "KISA RootCA 3"),  # self-signed root
     175283344: ("a002ff556c601863b08b9aa33a8e6666e97e72bbe552f66eb9f2395c68c7bc98",
                 "KISA RootCA 4",
                 "KISA RootCA 4"),  # self-signed root
           529: ("473079ba58463e56e8101a7cf15ad37d7bce94516e97d1464a5f55a6e42b695f",
                 "CrossCert Class 1 Server CA",
                 "KISA RootCA 1"),
      12517435: ("b54ed8f899202d89dac16a66994c736720c9737db5bd64cf9309ddb96a70b7e0",
                 "CrossCert Class 2 Server CA",
                 "KISA RootCA 1"),
         16036: ("c661cb8d29bc9ca511db9d44377bdc638615840a182b996e0f276a2c1f62941e",
                 "CrossCert Server Authority CA",
                 "KISA RootCA 1"),
      12722685: ("f200155ac4066b62ce708e706fc75bc0b76098fb852174c4237dcc92802f9207",
                 "CrossCertCA",
                 "CertRSA01"),
      12724135: ("d1717b6bf25f0063eca79fdf523b8a3d07f7fea4791e17adc277c7485112da54",
                 "NCASign CA",
                 "CertRSA01"),
      12729368: ("d5d1fd46eda10892db7fed42f4285ba6238e5cb7ace6971430352a5fac1f4ce5",
                 "NCASignCA",
                 "KISA RootCA 1"),
      12724785: ("6b24a73eb6d7725cd9cfa74d038f3295d33867f86a7efe5746f998450da9a318",
                 "SignKorea CA",
                 "KISA RootCA 1"),
      12725838: ("275d74f432b613269738744d51da94166c7e62f176d860050f84360dfb305448",
                 "SignKorea CA",
                 "CertRSA01"),
          3781: ("c87aefe865a0a8b93a9032d51935dc29ab480c7cc60c4b35b5eca52c4d8bb324",
                 "SignKorea mCA",
                 "KISA RootCA 1"),
       1000987: ("88c274840638cc0b2c8acfdad6f9594eca423c197a39032a40c45f603c69f04a",
                 "TradeSignCA",
                 "KISA RootCA 1"),
      12722614: ("b085f9f0bb784e38d8e0a1883333f4f804e32a91582cda840584a1adb65234b3",
                 "signGATE CA",
                 "CertRSA01"),
      12723067: ("318616e7910ced51f99d20cc3eb554eda36c4500814d7416b9d866db45742719",
                 "yessignCA",
                 "CertRSA01"),
      12723094: ("7c48fd35f6aba2b1980e0dc0c041befa56a01d805a45a27df44eecf182f4d881",
                 "yessignCA",
                 "KISA RootCA 1"),
}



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


def crtsh(cert_id: int) -> bytes | None:
    """Fetch one certificate from crt.sh by id and check it against its pin.

    The pin is what makes a third-party aggregator usable as a fixture
    source: crt.sh is trusted to deliver bytes, not to say what they are.
    A certificate whose SHA-256 does not match CT_PINS is discarded, so a
    compromised or confused mirror cannot quietly substitute one CA for
    another.
    """
    want, cn, _issuer = CT_PINS[cert_id]
    url = CRTSH.format(cert_id)
    req = urllib.request.Request(url, headers={"User-Agent": AGENT})
    last = "no attempt made"
    for attempt in range(1, CRTSH_ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                body = r.read()
        except urllib.error.HTTPError as e:
            # Unlike GPKI, a 4xx here is NOT an answer. crt.sh returns 404
            # under load for certificates that demonstrably exist -- ids
            # 151 and 529 both 404'd on one run and delivered on the next
            # -- so every status is retried and only the pin decides what
            # a response is worth.
            last = f"HTTP {e.code}"
        except (urllib.error.URLError, OSError) as e:
            last = f"{type(e).__name__}: {str(e)[:70]}"
        else:
            if b"BEGIN CERTIFICATE" not in body:
                # A 200 carrying an error page, which crt.sh also does.
                last = f"200 but not a certificate ({len(body)} bytes)"
            else:
                der = openssl(["x509", "-outform", "DER"], body)
                got = hashlib.sha256(der).hexdigest()
                if got != want:
                    raise SystemExit(
                        f"error: crt.sh id {cert_id} ({cn}) is not the pinned\n"
                        f"  certificate.\n"
                        f"    expected sha256 {want}\n"
                        f"    received sha256 {got}\n"
                        "  Do not update the pin to match. A crt.sh id is stable;\n"
                        "  a changed certificate under one means the id was reused\n"
                        "  or the response is not what it claims. Re-derive the id."
                    )
                return der
        if attempt < CRTSH_ATTEMPTS:
            time.sleep(CRTSH_BACKOFF_SECONDS * attempt)
    print(f"  warn: {url} ({cn}): gave up after {CRTSH_ATTEMPTS}: {last}", file=sys.stderr)
    return None


def page(url: str) -> str:
    """Fetch a site page and decode it as EUC-KR. See NAMES ARE ASCII HERE."""
    raw = fetch(url)
    if raw is None:
        raise SystemExit(f"error: {url} could not be fetched")
    try:
        return raw.decode(PAGE_ENCODING)
    except UnicodeDecodeError as e:
        raise SystemExit(
            f"error: {url} did not decode as {PAGE_ENCODING}: {e}\n"
            "  The publisher may have re-encoded the site. Do not guess another\n"
            "  codec -- Shift_JIS and EUC-JP both 'succeed' here and produce\n"
            "  plausible mojibake."
        )


def download_links(html: str) -> list[str]:
    """The /upload/download/... links a certificate page carries, deduped."""
    seen = []
    for href in re.findall(r'href="([^"]+)"', html):
        if "/upload/download/" in href and href not in seen:
            seen.append(href)
    return seen


def _payload(blob: bytes, where: str) -> list[bytes]:
    """DER certificates inside a fetched file, by magic. See SOFT 404s.

    Accepts a bare DER certificate, a ZIP holding certificates, or gzip
    wrapping either. Anything else -- notably this site's 3296-byte HTML
    soft 404 -- yields nothing and is reported.
    """
    if blob[:2] == b"\x1f\x8b":
        try:
            blob = gzip.decompress(blob)
        except (OSError, EOFError) as e:
            print(f"  warn: {where}: bad gzip: {e}", file=sys.stderr)
            return []
    if blob[:1] == b"\x30":
        return [blob]
    if blob[:2] == b"PK":
        out = []
        try:
            with zipfile.ZipFile(io.BytesIO(blob)) as z:
                for name in sorted(z.namelist()):
                    member = z.read(name)
                    if member[:1] == b"\x30":
                        out.append(member)
                    else:
                        print(
                            f"  warn: {where}: member {name} is not DER",
                            file=sys.stderr,
                        )
        except zipfile.BadZipFile as e:
            print(f"  warn: {where}: bad zip: {e}", file=sys.stderr)
        return out
    print(
        f"  note: {where}: not a certificate ({len(blob)} bytes, "
        "no DER/ZIP/gzip magic) -- soft 404, skipped",
        file=sys.stderr,
    )
    return []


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


def ctl_certificates(blob: bytes) -> list[bytes]:
    """The certificates field of the CTL's PKCS#7 SignedData.

    OpenSSL's `pkcs7 -print_certs` reads the SignedData wrapper happily
    even though the inner content type is Microsoft's szOID_CTL rather
    than anything OpenSSL knows, because the certificates sit in the
    wrapper, not in the content.
    """
    pem = openssl(["pkcs7", "-inform", "DER", "-print_certs"], blob).decode(
        "utf-8", "replace"
    )
    out = []
    for block in re.findall(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem, re.S
    ):
        b64 = "".join(l for l in block.splitlines() if not l.startswith("-----"))
        out.append(base64.b64decode(b64))
    return out


def to_pem(der: bytes) -> str:
    b = base64.b64encode(der).decode()
    body = "\n".join(b[i : i + 64] for i in range(0, len(b), 64))
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----"


def assign_depths(certs: list[dict]) -> None:
    """Breadth-first depth over issuer-DN-to-subject-DN. See DEPTH above."""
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
        subjects = {c["subject"] for c in frontier}
        nxt = [c for c in certs if c["depth"] is None and c["issuer"] in subjects]
        for c in nxt:
            c["depth"] = depth
        frontier = nxt
    for c in certs:
        if c["depth"] is None:
            c["depth"] = 0        # sentinel, not a claim of rootness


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
        digest = hashlib.sha256(der).hexdigest()
        if digest in found:
            return
        try:
            found[digest] = describe(der)
        except RuntimeError as e:
            print(f"  warn: {where}: {e}", file=sys.stderr)

    # 1. The root page, fingerprint-checked where the file exists.
    roots = download_links(page(ROOT_PAGE))
    if not roots:
        raise SystemExit(
            f"error: {ROOT_PAGE} linked no /upload/download/ files.\n"
            "  The page layout changed; re-read it before trusting this script."
        )
    for href in roots:
        url = urllib.parse.urljoin(SITE, href)
        blob = fetch(url)
        if blob is None:
            continue
        for der in _payload(blob, url):
            add(der, url)

    # 2. The CA page: the level below the root.
    for href in download_links(page(CA_PAGE)):
        url = urllib.parse.urljoin(SITE, href)
        blob = fetch(url)
        if blob is None:
            continue
        for der in _payload(blob, url):
            add(der, url)

    # 3. The trust list, which is the only route to several of the roots.
    ctl = fetch(CTL_URL)
    if ctl is None:
        raise SystemExit(
            f"error: the trust list at {CTL_URL} could not be fetched.\n"
            "  It is the only working source for GPKIRootCA, CN=Root CA and\n"
            "  both KISA roots, so the corpus cannot be built without it."
        )
    payload = _payload(ctl, CTL_URL)
    if not payload:
        raise SystemExit(f"error: {CTL_URL} was not gzip-wrapped PKCS#7")
    for der in ctl_certificates(payload[0]):
        add(der, f"{CTL_URL} (SignedData certificates)")

    # 4. Certificate Transparency, for the NPKI accredited CAs. GPKI
    #    publishes none of them and KISA's own portal answers 500 to
    #    every request (see WHAT IS NOT HERE), so CT is the only route.
    #    Each is pinned, so crt.sh supplies bytes and this script decides
    #    what they are.
    ct_missing = []
    for cert_id in sorted(CT_PINS):
        der = crtsh(cert_id)
        if der is None:
            ct_missing.append(cert_id)
            continue
        add(der, f"crt.sh id {cert_id}")
    if ct_missing:
        raise SystemExit(
            "error: crt.sh did not deliver "
            f"{len(ct_missing)} of {len(CT_PINS)} pinned certificates:\n"
            + "".join(f"    id {i}: {CT_PINS[i][1]}\n" for i in ct_missing)
            + "  Every one is required; a partial corpus would make --check\n"
            "  report drift that is not drift. crt.sh 502s under load, so\n"
            "  retrying later is usually all this needs."
        )

    certs = list(found.values())
    if not certs:
        raise SystemExit("error: no certificates were collected")

    # Every root the page publishes a fingerprint for must be in the
    # corpus, whichever route delivered it.
    have = {hashlib.sha1(c["der"]).hexdigest() for c in certs}
    missing = {cn: fp for cn, fp in VERIFY_SHA1.items() if fp not in have}
    if missing:
        raise SystemExit(
            "error: roots the publisher's root page lists are not in what was\n"
            "  collected, by the SHA-1 that page prints:\n"
            + "".join(f"    {cn}: {fp}\n" for cn, fp in sorted(missing.items()))
            + f"  Re-read {ROOT_PAGE}. If a root was rotated, update\n"
            "  VERIFY_SHA1 to the new fingerprint rather than dropping the check."
        )

    assign_depths(certs)
    certs.sort(key=lambda c: (c["depth"], c["sha256"]))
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
        "kr-npki-cas.pem": pem.encode(),
        "kr-npki-cas.tsv": tsv.encode(),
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
            print(
                "South Korean GPKI/NPKI data has drifted from the committed fixtures:",
                file=sys.stderr,
            )
            for d in drifted:
                print(f"  {d}", file=sys.stderr)
            print(
                "\nRe-run this script without --check, read the kr-npki-cas.tsv\n"
                "diff, and commit it. A CA rotation is a reviewed change, not a\n"
                "failure.",
                file=sys.stderr,
            )
            return 1
        print(
            "South Korean GPKI and NPKI match the committed fixtures "
            f"({len(certs)} CA certificates)"
        )
        return 0

    for name, data in files.items():
        (HERE / name).write_bytes(data)
    by_depth: dict[int, int] = {}
    for c in certs:
        by_depth[c["depth"]] = by_depth.get(c["depth"], 0) + 1
    print(
        f"{len(certs)} CA certificates: "
        + ", ".join(f"depth {d}: {n}" for d, n in sorted(by_depth.items()))
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
