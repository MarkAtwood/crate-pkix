#!/usr/bin/env python3
"""Vendor African national root CAs, one government publication point at a time.

WHO PUBLISHES THIS

Nobody. That is the point of this store.

Africa has no continental trust list. There is no LOTL, no ETSI TS 119
612 aggregation, no single register a relying party can fetch -- the
African Union has no instrument equivalent to Regulation (EU) 910/2014,
and its Malabo Convention on Cyber Security and Personal Data Protection
obliges parties to recognise electronic signatures without creating any
machinery for publishing the keys. So each state that has a national PKI
publishes its own root on its own web server, in whatever format and at
whatever URL its agency chose, and a relying party wanting several of
them visits several ministries.

This store is that visit, recorded. Each certificate below was retrieved
from the national agency's own distribution point, unauthenticated, over
the open internet:

  TN  Agence Nationale de Certification Électronique (ANCE), trading as
      TunTrust -- https://www.tuntrust.tn/fr/repository
  EG  Information Technology Industry Development Authority (ITIDA),
      the Egyptian Root CA -- https://rootca.itida.gov.eg/
  CM  Agence Nationale des Technologies de l'Information et de la
      Communication (ANTIC), the Cameroon root and government CA, whose
      relying-party site is CamGovCA --
      https://camgovca.cm/en/certificate-installation/root-certificate.html

Three countries, out of twenty-seven investigated. That ratio is the
finding, not a shortfall in effort: WHICH COUNTRIES ARE NOT HERE, below,
names the twenty-four others and says how far each was chased, which is
not the same distance for all of them. Several have a national root
that demonstrably exists -- a key-generation ceremony was held, a
regulator calls itself the Root Certification Authority -- and simply do
not publish the certificate. A few publish it somewhere this network
cannot reach.

WHAT IS COLLECTED

Self-signed CA certificates, and nothing else.

A certificate is kept if and only if its subject equals its issuer *and*
its own public key verifies its own signature, the second condition
checked with

    openssl verify -no_check_time -check_ss_sig -CAfile c.pem c.pem

Equal names alone are not enough: a cross-certificate can carry the same
subject and issuer DN as a root without being that root, and the two are
indistinguishable without checking the signature. `-no_check_time`
because two of the twelve certificates here have expired and are still
published, and an expired root is data this corpus wants.

Self-signed, because a root is what a relying party configures and what
this workspace's `TrustAnchor` profile judges. The same publication
points serve plenty of subordinate CAs -- thirteen of ANCE's were
fetched and confirmed subordinate -- and those are reached through a path
instead. The URLs were examined and excluded, not overlooked;
SUBORDINATES EXAMINED AND EXCLUDED, below, lists them.

Note what is deliberately *not* a filter: `basicConstraints`. A
certificate is not required to assert `CA:TRUE`, or to mark the
extension critical, or to carry it at all, to be kept here. Filtering on
basicConstraints would discard exactly the nonconformance this store
exists to exhibit -- see PROFILE NONCONFORMANCE, where the Cameroonian
root marks it non-critical and omits keyUsage entirely.

WHY THIS STORE IS WORTH VENDORING

These are national roots outside the CA/Browser Forum's gravity. Of the
twelve, exactly one is in a browser root programme: every fingerprint in
`af-national-cas.tsv` was looked up in the 122-certificate
Mozilla-derived `ca-certificates.crt` on the machine that built this
store, and TunTrust Root CA was the only hit. The other eleven answer to
a national decree and a national auditor, and they show it. Measured
over the committed data, not assumed:

  - `basicConstraints` marked NON-critical, against RFC 5280 §4.2.1.9's
    "Conforming CAs MUST mark this extension as critical", on
    CM CamRootCA. A browser-programme root cannot do this and stay in
    the programme; a national root can, and does, for ten years and
    counting.
  - `keyUsage` ABSENT ENTIRELY on CM CamRootCA. Nothing in RFC 5280
    requires it on a CA certificate -- §4.2.1.3 makes it a SHOULD for
    CAs -- so a validator that assumes a root constrains its own key
    usage is wrong, and this is the certificate that proves it. CABF BR
    §7.1.2.1 does require it, which is why no browser-audited root
    supplies this case.
  - `keyUsage` marked NON-critical on TN TunRootCA1, which RFC 5280
    §4.2.1.3 permits and the BR forbid.
  - A one-byte serial number. CM CamRootCA's serial is `02`, the whole
    of it. CABF BR §7.1 requires a serial carrying at least 64 bits of
    CSPRNG output, which exists to keep a serial unpredictable; this one
    is the second certificate the CA ever signed and says so.
  - Validity periods no browser programme would accept: 35 years on
    TN TunTrust Root CA Client ECC G1 (2024-06-10 → 2059-06-02) and
    TN MOBILE ID ROOT CA, 30 on TN02, 25 on TnTrust Root CA - G1 and
    TunTrust Root CA, 20 on CM CamRootCA.
  - Two live roots already outside their validity window, still served
    from the publisher's front page: both Egyptian roots, which expired
    2019-12-16 and 2021-12-16. The Egyptian Root CA's home page offers
    them today.
  - An issuer-DN collision across generations. Both Egyptian roots have
    subject and issuer `CN = EgyptRootCA, O = Root-CA, C = EG`, on
    different keys with different serials. A path builder that keys
    candidate issuers on DN alone finds two, and must discriminate on
    key identifier or by trying both.
  - An 8192-bit RSA modulus on TN TnTrust Root CA - G1, signed
    sha512WithRSAEncryption. The largest key in the 122-certificate
    system bundle checked above is 4096-bit, so this is a size a
    validator built against a browser store will not have met.
  - Policy OIDs on a private-enterprise arc, not a CABF arc: both
    Egyptian roots assert 1.3.6.1.4.1.33399.1.2, under IANA's
    enterprise-number arc, with a CPS pointer to
    http://www.rootca.itida.gov.eg/CPS. That is the only
    `certificatePolicies` extension in the store; the remaining ten
    roots assert none at all, which is its own useful case -- RFC 5280
    §6.1.2(d) initialises the valid policy tree from the anchor
    regardless.

No certificate here carries `policyMappings` or `inhibitAnyPolicy`:
these are single-rooted national hierarchies with nothing to map onto.
The Federal PKI corpus covers mapping.

WHAT THE DNs ACTUALLY ENCODE, WHICH IS NOT WHAT WAS EXPECTED

This store was built expecting Arabic-script DNs from the North African
states and accented French from the francophone ones -- right-to-left
text, and possibly TeletexString or BMPString encodings of it.

Neither is present. Every DN in all twelve certificates is pure ASCII.
The agencies name themselves in Latin script even when the agency's own
name is Arabic: ITIDA's roots say `O = Root-CA, C = EG`, and ANCE's say
`O = Agence Nationale de Certification Electronique` -- "Electronique",
without the acute accent that the agency's French name carries and that
UTF8String would have encoded without trouble. ANTIC's root is
`O = ANTIC, OU = Cameroon Root Certification Authority`, in English.

The encodings are correspondingly dull, and the `dn_string_types` column
records them per certificate rather than leaving this to prose:

  PRINTABLESTRING;UTF8STRING   10 certificates
  PRINTABLESTRING               2 certificates (TunRootCA1, TunRootCA2)

In all ten of the mixed ones the PrintableString is exactly the `C`
attribute and every other attribute is UTF8String, which is the encoding
RFC 5280 §4.1.2.4 directs and the one a 2003-or-later CA should emit.

No TeletexString, no BMPString, no UniversalString, no IA5String in a
DN, no non-ASCII byte anywhere in a subject or issuer. That is a
measurement over these twelve certificates on this date and not a claim
about African PKI in general; the hypothesis it refutes is the one this
project was burned by assuming before, which is why the column exists
and why this paragraph reports a negative result instead of quietly
dropping the question.

WHICH COUNTRIES ARE NOT HERE

Twenty-four states were investigated and yielded nothing to vendor.
The reasons are not interchangeable, and neither is the depth of the
search, so the tiers below say which: a state in the first tier has no
root to publish, one in the last was only looked up in DNS, and reading
those as the same finding would be wrong in both directions.
`fetch-status.tsv` records the machine-checkable half -- what answered on
the last run -- and this is the half that needed a human to read a
page.

Written 2026-11-28. Every statement of the form "X does not resolve" or
"X answers and links no certificate" was produced by a fetch on that
date from one host in the United States, and the IP addresses given are
what that host's resolver returned.

No national root exists to publish:

  ZA  South Africa. The ECT Act 25 of 2002 Chapter VI creates the South
      African Accreditation Authority as an *accreditor*, not a root:
      the Director-General of the Department of Communications and
      Digital Technologies accredits private authentication and
      certification providers, and the state operates no root above
      them. So LAWtrust, TrustFactory and the SAPO Trust Centre are
      commercial roots that happen to be accredited, which is a
      different thing from a national root, and none belongs here.
      saaa.gov.za answers, and is a part-built site still carrying its
      theme's placeholder text.

Root exists, certificate not published:

  UG  Uganda. NITA-U is reported to have held the key ceremony for
      "Uganda National Root CA RSA G1". What is first-hand is that
      nita.go.ug's sitemap carries a tender for "consultancy services
      webtrust audit and aatl recognition programme" and no certificate
      anywhere, and that rootca.go.ug and pki.go.ug do not resolve. A
      root being audited for AATL admission exists; it is simply not
      published.
  NA  Namibia. CRAN runs the national root and gives it a site of its
      own, rootca.cran.na, whose Downloads page holds one file: a 13.5 MB
      DigiNam flyer.
  NG  Nigeria. NITDA's own NPKI page describes the hierarchy in prose
      and publishes no certificate; rootca.nitda.gov.ng,
      npki.nitda.gov.ng and pki.gov.ng do not resolve. Which body is
      root is also unsettled in the sources: NITDA says it operates the
      NPKI, and trade press reports a 2026 law naming NIMC the Root
      Certification Authority. Not resolved here, and it does not
      matter until one of them publishes a certificate.
  ZM  Zambia. ZICTA is reported to have become National Root CA in
      September 2026; that date is from trade press, not from ZICTA,
      because zicta.zm serves an incomplete TLS chain -- curl exit 60,
      "unable to get local issuer certificate" -- and its own site
      therefore cannot be read without disabling certificate
      verification, which nothing in this store does. rootca.zicta.zm
      and pki.zicta.zm do not resolve.
  MU  Mauritius. ICTA is Controller of Certification Authorities. Its
      licensing-of-PKI page says, of a memorandum with India's CCA,
      that "in the advanced phase of the implementation of the said MoU,
      the setting up of the office of CCA of Mauritius and the operation
      of Root Certification Authority for Mauritius will be enabled" --
      future tense, in 2026. cca.icta.mu, rootca.mu and
      mauritiussign.mu do not resolve.
  RW  Rwanda. A regional EACO standards document records a root CA
      deployed in 2013 under RURA. rura.rw answers and links nothing
      matching "certif", "pki" or "signature"; pki.rura.rw,
      rootca.rura.rw, ca.gov.rw and pki.gov.rw do not resolve.
  CI  Côte d'Ivoire. ANSSI-CI is reported to have commissioned a
      sovereign national root in July 2026. anssi.ci and artci.ci both
      answer; neither links a certificate, and rootca.ci and
      pki.gouv.ci do not resolve.
  GH  Ghana. nita.gov.gh answers in full and has no PKI section at all;
      pki.gov.gh and rootca.gov.gh do not resolve.

Published somewhere this network cannot reach:

  KE  Kenya. The Communications Authority is the Root CA and names
      rootca.go.ke as the publication point. It resolves to
      197.232.14.131 and the TCP connection times out, on 443 and on
      80. ICTA's GovCA, the government CA licensed under it, publishes
      policy PDFs only.
  MA  Morocco. anrt.ma resolves to 102.165.189.39 and refuses the
      connection on 443 and 80; baridesign.ma resolves to 41.87.148.195
      and times out on both. dgssi.gov.ma, which took over electronic
      certification from the ANRT, answers and links no certificate.
      pki.gov.ma does not resolve.
  DZ  Algeria. agce.dz resolves to 41.111.155.246 and times out on 443
      and 80; aece.dz serves an incomplete TLS chain (curl exit 60);
      mpt.gov.dz resolves to 197.112.104.250 and times out. igca.dz
      does not resolve.
  ET  Ethiopia. INSA is reported to be the sole recognised root CA
      under the Electronic Signature Proclamation. pki.insa.gov.et
      resolves to 196.188.172.5 and times out; ecert.gov.et does not
      resolve; insa.gov.et answers and links no certificate.

A timeout is not a 404 and this list does not conflate them. Whether
these four are unreachable only from here -- geoblocked, or behind a
route this host does not have -- or down for everyone, cannot be
determined from one vantage point, and is not asserted either way.

Not chased to a conclusion. One page each was fetched and carried no
certificate, but the site was not crawled and no agency was asked, so
"no published root" is not established for any of these three -- only
"not found where a root would obviously go":

  MZ  Mozambique (intic.gov.mz answers and links nothing matching
      "certif", "pki" or "root"; ance.gov.mz and acre.gov.mz do not
      resolve)
  SD  Sudan (ntc.gov.sd now serves only a notice that the National
      Telecommunication Corporation has become the Telecommunication and
      Post Regulatory Authority and moved to tpra.gov.sd, which was not
      followed; rootca.gov.sd does not resolve)
  ZW  Zimbabwe (potraz.gov.zw returns 307 with no Location that curl -L
      would follow, so no page was read at all; rootca.org.zw does not
      resolve)

Investigated by DNS only. A plausible national-PKI hostname was looked
up and the regulator's own site was not fetched, so these are leads left
open, listed so the gap in this store's coverage is visible rather than
implied:

  AO  Angola (infosi.gov.ao resolves; ance.gov.ao does not)
  TZ  Tanzania (tcra.go.tz resolves)
  BW  Botswana (bocra.org.bw does not resolve)
  SN  Senegal (senegalnumerique.sn resolves; ance.sn and adie.sn do not)
  BJ  Benin (arcep.bj and asin.bj resolve)
  BF  Burkina Faso (anssi.bf resolves)
  MG  Madagascar (artec.mg resolves)
  MR  Mauritania (are.mr resolves)

Not investigated: the other twenty-seven African states, which is half
of them -- Libya, Somalia, South Sudan, Eritrea, Djibouti, Malawi,
Lesotho, Eswatini, Seychelles, Comoros, Cabo Verde, São Tomé and
Príncipe, Guinea, Guinea-Bissau, Sierra Leone, Liberia, Togo, Niger,
Mali, Chad, the Central African Republic, Congo, the Democratic Republic
of the Congo, Gabon, Equatorial Guinea, Burundi and the Gambia. No claim
is made about any of them, in either direction. A later pass that adds
one of them adds a country here and changes nothing else.

WHAT IS NOT HERE, BY DECISION

  - AfriNIC's RPKI trust anchor. Filed separately: RPKI roots carry
    critical RFC 3779 address and AS-number extensions and rotate on a
    three-month cadence, which wants its own handling rather than a row
    in a store whose other members rotate on a decade.
  - ICAO Country Signing CA certificates. Several African states publish
    a CSCA -- Nigeria's immigration service and Ethiopia's INSA are both
    reported to -- and a CSCA genuinely is a national root. It is a root
    of the
    machine-readable-travel-document PKI, with its own profile, its own
    master-list distribution and its own validity conventions, and
    mixing it into a store of general-purpose national roots would make
    every per-certificate measurement above ambiguous. It wants its own
    store.
  - Commercial CAs licensed under a national root. Egypt Trust, MCDR,
    LAWtrust, TrustFactory, Barid eSign, Chaabi eSign. A licence from a
    national authority does not make a company's root a national root.
  - Subordinate CAs. See below.

SUBORDINATES EXAMINED AND EXCLUDED

Fetched, confirmed not self-signed, and left out. Listed so that "these
publication points hold no further roots" is a checked claim rather than
an assumption:

  TN  Every certificate on https://www.tuntrust.tn/fr/repository was
      enumerated and fetched. The page names thirty-one distinct
      certificates, each offered in both `.crt` and `.pem` form; one
      form of each was taken. Nine came back self-signed and are in this
      store. The other twenty-two are subordinate: TunisiaGovCA,
      TnTrustGovCA, TnTrustQualifiedGovCA, TnTrustCAQSign1,
      TunTrustQualifiedCA, TunTrustServicesCA, tuntrustcaecc-g1,
      tuntrustqualifiedcaecc-g1, TunCodeSigningCA1, TunDeviceCA1,
      TunPersonalCA1, TunServerCA1, TunServerCA2, mobileidissuerca, and
      eight timestamping certificates (TunTrustTimeStamping,
      TunTrustGovernmentTimeStamping and the TS1/TS2/TS3 series).
      The timestamping ones are worth a note: they are TSA signing
      certificates, which eu-eidas vendors as anchors because member
      states list them as anchors. ANCE issues its own under a CA
      instead, so the same service type is path material here and an
      anchor there -- which is a difference in how two trust regimes
      publish, not in what a TSA is.
  EG  /crl_issuer_2.cer, which is `CN = CRL Issuer, O = Root-CA, C = EG`
      issued by EgyptRootCA. Its sibling /crl_issuer_1.cer is linked
      from the publisher's front page and returns 404 -- a dead link in
      the Egyptian Root CA's own repository, recorded because a reader
      who finds that 404 should know it is the publisher's and not this
      script's.
  CM  the Cameroon Government CA, offered from CamGovCA's intermediate
      certificate page. CamGovCA publishes one root and one
      intermediate, and that is the whole hierarchy.

One trap in ANCE's repository, since a maintainer extending this store
will meet it: the same basename means different things at different
paths. `/pub/TN02.pem` is a certificate, and `/tn02cevca.pem` -- linked
from the same page, same extension -- is an X.509 CRL, as are the other
root-level `*.pem` paths. `ders_in` below matches `BEGIN CERTIFICATE`
specifically and so returns nothing for them, which is why only `/pub`
URLs appear in SOURCES. Verified by fetching both: `/cevca.pem` is 540
bytes of `-----BEGIN X509 CRL-----`.

INTEGRITY

The Egyptian Root CA publishes a SHA-256 fingerprint for each of its
roots in a plain-text file beside the certificate, which is the only
out-of-band integrity artifact any of these three publishers offers.
ATTESTATIONS below names those files; the script fetches them, extracts
every 64-hex-digit value, and requires each one to name a certificate
that ended up in the corpus. A mismatch exits 3, separately from
ordinary drift, because it means the bytes being vendored are not the
bytes the publisher attests to.

The attestation files are also the only reason this script can say
anything about the Egyptian roots' authenticity, and they do not prove
much: they are served from the same host over the same TLS connection as
the certificates, so a party who can alter one can alter the other. They
catch a corrupted download, not an adversary. That is worth having and
worth not overstating.

One such file misdescribes its own certificate.
`EgyptRoot-CA2_cert_SN242257683402096891766527559567966633380044971626.cer`
has serial 0x375eb832b4aaa5d5790165af9e40a2cf93a4492f, which in decimal
is 316106808358849935558301793959016671478894840111, not the number in
its filename. The fingerprint file's stated serial and SHA-256 both
match the certificate's actual content. So the filename is stale and the
data is consistent; the script checks fingerprints and ignores
filenames, which is why this does not matter, and it is recorded here
because a reader comparing the two by hand will otherwise think
something is wrong.

A CORPUS THAT CAME BACK SHORT IS THE FAILURE THAT MATTERS

Twelve certificates from twelve URLs on three government web servers,
none of which is a CDN and one of which is a Drupal site that serves its
roots out of a directory called `/pub`. A publisher answering with an
HTML error page under status 200, or one request in twelve failing,
would shrink the corpus silently, and `--check` would then report
publisher change where there was none.

Two mechanisms against that, beyond retrying:

  - Every source declares how many self-signed roots it is expected to
    yield (`expect`, which is 1 for all twelve today). A URL that
    answers but yields fewer is `short`, not drift.
  - `short` and `unreachable` both make `--check` exit 2 -- the
    comparison could not be made -- rather than 1, which is reserved
    for a complete fetch that differs.

So a fetch that did not complete can never be reported as a CA rotation.

DEPTH

Always 0. Every certificate here is self-signed, by the selection rule
above, so the column that elsewhere records issuer/subject linkage
carries no information in this store. It is still written, because a
reader addresses the TSV's columns by name across stores.

DETERMINISM

Output is sorted by (country, SHA-256 fingerprint), never by fetch
order, so an unchanged set of publishers regenerates byte-identically.
The country comes first only so the file reads in a useful order; the
fingerprint is what makes it total. No timestamps are written to
`af-national-cas.pem` or `af-national-cas.tsv`.

`fetch-status.tsv` is rewritten but excluded from `--check`'s
comparison, exactly as `eu-eidas/fetch-status.tsv` is and for the same
reason: it records what the network did on one run, which is not a
property of the publishers' data. A ministry that was down when the
fixtures were written and is up now would otherwise report drift with no
certificate change behind it.

USAGE

  gen.py            fetch and rewrite the fixtures
  gen.py --check    fetch and compare against the committed fixtures

  exit 0  the committed fixtures match the publishers
  exit 1  drift -- a complete fetch that differs. A certificate was
          added, rotated or withdrawn. Re-run without --check, read the
          af-national-cas.tsv diff, commit it.
  exit 2  the comparison could not be made -- a publication point was
          unreachable, or answered with fewer roots than it declares.
          Read fetch-status.tsv. This is an outage, a TLS
          misconfiguration or geoblocking, not a change in the data.
  exit 3  an attested fingerprint names no certificate in the corpus.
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
import tempfile
import time

# Shared with the other stores under this directory: a reader addresses
# these columns by name across stores, so what is derived from OpenSSL's
# text output has to mean the same thing in every one of them. Isolated
# mode drops this script's own directory from sys.path, hence the parent.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from tsvcommon import (
    COLUMNS,
    has_policy_mappings,
    policy_oids,
    policy_oids_from_der,
)

HERE = pathlib.Path(__file__).resolve().parent
STORE = "af-national"

AGENT = "pkix-fixture-fetch"
# A corpus that silently shrinks because one request failed would make
# --check report drift that is not drift. Retry before giving up.
ATTEMPTS = 3
BACKOFF_SECONDS = 2.0
TIMEOUT_SECONDS = 60

EXIT_OK, EXIT_DRIFT, EXIT_INCOMPLETE, EXIT_ATTESTATION = 0, 1, 2, 3

# `country` is ISO 3166-1 alpha-2. `publisher` is the agency's own name
# for itself. `expect` is how many self-signed roots this URL must yield;
# fewer means the fetch did not complete, not that a root was withdrawn.
#
# Every URL here was read off the publisher's own repository or
# certificate-installation page, never constructed from a pattern. The
# three publishers use three different formats -- PEM, DER, and PEM with
# a human-readable preamble above the armour -- and ANCE's own file
# naming mixes casing conventions between generations, so guessing a URL
# from a sibling's shape does not work. See the module docstring.
TN_PUB = "https://www.tuntrust.tn/pub"
SOURCES = [
    # Cameroon. ANTIC is both root and government CA; CamGovCA's own CPS
    # page cites art. 8 of cybersecurity law 2010/012 for that. One root,
    # DER, served from the page that tells a citizen how to install it.
    {
        "country": "CM",
        "publisher": "ANTIC",
        "label": "CamRootCA",
        "url": "https://camgovca.cm/images/certificat/CamRootCA.der",
        "expect": 1,
    },
    # Egypt. ITIDA's Egyptian Root CA, two generations, both expired and
    # both still linked from the front page. DER, with the serial number
    # in the filename -- and in one case the wrong serial number.
    {
        "country": "EG",
        "publisher": "ITIDA",
        "label": "EgyptRootCA (2009)",
        "url": "https://rootca.itida.gov.eg/home_files/"
        "EgyptRoot-CA_cert_SN326848470873534258550593493838421724925586763225.cer",
        "expect": 1,
    },
    {
        "country": "EG",
        "publisher": "ITIDA",
        "label": "EgyptRootCA (2018)",
        "url": "https://rootca.itida.gov.eg/home_files/"
        "EgyptRoot-CA2_cert_SN242257683402096891766527559567966633380044971626.cer",
        "expect": 1,
    },
    # Tunisia. ANCE publishes nine self-signed roots across four
    # programmes -- the national PKI (TunRootCA1/2, Tunisia National Root
    # CA), the audited TunTrust PKI (TunTrust Root CA and the two G1
    # generations), mobile identity, and the TN CEV visible-seal scheme
    # (TN01/TN02) -- and thirteen subordinates, which this store leaves
    # out and the module docstring names.
    {
        "country": "TN",
        "publisher": "ANCE",
        "label": "Tunisia National Root CA",
        "url": f"{TN_PUB}/TunisianNationalRootCA.pem",
        "expect": 1,
    },
    {
        "country": "TN",
        "publisher": "ANCE",
        "label": "TunRootCA1",
        "url": f"{TN_PUB}/TunRootCA1.pem",
        "expect": 1,
    },
    {
        "country": "TN",
        "publisher": "ANCE",
        "label": "TunRootCA2",
        "url": f"{TN_PUB}/TunRootCA2.pem",
        "expect": 1,
    },
    {
        "country": "TN",
        "publisher": "ANCE",
        "label": "TunTrust Root CA",
        "url": f"{TN_PUB}/TnTrustRootCA.pem",
        "expect": 1,
    },
    {
        "country": "TN",
        "publisher": "ANCE",
        "label": "TnTrust Root CA - G1",
        "url": f"{TN_PUB}/tntrustrootcag1.pem",
        "expect": 1,
    },
    {
        "country": "TN",
        "publisher": "ANCE",
        "label": "TunTrust Root CA Client ECC G1",
        "url": f"{TN_PUB}/tuntrustrootcaecc-g1.pem",
        "expect": 1,
    },
    {
        "country": "TN",
        "publisher": "ANCE",
        "label": "MOBILE ID ROOT CA",
        "url": f"{TN_PUB}/mobileidrootca.pem",
        "expect": 1,
    },
    {
        "country": "TN",
        "publisher": "ANCE",
        "label": "TN01 (TN CEV CA)",
        "url": f"{TN_PUB}/TN01.pem",
        "expect": 1,
    },
    {
        "country": "TN",
        "publisher": "ANCE",
        "label": "TN02 (TN CEV CA)",
        "url": f"{TN_PUB}/TN02.pem",
        "expect": 1,
    },
]

# Plain-text files in which a publisher states the SHA-256 of its own
# root out of band. Only ITIDA offers any. Every 64-hex-digit value found
# in one of these must name a certificate in the corpus. An attestation
# file that cannot be fetched is a warning, not a failure: it is not the
# data, and treating an outage on it as tampering would be the same false
# alarm the retry logic exists to prevent.
ATTESTATIONS = [
    {
        "country": "EG",
        "url": "https://rootca.itida.gov.eg/home_files/EgyptRoot-CA1_fingerprint.txt",
    },
    {
        "country": "EG",
        "url": "https://rootca.itida.gov.eg/home_files/EgyptRoot-CA2_fingerprint_.txt",
    },
]

PEM_BLOCK = re.compile(
    rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S
)
# A 64-hex-digit SHA-256, once separators are stripped. Bounded on both
# sides so a longer hex run -- a 1024-hex-digit RSA modulus printed in
# the same file, say -- cannot be sliced into a false match.
SHA256_HEX = re.compile(r"(?<![0-9a-f])([0-9a-f]{64})(?![0-9a-f])")


class Attestation(Exception):
    """A publisher-attested fingerprint names nothing in the corpus."""


def curl(url: str) -> tuple[str, bytes | None]:
    """Fetch `url`. Returns (status, body), body None unless status is `ok`.

    `status` is `ok`, `http:<code>` for a 4xx the publisher meant, or
    `unreachable`. Fetches run through the `curl` binary rather than
    `urllib` for the reason eu-eidas gives: these ministries host on
    their own infrastructure with widely varying TLS configuration, and
    using `curl` means what this script fetches is what a reader can
    verify by hand with one command.

    Retries are this function's own loop rather than curl's `--retry`, so
    that the backoff grows between attempts and a 4xx is not retried at
    all -- a 4xx is the publisher's answer and waiting will not change
    it. TLS verification is never disabled: a national root fetched over
    an unverified connection is not evidence of anything.
    """
    last = "unreachable"
    for attempt in range(1, ATTEMPTS + 1):
        with tempfile.NamedTemporaryFile() as body:
            r = subprocess.run(
                [
                    "curl",
                    "-sSL",
                    "-A",
                    AGENT,
                    "--max-time",
                    str(TIMEOUT_SECONDS),
                    "-o",
                    body.name,
                    "-w",
                    "%{http_code}",
                    url,
                ],
                capture_output=True,
            )
            code = r.stdout.decode().strip() or "000"
            if r.returncode != 0:
                # A non-zero curl exit is never success, whatever the status
                # line said. In particular exit 18 (partial file) and 56
                # (receive failure) arrive *with* a 200: the response began,
                # the body did not finish, and the file on disk is a truncated
                # certificate or a truncated bundle. Taking that as `ok` is the
                # exact failure this store is built to refuse, so the HTTP code
                # is recorded alongside the curl exit and the attempt is
                # retried.
                last = (
                    "unreachable"
                    if code == "000"
                    else f"curl{r.returncode}:http{code}"
                )
            elif code.startswith("2"):
                data = pathlib.Path(body.name).read_bytes()
                if data:
                    return "ok", data
                # 200 with a zero-length body. Not a certificate either way.
                last = "empty"
            elif code.startswith("4"):
                return f"http:{code}", None
            else:
                # A 5xx, or a redirect -L declined to follow. Worth retrying.
                last = f"http:{code}"
        if attempt < ATTEMPTS:
            time.sleep(BACKOFF_SECONDS * attempt)
    return last, None


def openssl(args: list[str], data: bytes | None = None) -> bytes | None:
    r = subprocess.run(["openssl", *args], input=data, capture_output=True)
    return r.stdout if r.returncode == 0 else None


def ders_in(blob: bytes) -> list[bytes]:
    """Every certificate in `blob`, as DER, whatever the publisher wrapped it in.

    Three formats appear across these three publishers and a fourth is
    cheap to accept:

      - PEM, possibly with a human-readable preamble above the armour.
        ANCE's `tntrustrootcag1.pem` prints the subject, issuer and
        validity in plain text before `-----BEGIN CERTIFICATE-----`, so
        the armour is extracted by pattern rather than assuming the file
        begins with it.
      - a single DER certificate, which is what ITIDA and ANTIC serve.
      - DER PKCS#7, in case a publisher moves to a bundle.
      - PEM PKCS#7, likewise.

    A block that does not parse is dropped rather than raised on: a
    publication point that starts serving an HTML error page with status
    200 then yields zero certificates, which `expect` turns into a
    `short` status, which stops the comparison. That is the outcome
    wanted -- not an exception, and not a silently smaller corpus.
    """
    out: list[bytes] = []
    for block in PEM_BLOCK.findall(blob):
        der = openssl(["x509", "-inform", "PEM", "-outform", "DER"], block)
        if der:
            out.append(der)
    if out:
        return out

    if blob[:1] == b"\x30":
        der = openssl(["x509", "-inform", "DER", "-outform", "DER"], blob)
        if der:
            return [der]
    for form in ("DER", "PEM"):
        pem = openssl(["pkcs7", "-inform", form, "-print_certs"], blob)
        if pem:
            for block in PEM_BLOCK.findall(pem):
                der = openssl(["x509", "-inform", "PEM", "-outform", "DER"], block)
                if der:
                    out.append(der)
            if out:
                return out
    return []


def name(der: bytes, flag: str) -> str:
    v = openssl(["x509", "-inform", "DER", "-noout", flag], der)
    if v is None:
        return ""
    text = v.decode("utf-8", "replace")
    return " ".join(text.partition("=")[2].split())


def is_self_signed(der: bytes) -> bool:
    """Subject equals issuer, and the key in the certificate signs it.

    The signature check is what distinguishes a root from a
    cross-certificate carrying the same pair of names, which name
    equality alone cannot do. `-no_check_time` because an expired root is
    still a root, and two of these have expired.
    """
    subject, issuer = name(der, "-subject"), name(der, "-issuer")
    if not subject or subject != issuer:
        return False
    with tempfile.TemporaryDirectory() as td:
        path = pathlib.Path(td) / "c.pem"
        pem = openssl(["x509", "-inform", "DER", "-outform", "PEM"], der)
        if pem is None:
            return False
        path.write_bytes(pem)
        r = subprocess.run(
            [
                "openssl",
                "verify",
                "-no_check_time",
                "-check_ss_sig",
                "-CAfile",
                str(path),
                str(path),
            ],
            capture_output=True,
        )
        return r.returncode == 0


def dn_string_types(der: bytes) -> str:
    """The ASN.1 string types the subject DN's attribute values use.

    Sorted and `;`-separated, from `openssl x509 -nameopt show_type`.
    This column exists because the shape of these names was assumed once
    and the assumption was wrong; see the module docstring. Subject
    rather than issuer because the two are the same name on a self-signed
    certificate, and the subject is the one a relying party configures.
    """
    out = openssl(
        [
            "x509",
            "-inform",
            "DER",
            "-noout",
            "-subject",
            "-nameopt",
            "show_type,sep_multiline",
        ],
        der,
    )
    if out is None:
        return ""
    types = re.findall(
        r"=\s*([A-Z0-9]+STRING)\s*:", out.decode("utf-8", "replace")
    )
    return ";".join(sorted(set(types)))


def policies(cert_text: str, der: bytes) -> str:
    """The `policy_oids` column, cross-checked against the DER.

    `tsvcommon.policy_oids` scrapes `openssl x509 -text` and is the
    shared derivation every store uses, so it is what fills the column.
    But it cannot represent an OID OpenSSL prints by name, and which
    OIDs those are is a property of the local OpenSSL build rather than
    of the certificate -- so it raises instead of guessing, and
    `policy_oids_from_der` exists for stores that trip it.

    This store does not trip it today: the only `certificatePolicies`
    here are the Egyptian roots' single dotted OID. "Today" is the
    problem, since these are twelve publishers' certificates and not
    ours, so both derivations run and must agree. Where they do not, the
    DER wins -- it has no name table to be wrong about -- and the
    divergence is reported, because a text scan and the bytes
    disagreeing about what a certificate asserts is worth a human
    looking at it.
    """
    from_der = policy_oids_from_der(der)
    try:
        from_text = policy_oids(cert_text)
    except ValueError as e:
        print(
            f"  note: policy_oids() could not read the text form ({e}); "
            "using the DER",
            file=sys.stderr,
        )
        return from_der
    if from_text != from_der:
        print(
            f"  warn: policy OIDs disagree: text {from_text!r} vs DER "
            f"{from_der!r}; using the DER",
            file=sys.stderr,
        )
        return from_der
    return from_text


def criticality(cert_text: str, extension: str) -> str:
    """`critical`, `noncritical` or `absent` for one extension.

    These two are columns rather than prose because their absence and
    their criticality bit are the nonconformance this corpus exists to
    exhibit, and a column stays true when the data is refreshed.
    """
    m = re.search(
        rf"^\s*X509v3 {re.escape(extension)}:\s*(critical)?\s*$",
        cert_text,
        re.M,
    )
    if m is None:
        return "absent"
    return "critical" if m.group(1) else "noncritical"


def validity_unix(der: bytes) -> tuple[int, int]:
    """notBefore and notAfter as Unix seconds, via OpenSSL's own parser."""
    out = openssl(["x509", "-inform", "DER", "-noout", "-dates"], der)
    stamps = []
    for line in out.decode().splitlines():
        value = line.partition("=")[2].strip()
        dt = datetime.datetime.strptime(value, "%b %d %H:%M:%S %Y %Z")
        stamps.append(calendar.timegm(dt.timetuple()))
    return stamps[0], stamps[1]


def describe(der: bytes, source: dict) -> dict | None:
    text = openssl(["x509", "-inform", "DER", "-noout", "-text"], der)
    if text is None:
        return None
    t = text.decode("utf-8", "replace")
    not_before, not_after = validity_unix(der)
    sigalg = re.search(r"Signature Algorithm:\s*(\S+)", t)
    return {
        "der": der,
        "sha256": hashlib.sha256(der).hexdigest(),
        "subject": name(der, "-subject"),
        "issuer": name(der, "-issuer"),
        "not_before": not_before,
        "not_after": not_after,
        "sigalg": sigalg.group(1) if sigalg else "",
        "mappings": has_policy_mappings(t),
        "policies": policies(t, der),
        "country": source["country"],
        "publisher": source["publisher"],
        "dn_string_types": dn_string_types(der),
        "basic_constraints": criticality(t, "Basic Constraints"),
        "key_usage": criticality(t, "Key Usage"),
    }


def collect() -> tuple[list[dict], list[dict], int]:
    found: dict[str, dict] = {}
    status: list[dict] = []

    for source in SOURCES:
        state, blob = curl(source["url"])
        if blob is None:
            status.append({**source, "status": state, "bytes": 0, "roots": 0})
            print(f"  warn: {source['country']} {source['url']}: {state}", file=sys.stderr)
            continue
        kept = 0
        for der in ders_in(blob):
            if not is_self_signed(der):
                continue
            digest = hashlib.sha256(der).hexdigest()
            kept += 1
            if digest in found:
                continue
            info = describe(der, source)
            if info is not None:
                found[digest] = info
        state = "ok" if kept >= source["expect"] else f"short:{kept}/{source['expect']}"
        if state != "ok":
            print(
                f"  warn: {source['country']} {source['url']}: "
                f"{kept} self-signed roots, expected {source['expect']}",
                file=sys.stderr,
            )
        status.append({**source, "status": state, "bytes": len(blob), "roots": kept})

    certs = sorted(found.values(), key=lambda c: (c["country"], c["sha256"]))
    attested = check_attestations(certs)
    return certs, status, attested


def check_attestations(certs: list[dict]) -> int:
    """Cross-check publisher-stated fingerprints. Returns how many matched.

    The count is reported rather than kept to itself, because a check
    that quietly verifies nothing looks exactly like a check that passed.
    """
    have = {c["sha256"] for c in certs}
    matched = 0
    for att in ATTESTATIONS:
        state, blob = curl(att["url"])
        if blob is None:
            print(
                f"  warn: {att['country']} attestation {att['url']}: {state}; "
                "fingerprints not cross-checked",
                file=sys.stderr,
            )
            continue
        # The publisher writes one fingerprint per line, labelled, with
        # the digits dash-grouped: `SHA-256: 9024-4FBE-9FE4-...`. So the
        # label is split off first and the separators stripped only from
        # the value. Stripping them from the whole line instead would
        # weld the `256` of the label onto the digits and the bounded
        # match below would -- correctly -- refuse the result.
        #
        # Only lines whose label says SHA-256 are read. The same files
        # carry a SHA-1, a decimal serial and a hex serial, and all three
        # are hex-adjacent; requiring the label keeps a 64-character
        # coincidence somewhere else in the file from being taken for an
        # attestation and failing the run forever. A publisher that
        # relabels its fingerprints gets the warning below, not a false
        # failure.
        attested: set[str] = set()
        for line in blob.decode("utf-8", "replace").lower().splitlines():
            label, sep, value = line.partition(":")
            if not sep or "sha256" not in re.sub(r"[^a-z0-9]", "", label):
                continue
            attested.update(SHA256_HEX.findall(re.sub(r"[\s:-]", "", value)))
        if not attested:
            print(
                f"  warn: {att['url']} states no SHA-256 fingerprint",
                file=sys.stderr,
            )
            continue
        missing = sorted(attested - have)
        if missing:
            raise Attestation(
                f"{att['url']} attests fingerprints that name no certificate in "
                "the corpus:\n    "
                + "\n    ".join(missing)
                + "\n    The publisher's stated fingerprint and the certificate it "
                "serves\n    have diverged. Do not regenerate past this: compare the "
                "two by\n    hand before touching the fixtures."
            )
        matched += len(attested)
    return matched


def to_pem(der: bytes) -> str:
    b = base64.b64encode(der).decode()
    body = "\n".join(b[i : i + 64] for i in range(0, len(b), 64))
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----"


def render(certs: list[dict], status: list[dict]) -> dict[str, bytes]:
    pem = "\n".join(to_pem(c["der"]) for c in certs) + "\n"
    # `country`, `publisher`, `dn_string_types`, `basic_constraints` and
    # `key_usage` are this store's own trailing columns.
    extra = ["country", "publisher", "dn_string_types", "basic_constraints", "key_usage"]
    rows = ["\t".join(COLUMNS + extra)]
    for i, c in enumerate(certs):
        rows.append(
            "\t".join(
                [
                    str(i),
                    c["sha256"],
                    "0",
                    str(c["not_before"]),
                    str(c["not_after"]),
                    c["sigalg"],
                    c["mappings"],
                    c["policies"],
                    c["subject"],
                    c["issuer"],
                    *(str(c[k]) for k in extra),
                ]
            )
        )

    fetch = ["country\tpublisher\tlabel\tstatus\tbytes\troots\turl"]
    for s in sorted(status, key=lambda s: (s["country"], s["url"])):
        fetch.append(
            "\t".join(
                [
                    s["country"],
                    s["publisher"],
                    s["label"],
                    s["status"],
                    str(s["bytes"]),
                    str(s["roots"]),
                    s["url"],
                ]
            )
        )

    return {
        f"{STORE}-cas.pem": pem.encode(),
        f"{STORE}-cas.tsv": ("\n".join(rows) + "\n").encode(),
        "fetch-status.tsv": ("\n".join(fetch) + "\n").encode(),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--check", action="store_true", help="compare against the committed fixtures"
    )
    args = ap.parse_args()

    try:
        certs, status, attested = collect()
    except Attestation as e:
        print(f"ATTESTATION FAILURE: {e}", file=sys.stderr)
        return EXIT_ATTESTATION

    incomplete = [s for s in status if s["status"] != "ok"]
    files = render(certs, status)

    if args.check:
        if incomplete:
            print("could not compare -- the fetch did not complete:", file=sys.stderr)
            for s in incomplete:
                print(f"  {s['country']} {s['status']}  {s['url']}", file=sys.stderr)
            print(
                "\nA national publication point being unreachable, or answering with\n"
                "fewer roots than it declares, is an outage, a TLS misconfiguration\n"
                "or geoblocking -- not a change in the data. Nothing was compared.",
                file=sys.stderr,
            )
            return EXIT_INCOMPLETE
        # `fetch-status.tsv` is excluded from the comparison. It records
        # which publication points answered *this* run, which is a
        # property of the network rather than of the publishers' data: a
        # ministry that was down when the fixtures were written and is
        # up now would otherwise report drift with no certificate change
        # behind it, which is the same false alarm the retry logic exists
        # to prevent. It is still rewritten, because a state dropping off
        # the network is worth seeing in a diff.
        drift = [
            n
            for n, want in files.items()
            if n != "fetch-status.tsv"
            and (not (HERE / n).exists() or (HERE / n).read_bytes() != want)
        ]
        if drift:
            print(
                "African national root CA data has drifted from the committed "
                "fixtures:",
                file=sys.stderr,
            )
            for d in drift:
                print(f"  {d}", file=sys.stderr)
            print(
                f"\nRe-run without --check, read the {STORE}-cas.tsv diff, and commit\n"
                "it. A national CA rotating a root is a reviewed change, not a\n"
                "failure to paper over.",
                file=sys.stderr,
            )
            return EXIT_DRIFT
        countries = sorted({c["country"] for c in certs})
        print(
            f"African national roots match the committed fixtures "
            f"({len(certs)} roots from {len(countries)} countries: "
            f"{', '.join(countries)})"
        )
        print(f"publisher-attested fingerprints cross-checked: {attested}")
        return EXIT_OK

    for n, data in files.items():
        (HERE / n).write_bytes(data)

    by_country: dict[str, int] = {}
    for c in certs:
        by_country[c["country"]] = by_country.get(c["country"], 0) + 1
    print(f"wrote {len(certs)} self-signed national roots from {len(by_country)} countries")
    print(f"  {attested} publisher-attested fingerprints cross-checked")
    for country, n in sorted(by_country.items()):
        print(f"  {country}  {n}")
    lax = [
        c
        for c in certs
        if c["basic_constraints"] != "critical" or c["key_usage"] != "critical"
    ]
    print(
        f"  {len(lax)} of {len(certs)} do not mark both basicConstraints and "
        "keyUsage critical"
    )
    for s in incomplete:
        print(f"  {s['status']}: {s['country']} {s['url']}")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
