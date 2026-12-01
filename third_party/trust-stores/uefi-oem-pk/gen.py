#!/usr/bin/env python3
"""Vendor the OEM UEFI Platform Key certificates as a nonconformance corpus.

WHAT A PLATFORM KEY IS, AND WHY THESE CERTIFICATES ARE DIFFERENT

The Platform Key is the top of Secure Boot's authority. Whoever holds its
private key may replace the Key Exchange Keys, and through them the
authorised and forbidden signature databases: it is the certificate a
machine's firmware trusts absolutely, with no path to validate and no
issuer to consult.

Nothing audits it. A PK is generated once, by a firmware vendor's own
tooling, on the vendor's own schedule, and it is self-signed by default.
There is no CA/Browser Forum baseline, no WebTrust audit, no root
programme to be admitted to and nothing to be removed from. Every other
store under this directory holds certificates issued under a published
policy by an organisation that was examined against it. This one holds
certificates that were simply made.

That is the whole reason it exists, and the measured answer is at
PROFILE NONCONFORMANCE TO EXPECT. Some of it is as bad as expected --
41% of the corpus has a negative serial number, 76% has no
basicConstraints at all, one certificate carries two contradictory
critical keyUsage extensions. Some of it is not: the predictions of
1024-bit RSA and MD5 signatures are both refuted, and the corpus is
cleaner on DER encoding than on the RFC 5280 profile. Both halves are
stated.

WHO PUBLISHES THIS, AND WHERE

Microsoft collects KEK variable updates from OEMs and publishes them in
`microsoft/secureboot_objects`. Its own Readme for the directory says:

  "These represent the KEK update files that Microsoft has been
  collecting from various OEMs."
  "OEM Verification Required: Microsoft reserves the right to deny pull
  requests if the contributor cannot be verified as a legitimate OEM"
  "Certificate Validation: All submitted KEK certificates must be
  properly signed by the OEM's Platform Key (PK)"

  https://raw.githubusercontent.com/microsoft/secureboot_objects/main/PostSignedObjects/KEK/Readme.md
      200, 1176 bytes

So the PK certificates are not published as certificates at all. They
travel inside the signature of each KEK update, because the update had
to be signed by the PK to be installable, and that signature carries
the signer's certificate. This store reads them out.

  https://api.github.com/repos/microsoft/secureboot_objects/git/trees/main?recursive=1
      200, `application/json`, 212244 bytes, `truncated: false`
  https://raw.githubusercontent.com/microsoft/secureboot_objects/main/<path>
      200 for each of the 566 KEK update files and for the index below;
      zero failures over a full sweep.

HOW THE FILE SET IS COUNTED, AND A TRAP IN COUNTING IT

The tree listing holds 568 blobs under `PostSignedObjects/KEK/`. Two are
not updates -- `Readme.md` and `kek_update_map.json` -- which leaves
566. The obvious filter gives 565, and the missing one matters:

  PostSignedObjects/KEK/MEDION/KEKupdate_PK3.bin

A case-sensitive match on `KEKUpdate` silently drops it, because MEDION
spelled the file with a lowercase `u` where its two siblings
(`KEKUpdate_PK1.bin`, `KEKUpdate_PK2.bin`) did not. One real Platform
Key would have gone missing with no error anywhere. So the filter here
is case-insensitive on the basename, and the count is asserted against
MINIMUM_FILES rather than trusted: a sweep that comes back short fails
instead of writing a smaller store.

60 vendor directories, counted as the distinct second path segment.

THE CONTAINER

Each `KEKUpdate_*.bin` is an `EFI_VARIABLE_AUTHENTICATION_2` descriptor
with an `EFI_SIGNATURE_LIST` appended -- the same shape as the UEFI
Forum's dbx update that `uefi-secureboot` next door reads, and the same
reason no OpenSSL subcommand opens it: the `CertData` field holds a bare
`SignedData`, not a PKCS#7 `ContentInfo`, so `openssl pkcs7` answers

  unable to load PKCS7 object
  ...asn1_check_tlen:wrong tag:...Type=PKCS7

and the DER is walked by hand below. Measured over all 566 files, with
zero structural anomalies:

  - every one carries `wRevision` 0x0200, `wCertificateType` 0x0ef1
    (WIN_CERT_TYPE_EFI_GUID) and CertType GUID
    4aafd29d-68df-49ee-8aa9-347d375665a7 (EFI_CERT_TYPE_PKCS7_GUID);
  - 555 carry one certificate in the SignedData certificate bag and 11
    carry two, for 577 file-certificate pairs;
  - every payload is one `EFI_SIGNATURE_LIST` of type
    a5c059a1-94e4-4aa7-87b5-ab155c2bf072 (EFI_CERT_X509_GUID), and no
    file has trailing bytes after it.

WHAT THE PAYLOADS HOLD, AND WHY IT IS NOT VENDORED

The payload of a KEK update is the KEK being installed, and across all
566 files there are exactly two distinct certificates in all of them:

  3cd3f0309edae228767a976dd40d9f4affc4fbd5218f2e8cc3c9dd97e8ac6f9d
      Microsoft Corporation KEK 2K CA 2023 -- in all 566
  a1117f516a32cefcba3f2d1ace10a87972fd6bbe8fe0d0b996e09e65d802a503
      Microsoft Corporation KEK CA 2011 -- in exactly 1

Both SHA-256s are already rows in `uefi-secureboot-cas.tsv`, fetched
there from Microsoft's own `PreSignedObjects/KEK/Certificates/`. So the
payloads add nothing, and vendoring them would duplicate another store
while making this one's name a lie. They are counted on every run and
the generator prints a note if a third ever appears.

Incidentally that is what these files are: 566 OEMs' worth of the 2023
KEK rollout, each signed by the PK of the platform it is for.

WHAT IS COLLECTED

494 certificates, out of the 577 file-certificate pairs, after
deduplicating on the DER.

  488 are Platform Keys.
    6 are the CA that issued a Platform Key, travelling in the same
      certificate bag as their subordinate. All six come from the 11
      two-certificate files: two Hewlett-Packard private CAs, a
      VeriSign Class 3 Code Signing 2010 CA (which issued LG's PK),
      Microsoft Corporation Third Party Marketplace PCA, Microsoft
      Surface Services for Windows 8 Pro CA 2012, and Microsoft RSA
      Third Party PCA 2023.

The split is not this script's judgement. Microsoft publishes an index,
`PostSignedObjects/KEK/kek_update_map.json` (200, `text/plain`, 160002
bytes), keyed by the SHA-1 of each Platform Key certificate and giving
that key's update file, serial number, subject and issuer. It holds 488
entries. `pk_role` is `platform-key` for a certificate whose SHA-1 is a
key in that index and `pk-issuer` for one that is not, so the
classification is the publisher's.

DEDUPLICATION, AND WHAT THE DUPLICATION ACTUALLY WAS

One row per distinct certificate, and `source` lists every file that
served it, so re-use across a vendor's models is visible rather than
hidden. 577 pairs collapse to 494 certificates: 453 appear in exactly
one file, 41 in more than one, and the most re-used are
`CN = Samsung Mobile Experience WOA PK ROOT` in 17 files and
`CN = Samsung Mobile Production PK` in 14.

The expectation going in was that Lenovo's 319 files could not possibly
carry 319 distinct keys. They nearly do: 297 distinct certificates from
319 files. Lenovo really does ship a per-model Platform Key, and the
duplication is somewhere else entirely -- Samsung's 27 files carry 4
distinct certificates and Samsung Mobile's 10 carry 3. Files against
distinct certificates, for the vendors with more than four files:

  Lenovo                  319 -> 297     Clevo                 8 -> 5
  Microsoft                27 ->  30     NEC                   7 -> 7
  Samsung                  27 ->   4     HP                    5 -> 6
  Fujitsu (& FCCL)         18 ->  18
  ASUS                     15 ->  14
  Honor                    11 ->  10
  Huawei                   11 ->  10
  Samsung Mobile           10 ->   3
  Positivo Tecnologia SA    9 ->   8

Microsoft and HP exceed their file counts because theirs are the files
with two certificates in the bag.

NO SAMPLING

A full sweep is 568 requests -- the tree, the index, and 566 updates --
and it completes in about three minutes with no failures. Nothing is
sampled, and the numbers above are why: 453 of the 494 certificates
come from exactly one file each, so dropping any file at all drops real
Platform Keys, and the vendor whose directory dominates is precisely
the one whose files are least redundant.

INTEGRITY

Nothing here is signed in a way this script can anchor -- there is no
root programme, which is the point -- so integrity is a bidirectional
agreement with the publisher's own index plus a signature check that
does not depend on the certificates being conformant:

  1. Every SHA-1 key in `kek_update_map.json` must be matched by a
     certificate extracted from the updates, and every certificate
     classified `platform-key` must be a key in the index. Both
     directions held: 488 for 488, with no unmatched index entry and no
     unexplained certificate.
  2. For each matched certificate the index's `serial_number` must
     equal the serial number in the DER. All 488 agreed.
  3. Every certificate whose subject and issuer Name encode to the same
     bytes must verify under its own public key. All 436 did.

The third check is deliberately not `openssl verify`. 377 of these
certificates carry no basicConstraints at all, so `openssl verify`
refuses them as invalid CAs before it ever looks at the signature --
which is the finding, not a way to check it. Instead the tbsCertificate
and the signature BIT STRING are pulled out of the DER and checked with
`openssl dgst -verify` against the issuer's public key, which tests the
mathematics and says nothing about the profile. Every signature in this
corpus is sound; it is everything around the signature that is not.

Running the same check across the corpus rather than only on
self-signed certificates: 457 of the 494 verify against an issuer
present here, 36 have an issuer DN that is not in the corpus at all,
and one is worth naming --

  CN = Ideapad Products, issued by CN = Trust - Lenovo Certificate
  (Lenovo/KEKUpdate_Lenovo_PK255.bin)

-- whose issuer DN *is* present, 29 times over, and none of those 29
public keys verifies its signature. A subject DN is not an identifier
in this corpus: 494 certificates share 196 distinct subject DNs, with
`CN = LENOVO` on 251 of them and `CN = Trust - Lenovo Certificate` on
29. A path builder that stops at the first name match fails here, and
has to try every candidate before concluding there is no issuer.

Exit statuses:

  0  the committed fixtures match the publisher
  1  ordinary drift -- an OEM contributed, replaced or withdrew a key
  2  integrity failure -- the index and the updates disagree, a serial
     number does not match, a self-signed certificate does not verify
     under its own key, or a container was not the structure described
     above

WHAT IS NOT HERE

  - The KEK certificates in the payloads. See above: both are already
    in `uefi-secureboot`.
  - The PKs of machines no OEM has contributed. This is a voluntary
    collection behind a Microsoft pull-request review, not an
    enumeration of shipped firmware, and the OEMs that submitted are
    self-selected. Nothing here supports a claim about Platform Keys in
    general, only about the 488 in this collection.
  - The private keys, obviously, and the KEK updates themselves. The
    `.bin` files are fetched and parsed on every run and none of their
    bytes reaches the committed files.
  - Any verification that a given PK is actually installed as the PK
    variable on any machine. The index says which update file a key
    signed; that is all it says, and all this store claims.

PROFILE NONCONFORMANCE TO EXPECT

Measured over all 494 at a pinned clock of 2026-11-28. The generator
recomputes and prints the headline counts on every run rather than
trusting this list.

Serial numbers, RFC 5280 §4.1.2.2 ("MUST be a positive integer", at
most 20 octets):

  - 205 of 494 are negative. The tooling generated 16 random octets and
    wrote them as an INTEGER with no sign pad, so OpenSSL prints
    `serial=-6E92A0E04E249F45BA3AAFBF5D6BF2A4` and the certificate
    asserts a negative serial. 41% of the corpus.
  - 0 are zero, and 0 exceed 20 octets. The length distribution is
    16 octets 411 times, 9 octets 30, 19 octets 29, 20 octets 16,
    15 octets 4, and one each at 1, 1, 2 and 10 octets.
  - Corroboration that the negatives are an encoding slip rather than
    intent: the deprecated authority-key-identifier extension described
    below carries the same 16 octets as an OCTET STRING, unsigned.

countryName, RFC 5280 Appendix A.1, which fixes the attribute at
`PrintableString (SIZE (2))`:

  - 93 of 494 carry a countryName at all. The 401 that do not are not in
    breach of anything -- the attribute is optional in a DN -- and are
    counted only so the 93 has a denominator.
  - 2 of those 93 are not two characters, and both are in shipped
    firmware:

      C=USA     (3)  Super Micro Computer Inc., SUPERMICRO PK CA 2018
      C=Taiwan  (6)  Acer, Acer Platform Key

    Neither is a near miss. `USA` and `Taiwan` are the names a person
    would type, and `US` and `TW` are the codes the field is for; an
    Adlink key in the same corpus gets it right and puts `Taiwan` in
    `stateOrProvinceName` where it does no harm.
  - 0 carry a two-character value that is not an assigned ISO 3166-1
    alpha-2 code, and 0 use lowercase. Both of those failures exist
    elsewhere in the vendored corpus -- `C=EU`, `C=KS`, `C=UN`, `C=UK`,
    and lowercase codes on the U.S. Federal Bridge Common Policy, the
    Swiss government roots, Slovenia, UKKPA, Romania and Albania -- so
    their absence here is a fact about this store rather than about the
    field.

  This is the sharpest instance of what the store is for. A countryName
  longer than two characters breaks the ASN.1 module RFC 5280 publishes
  for its own profile, and nothing on the path from a vendor's signing
  tool to a shipped Platform Key objected. It also costs nothing: no
  validator reads countryName for anything, RFC 5280 §7.1 makes
  PrintableString comparison case-insensitive so name chaining is
  unaffected, and an oversized value compares as itself. A field that
  nothing enforces and nothing depends on is a field that drifts.

Extensions. The census counts instances, read out of the DER rather
than off OpenSSL's text, because one certificate carries the same
extension twice and nothing in the text output says so. Instances equal
certificates on every row except keyUsage:

  OID                      inst.  critical
  2.5.29.1                    391         0   authorityKeyIdentifier,
                                              the 1988 OID
  2.5.29.19 basicConstraints  117        87
  2.5.29.14 subjectKeyId       97         0
  2.5.29.35 authorityKeyId     84         0
  2.5.29.37 extKeyUsage        57         9
  2.5.29.15 keyUsage           44*       32
  2.5.29.31 cRLDistPoints      38         0
  1.3.6.1.5.5.7.1.1 AIA        36         0
  2.5.29.17 subjectAltName     18         0
  1.3.6.1.4.1.311.21.1         12         0
  1.3.6.1.4.1.311.20.2         12         0
  2.5.29.32 certPolicies       10         0
  2.5.29.4                      5         5   keyAttributes, 1988
  2.16.840.1.113730.1.1         3         0   Netscape cert type
  2.16.840.1.113730.1.13        3         0
  2.16.840.1.113733.1.16.3      2         0
  2.16.840.1.113733.1.16.5      2         0
  1.3.6.1.5.5.7.1.12            1         0
  1.3.6.1.4.1.311.2.1.27        1         0

  * 44 instances on 43 certificates, of which 32 instances on 31
    certificates are critical; see DUPLICATED EXTENSION below. The
    `crit_exts` column deduplicates per certificate, so it reports 31.

  - 2.5.29.1 on 391 of 494 is the largest single finding after the
    serials. It is the X.509(1988) `authorityKeyIdentifier`, which RFC
    5280 does not define -- the modern one is 2.5.29.35 -- and OpenSSL
    has no name for it, printing the raw OID. Its value is the 1988
    syntax too, not the modern one. Decoded from a Lenovo PK:

      SEQUENCE {
        [0] 1045E33097AF02C900CCBA5C509A8308      keyIdentifier
        [1] SEQUENCE { SET { SEQUENCE {
              OID 2.5.4.3, PrintableString "LENOVO" }}}   certIssuer
        [2] 916D5F1FB1DB60BA45C55040A2940D5C      certSerialNumber
      }

    The `[1]` holds a bare `Name`, which is what X.509(1988) specified
    (`certIssuer [1] Name`) and not what RFC 5280 specifies
    (`authorityCertIssuer [1] GeneralNames`, which would nest a
    `[4] directoryName`). So this is not a mis-tagged modern extension;
    it is the 1988 extension, correctly encoded, 391 times, in firmware
    shipping today. By vendor: Lenovo 283, ASUS 14, Huawei 10, Honor
    10, Positivo 8, Fujitsu 7, Clevo 5, XiaoMi 5, and a tail.
  - 2.5.29.4 on 5 certificates, **critical** on all 5, is the one a
    conforming implementation has no choice about: RFC 5280 §4.2
    requires a certificate with an unrecognised critical extension to
    be rejected, and no RFC 5280 implementation recognises 2.5.29.4
    (the 1988 `keyAttributes`, dropped from the modern profile). All
    five are XiaoMi: TimiA7SCert, TimiA8Cert, TimiRubyCert,
    TimiTitanCert, TimiDiabloCert. The extnValue is 22 bytes,

      3014300E300C060A2B060104018237020115 03020780

    which decodes to SEQUENCE { SEQUENCE { SEQUENCE { OID
    1.3.6.1.4.1.311.2.1.21 }}, BIT STRING with one bit set } --
    Microsoft's individual-code-signing purpose OID inside a structure
    RFC 5280 has no definition for. The hex is quoted rather than named
    because this script will not guess which ASN.1 module the firmware
    vendor had in mind.

A DUPLICATED EXTENSION, WHICH IS THE BEST THING IN THIS CORPUS

RFC 5280 §4.2: "A certificate MUST NOT include more than one instance
of a particular extension." One certificate does:

  sha256 289418e1f53755879834aa3f463c28a7ab106a59a5a67de5b2577c049cb90bc9
  subject C = US, ST = NC, L = Raleigh, O = Lenovo, CN = Lenovo UEFI PK
  source  Lenovo/KEKUpdate_Lenovo_PK264.bin

Its extension list is, in order:

  2.5.29.19 critical  30030101ff    basicConstraints CA:TRUE
  2.5.29.15 critical  03020204      keyUsage keyCertSign
  2.5.29.15 critical  03020780      keyUsage digitalSignature

Two critical keyUsage extensions, with *different* values. OpenSSL
accepts the certificate and prints both. A strict RFC 5280 parser must
reject it. Anything in between -- a parser that takes "the" keyUsage --
decides whether this Platform Key may sign certificates according to
which copy it happens to read first, and the two copies disagree. This
is the single most useful certificate in the store: it is well-formed
DER, so nothing catches it at the encoding layer, and it is a profile
violation that changes the answer.

basicConstraints and keyUsage, which is what a trust anchor is judged on:

  - 377 of 494 carry no basicConstraints extension at all. Nothing in
    them says they are CAs; firmware trusts them as the root of Secure
    Boot anyway.
  - Of the 117 that do: 64 critical CA:TRUE, 26 non-critical CA:TRUE,
    23 critical CA:FALSE, 4 non-critical CA:FALSE. So 27 Platform Keys
    positively assert that they are *not* CAs, which is the same shape
    as the two `CA:FALSE` firmware anchors already in
    `uefi-secureboot`, at thirteen times the scale.
  - 451 of 494 carry no keyUsage. Of the 43 that do, the commonest
    value is a non-critical `digitalSignature, keyCertSign, cRLSign`
    on 11, and 8 carry a critical `digitalSignature` alone -- a trust
    anchor whose own certificate says its key may not sign
    certificates.
  - 1 certificate is X.509 **v1** and therefore carries no extensions
    at all: `C = CN, ST = HeNan, L = ZhengZhou, O = UnisCompute.,
    CN = UnisCompute Technology Ltd, serialNumber = U90000A01`, from
    the Unicompute directory. A v1 certificate as a trust anchor in
    2026.

Signature algorithms and key sizes -- where the predictions were wrong:

  - sha256WithRSAEncryption 473, sha384WithRSAEncryption 11,
    sha1WithRSA (**1.3.14.3.2.29**, the OIW OID) 6,
    sha1WithRSAEncryption (1.2.840.113549.1.1.5) 3,
    sha512WithRSAEncryption 1.
  - **No MD5 and no MD2 anywhere.** Nine certificates sign with SHA-1,
    and six of those nine use the deprecated OIW algorithm identifier
    rather than the PKCS#1 one -- which OpenSSL distinguishes in the
    `sigalg` column as `sha1WithRSA` against `sha1WithRSAEncryption`,
    so the two are told apart in the data. The six are XiaoMi's five
    Timi certificates and `CN = CASPER`, from the Casper Bilgisayar
    Sistemleri directory.
  - All 494 keys are RSA: 2048-bit on 457, 4096-bit on 29, 3072-bit on
    8. **No 1024-bit key, and nothing weaker.** The expectation that
    firmware tooling would have left 1024-bit PKs in the field is
    simply refuted by this collection.

Validity windows:

  - 44 of 494 are expired at the pinned clock. None is not-yet-valid.
  - 0 have notBefore after notAfter.
  - 0 have a notBefore before 1970.
  - 16 have a notAfter in 2050 or later, and all 16 encode it as
    GeneralizedTime, which is what RFC 5280 §4.1.2.5 requires. No
    notBefore uses GeneralizedTime. This part of the corpus is
    conformant, and the expectation of UTCTime past 2049 is refuted.

DN encodings -- the richest in this directory, and the only non-ASCII:

  - Attribute values across subject and issuer, counted by value:
    PrintableString 1266, UTF8String 430, **BMPString 31**, IA5String
    12, **TeletexString 4**. Counted by certificate, which is what the
    `dn_string_types` column holds and what the run prints:
    PrintableString 468, UTF8String 60, BMPString 16, IA5String 6,
    TeletexString 2. So 16 certificates carry a BMPString DN attribute
    and 2 carry TeletexString; both types are outside what RFC 5280
    §4.1.2.4 tells a conforming CA to use.
  - 0 multi-valued RDNs.
  - Exactly 2 certificates have a non-ASCII DN, and they are different
    in kind:
      Honor's `CN = GalileoG platform key:` ends in U+FF1A FULLWIDTH
        COLON, encoded as BMPString -- a Platform Key whose common name
        ends in a CJK punctuation mark.
      LG Electronics' PK carries `ST` and `L` as UTF8String holding
        Korean script (Pyeongtaek, Gyeonggi-do), and is the one
        Platform Key here issued by a public CA: VeriSign Class 3 Code
        Signing 2010 CA.
    The 16 BMPString certificates are otherwise pure ASCII in BMPString,
    which is its own kind of wrong but not a decoding hazard.
  - The 2 TeletexString certificates are both Hewlett-Packard, which
    puts `O` and `CN` in TeletexString beside a PrintableString `OU`.

Where the corpus is cleaner than expected, stated as plainly as the rest:

  - `openssl x509` parses all 494. Not one is malformed enough to be
    refused, and not one produces any stderr output while exiting 0 --
    the failure mode `ru-national` records for its GOST certificates
    does not occur here.
  - Re-encoding every certificate with `openssl x509 -outform DER` and
    comparing against the input gives byte-identical output for all
    494, so none of them carries a non-minimal length, an indefinite
    length or any other BER-ism that OpenSSL would normalise away. The
    encoding layer is sound; it is the profile layer that is not.
  - No certificate asserts policyMappings, and 484 of 494 assert no
    certificatePolicies at all.

The hoped-for prize -- a certificate this workspace's strict DER parser
rejects while OpenSSL accepts -- is therefore not an encoding defect.
It is the duplicated keyUsage above, and whether that one is caught
depends on the parser enforcing §4.2 rather than on its DER layer.

DEPTH

Depth is computed inside the corpus by fixpoint on the DER encoding of
the Name, not on a rendered string, because 251 certificates share one
subject DN and a string comparison would be doing something subtler
than it looks. A certificate whose subject and issuer Names encode
identically is depth 0; otherwise its depth is one more than its
issuer's, where the issuer is present.

36 certificates are not self-signed and have no issuer in the corpus.
They are recorded at depth 0, which is the honest reading -- firmware
holds them with nothing above them -- but it means `depth` 0 here is
not a synonym for self-signed. The `issuer` column distinguishes the
two, and `pk_role` says whether the publisher calls it a Platform Key.

THE TRAILING COLUMNS

  pk_role          `platform-key` or `pk-issuer`; see WHAT IS COLLECTED.
  vendor           the `;`-joined vendor directories whose files served
                   this certificate. Usually one; `SAMSUNG
                   ELECTRONICS_PK` appears under two.
  pubkey           algorithm and size, e.g. `rsaEncryption 2048`.
  serial_octets    the length in octets of the serial number's DER
                   content, for §4.1.2.2's 20-octet ceiling.
  serial_sign      `positive`, `negative` or `zero`, read off the DER
                   rather than off OpenSSL's rendering.
  bc_state         `absent`, or criticality and cA value, e.g.
                   `critical:CA:TRUE`.
  ku_state         `absent`, `critical`, `non-critical`, or
                   `repeated:<n>` when more than one instance occurs.
  dn_string_types  the distinct ASN.1 string types carrying DN
                   attribute values, across subject and issuer.
  nonascii_dn      `yes` when any DN attribute value holds a byte above
                   0x7F.
  crit_exts        the `;`-joined OIDs of every extension marked
                   critical, so the §4.2 question is answerable from
                   the TSV.
  openssl_x509_ok  `no` when `openssl x509` refused the certificate; it
                   is `yes` on all 494 today. See the note on
                   `render_name` for what a `no` row's DN rendering is.
  source           every update file that served this certificate,
                   `;`-joined, relative to `PostSignedObjects/KEK/`.

A VENDORED CORPUS OF REAL CERTIFICATES EXPIRES

Every certificate here has a real validity window and 44 have already
left it, while the firmware that holds them keeps booting -- Secure Boot
does not check the PK's validity dates, which is why an expired PK is
not a problem for the machine and is a problem for a test that validates
against the system clock. So the TSV carries `not_before` and
`not_after` as Unix seconds and a test pins its own clock and partitions
the corpus by what is in window at that clock. It also carries `sigalg`,
so a certificate signed with an algorithm this workspace does not
implement is distinguished from one that fails to verify.

DETERMINISM

Output is sorted by (depth, SHA-256 fingerprint), never by the order the
tree listing or any container produced, so an unchanged repository
produces a byte-identical file and `--check` can treat any difference as
real drift. Nothing derived from a container or from the listing reaches
the committed files: no EFI_TIME, no blob SHA, no commit, no payload
certificate, no file size.

USAGE

  gen.py            fetch, verify and rewrite the fixtures
  gen.py --check    fetch, verify and compare against the committed
                    fixtures, exiting non-zero on any difference

`--check` exists so the drift job and the generator cannot disagree
about where the data comes from. An OEM contributing a key is not a
repository bug, so drift is a reviewed diff rather than a failure to
paper over: re-run without --check, read what moved, commit. Expect
this store to drift more than the others here -- it grows by pull
request from sixty-odd vendors, not by a programme's annual review.

Standard library plus the `openssl` CLI only.
"""

import argparse
import base64
import calendar
import collections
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
# these columns by name across stores, so what is derived from the
# certificate has to mean the same thing in every one of them. Isolated
# mode drops this script's own directory from sys.path, hence the parent.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from tsvcommon import COLUMNS, has_policy_mappings, policy_oids_from_der

HERE = pathlib.Path(__file__).resolve().parent
STORE = "uefi-oem-pk"

REPO = "microsoft/secureboot_objects"
TREE_URL = f"https://api.github.com/repos/{REPO}/git/trees/main?recursive=1"
RAW_BASE = f"https://raw.githubusercontent.com/{REPO}/main/"
KEK_PREFIX = "PostSignedObjects/KEK/"
MAP_PATH = KEK_PREFIX + "kek_update_map.json"

#: An update file is a `.bin` under KEK_PREFIX whose basename mentions
#: `kekupdate`, matched case-insensitively. MEDION spells one of its three
#: `KEKupdate`; see HOW THE FILE SET IS COUNTED.
UPDATE_BASENAME = "kekupdate"

#: Below this the sweep is treated as broken rather than as sixty vendors
#: having withdrawn. 566 files at the time of writing.
MINIMUM_FILES = 500

#: EFI_VARIABLE_AUTHENTICATION_2 and the signature-list type GUIDs, in the
#: canonical textual form of `guid_le`.
GUID_PKCS7 = "4aafd29d-68df-49ee-8aa9-347d375665a7"
GUID_X509 = "a5c059a1-94e4-4aa7-87b5-ab155c2bf072"
WIN_CERT_TYPE_EFI_GUID = 0x0EF1
WIN_CERT_REVISION = 0x0200

#: The payload certificates this collection is expected to install, both of
#: them already rows in `uefi-secureboot-cas.tsv`. A third is not an error --
#: it is a note on stdout and a prompt to re-read WHAT THE PAYLOADS HOLD.
KNOWN_PAYLOAD_CERTS = {
    "3cd3f0309edae228767a976dd40d9f4affc4fbd5218f2e8cc3c9dd97e8ac6f9d":
        "Microsoft Corporation KEK 2K CA 2023",
    "a1117f516a32cefcba3f2d1ace10a87972fd6bbe8fe0d0b996e09e65d802a503":
        "Microsoft Corporation KEK CA 2011",
}

#: Signature-algorithm OID to the digest `openssl dgst` wants, for the
#: signature check in `verify_signatures`. Every certificate in this corpus
#: is RSA with PKCS#1 v1.5; an algorithm not listed here is counted as
#: unverifiable rather than guessed at.
SIGALG_DIGEST = {
    "1.2.840.113549.1.1.5": "sha1",   # PKCS#1 sha1WithRSAEncryption
    "1.3.14.3.2.29": "sha1",          # OIW sha1WithRSA, on six of these
    "1.2.840.113549.1.1.11": "sha256",
    "1.2.840.113549.1.1.12": "sha384",
    "1.2.840.113549.1.1.13": "sha512",
}

# ASN.1 universal tags for the string types a DN attribute value can carry.
# Shared in spirit with `ru-national`: a reader of `dn_string_types` needs
# the tag named, not numbered.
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

#: Short names for the DN attribute OIDs this corpus uses, for the
#: last-resort name rendering in `render_name`. Deliberately small: it is
#: only reached for a certificate OpenSSL refused, and today there are none.
DN_SHORT_NAMES = {
    "2.5.4.3": "CN",
    "2.5.4.5": "serialNumber",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "1.2.840.113549.1.9.1": "emailAddress",
}

OID_BASIC_CONSTRAINTS = "2.5.29.19"
OID_KEY_USAGE = "2.5.29.15"

AGENT = "pkix-fixture-fetch"
# A corpus that silently shrinks because one request failed would make
# --check report drift that is not drift. Retry before giving up.
ATTEMPTS = 3
BACKOFF_SECONDS = 2.0

EXIT_OK, EXIT_DRIFT, EXIT_INTEGRITY = 0, 1, 2


class Integrity(Exception):
    """The publisher's index and the updates disagree, or a signature failed."""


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


def openssl(args: list[str], data: bytes | None = None) -> tuple[int, bytes, bytes]:
    """Run OpenSSL and hand back everything, including a failure.

    Unlike the sibling stores' helper this does not raise on a non-zero exit:
    a certificate OpenSSL refuses is a row in this store, not an abort. See
    `openssl_x509_ok`.
    """
    r = subprocess.run(["openssl", *args], input=data, capture_output=True)
    return r.returncode, r.stdout, r.stderr


# --- DER, walked by hand: no OpenSSL subcommand opens these containers -----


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


def guid_le(raw: bytes) -> str:
    """A 16-byte UEFI GUID in its canonical textual form.

    UEFI stores the first three fields little-endian; this spells that out
    rather than importing uuid for one call.
    """
    a, b, c = struct.unpack_from("<IHH", raw, 0)
    rest = raw[8:]
    return f"{a:08x}-{b:04x}-{c:04x}-{rest[0]:02x}{rest[1]:02x}-" + rest[2:].hex()


def parse_container(blob: bytes, name: str) -> tuple[list[bytes], list[bytes]]:
    """(signer certificates, payload certificates) out of one KEK update.

    The signer certificates are the Platform Key and, in eleven files, the CA
    above it. The payload certificates are the KEK being installed. Raises
    Integrity rather than guessing when the structure is not the one the
    module docstring describes.
    """
    if len(blob) < 44:
        raise Integrity(f"{name}: {len(blob)} bytes, too short to be a KEK update")
    dw_length, revision, cert_type = struct.unpack_from("<IHH", blob, 16)
    cert_guid = guid_le(blob[24:40])
    if revision != WIN_CERT_REVISION or cert_type != WIN_CERT_TYPE_EFI_GUID:
        raise Integrity(
            f"{name}: WIN_CERTIFICATE revision {revision:#06x} type {cert_type:#06x},"
            f" expected {WIN_CERT_REVISION:#06x}/{WIN_CERT_TYPE_EFI_GUID:#06x}"
        )
    if cert_guid != GUID_PKCS7:
        raise Integrity(f"{name}: CertType GUID is {cert_guid}, expected {GUID_PKCS7}")
    if not 24 < dw_length <= len(blob) - 16:
        raise Integrity(f"{name}: WIN_CERTIFICATE dwLength {dw_length} does not fit the file")
    signed_data = blob[40 : 16 + dw_length]
    payload = blob[16 + dw_length :]

    # A bare SignedData: version, digestAlgorithms, contentInfo,
    # [0] certificates, signerInfos. No ContentInfo wrapper, which is why no
    # OpenSSL subcommand opens it.
    try:
        _, s, e = tlv(signed_data, 0)
        fields = children(signed_data, s, e)
    except (IndexError, ValueError) as exc:
        raise Integrity(f"{name}: the authentication SignedData does not parse: {exc}")
    bags = [f for f in fields if f[1] == 0xA0]
    if not bags:
        raise Integrity(f"{name}: the authentication SignedData carries no certificates")
    signers = [signed_data[hs:ve] for hs, _, _, ve in children(signed_data, bags[0][2], bags[0][3])]

    installed = []
    off = 0
    while off + 28 <= len(payload):
        sig_type = guid_le(payload[off : off + 16])
        list_size, header_size, sig_size = struct.unpack_from("<III", payload, off + 16)
        if list_size < 28 + header_size or off + list_size > len(payload) or sig_size == 0:
            raise Integrity(
                f"{name}: EFI_SIGNATURE_LIST at offset {off} is malformed "
                f"(listSize {list_size}, sigSize {sig_size})"
            )
        body = payload[off + 28 + header_size : off + list_size]
        if sig_type == GUID_X509:
            for i in range(len(body) // sig_size):
                # Each entry is a 16-byte SignatureOwner GUID then the DER.
                installed.append(body[i * sig_size : (i + 1) * sig_size][16:])
        off += list_size
    if off != len(payload):
        raise Integrity(f"{name}: {len(payload) - off} trailing bytes after the last list")
    return signers, installed


# --- The certificate, read out of the DER ---------------------------------


def dissect(der: bytes) -> dict:
    """The tbsCertificate spans this store needs, by position.

    Everything here is derived from the DER rather than from OpenSSL, so that
    a certificate OpenSSL refuses still produces a complete row.
    """
    _, cs, ce = tlv(der, 0)
    top = children(der, cs, ce)
    tbs = children(der, top[0][2], top[0][3])
    # version is [0] EXPLICIT and optional; its absence means v1.
    base = 1 if tbs and tbs[0][1] == 0xA0 else 0
    version = None
    if base:
        inner = children(der, tbs[0][2], tbs[0][3])[0]
        version = int.from_bytes(der[inner[2] : inner[3]], "big") + 1
    ext = None
    for node in tbs[base + 6 :]:
        if node[1] == 0xA3:
            ext = node
    return {
        "version": version or 1,
        "serial": der[tbs[base + 0][2] : tbs[base + 0][3]],
        "sigalg_oid": oid(der, *children(der, tbs[base + 1][2], tbs[base + 1][3])[0][2:4]),
        "issuer": tbs[base + 2],
        "validity": tbs[base + 3],
        "subject": tbs[base + 4],
        "spki": tbs[base + 5],
        "ext": ext,
        "tbs": der[top[0][0] : top[0][3]],
        # The signature BIT STRING, minus its unused-bits octet.
        "signature": der[top[2][2] + 1 : top[2][3]],
    }


def name_bytes(der: bytes, node: tuple[int, int, int, int]) -> bytes:
    """A Name's complete DER, for comparing two names without rendering them."""
    return der[node[0] : node[3]]


def country_value(subject: str | None) -> str | None:
    """The subject's countryName value, or None if it carries none.

    Returned verbatim, length included, because the point of recording it
    is that RFC 5280 Appendix A.1 fixes the attribute at
    `PrintableString (SIZE (2))` and this corpus does not honour that.
    """
    if not subject:
        return None
    m = re.search(r'\bC\s*=\s*"?([^,"/\n]{1,32})', subject)
    return m.group(1).strip() if m else None


def serial_facts(serial: bytes) -> tuple[int, str]:
    """(octet length, `positive`/`negative`/`zero`) from the content octets.

    Read off the DER, because a signed INTEGER whose first octet has the high
    bit set is negative however OpenSSL chooses to print it, and RFC 5280
    §4.1.2.2 requires a positive integer of at most 20 octets.
    """
    if not serial:
        return 0, "zero"
    if serial[0] & 0x80:
        return len(serial), "negative"
    if not int.from_bytes(serial, "big"):
        return len(serial), "zero"
    return len(serial), "positive"


def time_unix(der: bytes, node: tuple[int, int, int, int]) -> tuple[int | None, str]:
    """(Unix seconds, encoding name) for one Time, parsed from the DER.

    OpenSSL's own parser is not used, because a certificate it refuses still
    needs a `not_before` and a `not_after` in the TSV.
    """
    tag = node[1]
    s = der[node[2] : node[3]].decode("ascii", "replace")
    if tag == 0x17:  # UTCTime, YYMMDDHHMMSSZ, pivoting at 50 per RFC 5280
        if len(s) < 11:
            return None, "malformed"
        yy = int(s[0:2])
        year, rest = (1900 + yy if yy >= 50 else 2000 + yy), s[2:]
        kind = "UTCTime"
    elif tag == 0x18:  # GeneralizedTime, YYYYMMDDHHMMSSZ
        if len(s) < 13:
            return None, "malformed"
        year, rest = int(s[0:4]), s[4:]
        kind = "GeneralizedTime"
    else:
        return None, f"tag{tag}"
    try:
        stamp = calendar.timegm(
            (
                year,
                int(rest[0:2]),
                int(rest[2:4]),
                int(rest[4:6]),
                int(rest[6:8]),
                int(rest[8:10]) if len(rest) >= 11 else 0,
                0,
                0,
                0,
            )
        )
    except ValueError:
        return None, "malformed"
    return stamp, kind


def dn_facts(der: bytes, *nodes) -> tuple[str, str, int]:
    """(dn_string_types, nonascii_dn, multi-valued RDN count) over some Names."""
    types: set[str] = set()
    non_ascii = False
    multi = 0
    for node in nodes:
        for rdn in children(der, node[2], node[3]):
            atvs = children(der, rdn[2], rdn[3])
            if len(atvs) > 1:
                multi += 1
            for atv in atvs:
                kids = children(der, atv[2], atv[3])
                if len(kids) < 2:
                    continue
                types.add(ASN1_STRING_TAGS.get(kids[1][1], f"tag{kids[1][1]}"))
                if any(b > 0x7F for b in der[kids[1][2] : kids[1][3]]):
                    non_ascii = True
    return ";".join(sorted(types)), ("yes" if non_ascii else "no"), multi


def extension_facts(der: bytes, cert: dict) -> tuple[str, str, str, list[str]]:
    """(bc_state, ku_state, crit_exts, every extension OID in order).

    Read out of the DER so that a repeated extension OID is visible: OpenSSL's
    text output prints both copies but nothing in it says they are the same
    extension twice, and one certificate here does exactly that.
    """
    if cert["ext"] is None:
        return "absent", "absent", "", []
    inner = children(der, cert["ext"][2], cert["ext"][3])[0]
    oids: list[str] = []
    critical: list[str] = []
    bc_state = "absent"
    ku_instances = []
    for node in children(der, inner[2], inner[3]):
        kids = children(der, node[2], node[3])
        ext_oid = oid(der, kids[0][2], kids[0][3])
        is_critical = len(kids) > 2 and kids[1][1] == 0x01 and der[kids[1][2]] != 0
        value = der[kids[-1][2] : kids[-1][3]]
        oids.append(ext_oid)
        if is_critical:
            critical.append(ext_oid)
        if ext_oid == OID_BASIC_CONSTRAINTS:
            # BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, ... }
            ca = False
            try:
                _, s, e = tlv(value, 0)
                kid = children(value, s, e)
                ca = bool(kid) and kid[0][1] == 0x01 and value[kid[0][2]] != 0
            except (IndexError, ValueError):
                ca = False
            bc_state = ("critical" if is_critical else "non-critical") + (
                ":CA:TRUE" if ca else ":CA:FALSE"
            )
        elif ext_oid == OID_KEY_USAGE:
            ku_instances.append("critical" if is_critical else "non-critical")
    if not ku_instances:
        ku_state = "absent"
    elif len(ku_instances) > 1:
        # RFC 5280 §4.2: a certificate MUST NOT include more than one
        # instance of a particular extension. One Lenovo PK does.
        ku_state = f"repeated:{len(ku_instances)}"
    else:
        ku_state = ku_instances[0]
    return bc_state, ku_state, ";".join(sorted(set(critical))), oids


def render_name(der: bytes, node: tuple[int, int, int, int]) -> str:
    """A one-line DN, for a certificate `openssl x509` refused.

    This is NOT OpenSSL's renderer and does not try to be: it exists so that
    such a certificate still gets a legible `subject` and `issuer` instead of
    crashing the run or leaving the columns empty. No certificate in this
    corpus reaches it today, so the first row where `openssl_x509_ok` is `no`
    is also the first exercise of this function -- read its output before
    trusting it.
    """
    parts = []
    for rdn in children(der, node[2], node[3]):
        for atv in children(der, rdn[2], rdn[3]):
            kids = children(der, atv[2], atv[3])
            if len(kids) < 2:
                continue
            attr = oid(der, kids[0][2], kids[0][3])
            raw = der[kids[1][2] : kids[1][3]]
            value = raw.decode("utf-8", "backslashreplace")
            value = "".join(c if c.isprintable() else f"\\x{ord(c):02X}" for c in value)
            parts.append(f"{DN_SHORT_NAMES.get(attr, attr)} = {value}")
    return ", ".join(parts)


def openssl_field(der: bytes, flag: str) -> str | None:
    code, out, _ = openssl(["x509", "-inform", "DER", "-noout", flag], der)
    if code != 0:
        return None
    text = out.decode("utf-8", "replace")
    return " ".join(text.split("=", 1)[1].split()) if "=" in text else ""


# --- Verification ----------------------------------------------------------


def verify_signatures(certs: dict[str, dict]) -> dict[str, int]:
    """Check signatures with `openssl dgst`, not `openssl verify`.

    `openssl verify` refuses 377 of these certificates as invalid CAs before
    it looks at any signature, because they carry no basicConstraints -- which
    is the finding, not a way to check it. So the tbsCertificate and the
    signature are taken out of the DER and checked against the issuer's public
    key directly, which tests the mathematics and nothing else.

    Every certificate whose subject and issuer Names encode identically must
    verify under its own key; anything else raises Integrity. The wider
    counts are returned for the run's summary.

    A subject DN is not an identifier here -- 251 certificates share one -- so
    a non-self-signed certificate is checked against every candidate with a
    matching subject Name, and only counted as unverifiable when all of them
    fail.
    """
    by_subject: dict[bytes, list[dict]] = collections.defaultdict(list)
    for c in certs.values():
        by_subject[c["subject_der"]].append(c)

    stats = {"self_signed": 0, "self_verified": 0, "verified": 0, "no_issuer": 0, "unverified": 0}
    bad_self = []
    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)

        def one(cert: dict, issuer: dict) -> bool:
            digest = SIGALG_DIGEST.get(cert["sigalg_oid"])
            if digest is None:
                return False
            (td / "tbs").write_bytes(cert["tbs"])
            (td / "sig").write_bytes(cert["signature"])
            code, pub, _ = openssl(["x509", "-inform", "DER", "-noout", "-pubkey"], issuer["der"])
            if code != 0:
                return False
            (td / "pub").write_bytes(pub)
            r = subprocess.run(
                [
                    "openssl", "dgst", f"-{digest}",
                    "-verify", str(td / "pub"),
                    "-signature", str(td / "sig"),
                    str(td / "tbs"),
                ],
                capture_output=True,
            )
            return r.returncode == 0

        for c in certs.values():
            self_signed = c["subject_der"] == c["issuer_der"]
            candidates = [c] if self_signed else by_subject.get(c["issuer_der"], [])
            if self_signed:
                stats["self_signed"] += 1
                if one(c, c):
                    stats["self_verified"] += 1
                    stats["verified"] += 1
                else:
                    bad_self.append(f"{c['subject']} ({';'.join(sorted(c['sources']))})")
                continue
            if not candidates:
                stats["no_issuer"] += 1
                continue
            if any(one(c, cand) for cand in candidates):
                stats["verified"] += 1
            else:
                stats["unverified"] += 1
    if bad_self:
        raise Integrity(
            "self-signed certificates whose signature does not verify under their\n"
            "    own public key -- which means a substituted or corrupted download,\n"
            "    not an OEM's sloppy profile:\n    " + "\n    ".join(bad_self)
        )
    return stats


def check_against_index(certs: dict[str, dict], index: dict) -> None:
    """Agree bidirectionally with `kek_update_map.json`. See INTEGRITY."""
    by_sha1 = {c["sha1"]: c for c in certs.values()}
    unmatched = sorted(set(index) - set(by_sha1))
    if unmatched:
        raise Integrity(
            f"{len(unmatched)} entries in {MAP_PATH} name a Platform Key that no\n"
            "    update file served. Either the sweep came back short or the index\n"
            "    and the files have diverged; do not write a store either way.\n"
            "    First few: " + ", ".join(unmatched[:5])
        )
    mismatched = []
    for sha1, entry in index.items():
        want = str(entry.get("Certificate", {}).get("serial_number", "")).lower().lstrip("0")
        got = by_sha1[sha1]["serial"].hex().lstrip("0")
        if want and want != got:
            mismatched.append(f"{sha1}: index says {want}, certificate says {got}")
    if mismatched:
        raise Integrity(
            "serial numbers disagree with the publisher's index:\n    "
            + "\n    ".join(mismatched[:8])
        )


# --- Collection ------------------------------------------------------------


def update_paths() -> list[str]:
    """Every KEK update file in the repository, discovered not hardcoded."""
    tree = json.loads(fetch(TREE_URL))
    if tree.get("truncated"):
        raise SystemExit(
            f"error: {TREE_URL}: GitHub truncated the tree listing, so the set of\n"
            "       update files cannot be read completely from it."
        )
    paths = [
        e["path"]
        for e in tree.get("tree", [])
        if e.get("type") == "blob"
        and e["path"].startswith(KEK_PREFIX)
        and e["path"].lower().endswith(".bin")
        and UPDATE_BASENAME in e["path"].rsplit("/", 1)[-1].lower()
    ]
    if len(paths) < MINIMUM_FILES:
        raise SystemExit(
            f"error: {TREE_URL}: {len(paths)} KEK update files found, fewer than the\n"
            f"       {MINIMUM_FILES} this repository is expected to carry. Treating a\n"
            "       short sweep as sixty vendors withdrawing is how a corpus goes\n"
            "       wrong silently."
        )
    return sorted(paths)


def collect() -> tuple[list[dict], dict]:
    paths = update_paths()
    index = json.loads(fetch(RAW_BASE + urllib.parse.quote(MAP_PATH)))
    if not isinstance(index, dict) or not index:
        raise SystemExit(f"error: {MAP_PATH} is not a non-empty JSON object")

    found: dict[str, dict] = {}
    payload_counts: collections.Counter = collections.Counter()
    pairs = 0
    bag_sizes: collections.Counter = collections.Counter()

    for path in paths:
        name = path[len(KEK_PREFIX) :]
        signers, installed = parse_container(fetch(RAW_BASE + urllib.parse.quote(path)), name)
        bag_sizes[len(signers)] += 1
        for der in installed:
            payload_counts[hashlib.sha256(der).hexdigest()] += 1
        for der in signers:
            pairs += 1
            digest = hashlib.sha256(der).hexdigest()
            entry = found.get(digest)
            if entry is not None:
                entry["sources"].add(name)
                entry["vendors"].add(name.split("/")[0])
                continue
            cert = dissect(der)
            code, out, _ = openssl(["x509", "-inform", "DER", "-noout", "-text"], der)
            ok = code == 0
            # The rendered DN, not `cert["subject"]` -- that is a DER span
            # tuple from `dissect`, and the two share a key name. The
            # hand-rolled fallback is folded in here rather than at the
            # dict, so the countryName census below sees a DN for the
            # certificates openssl refused too; those are exactly the
            # ones whose fields are most likely to be odd.
            subject_dn = (openssl_field(der, "-subject") if ok else None) or render_name(
                der, cert["subject"]
            )
            text = out.decode("utf-8", "replace") if ok else ""
            sigalg = re.search(r"Signature Algorithm:\s*(\S+)", text) if ok else None
            keysize = re.search(r"Public-Key: \((\d+) bit\)", text) if ok else None
            # OpenSSL's own name for the key algorithm, as `ru-national`
            # records it, falling back to the OID out of the SPKI when
            # OpenSSL refused the certificate.
            key_name = re.search(r"Public Key Algorithm:\s*(\S+)", text) if ok else None
            key_alg = (
                key_name.group(1)
                if key_name
                else oid(
                    der,
                    *children(
                        der, *children(der, cert["spki"][2], cert["spki"][3])[0][2:4]
                    )[0][2:4],
                )
            )
            validity = children(der, cert["validity"][2], cert["validity"][3])
            not_before, nb_kind = time_unix(der, validity[0])
            not_after, na_kind = time_unix(der, validity[1])
            bc_state, ku_state, crit_exts, ext_oids = extension_facts(der, cert)
            dn_types, nonascii, multi = dn_facts(der, cert["subject"], cert["issuer"])
            octets, sign = serial_facts(cert["serial"])
            try:
                policies = policy_oids_from_der(der)
            except (ValueError, IndexError) as exc:
                # The shared helper is strict about certificatePolicies' shape.
                # A certificate that trips it is a finding, not a crash.
                print(
                    f"note: {name}: certificatePolicies did not parse ({exc}); "
                    "recording no policies",
                    file=sys.stderr,
                )
                policies = ""
            found[digest] = {
                "der": der,
                "sha256": digest,
                "sha1": hashlib.sha1(der).hexdigest(),
                "depth": None,
                "subject": subject_dn,
                "issuer": (openssl_field(der, "-issuer") if ok else None)
                or render_name(der, cert["issuer"]),
                "subject_der": name_bytes(der, cert["subject"]),
                "issuer_der": name_bytes(der, cert["issuer"]),
                "mappings": has_policy_mappings(text) if ok else "no",
                "policies": policies,
                "not_before": not_before if not_before is not None else 0,
                "not_after": not_after if not_after is not None else 0,
                "time_kinds": (nb_kind, na_kind),
                "sigalg": sigalg.group(1) if sigalg else cert["sigalg_oid"],
                "sigalg_oid": cert["sigalg_oid"],
                "version": cert["version"],
                "pubkey": f"{key_alg} {keysize.group(1)}" if keysize else key_alg,
                "serial": cert["serial"],
                "serial_octets": octets,
                "serial_sign": sign,
                "bc_state": bc_state,
                "ku_state": ku_state,
                "crit_exts": crit_exts,
                "ext_oids": ext_oids,
                "dn_types": dn_types,
                "nonascii": nonascii,
                "multi_rdn": multi,
                # RFC 5280 Appendix A.1 fixes countryName at
                # `PrintableString (SIZE (2))`. Read off the rendered
                # subject rather than the DER because the DN walk above
                # already has what it needs for its own purposes and this
                # only wants the value's length; a certificate with no
                # countryName records None, which is not a defect since
                # the attribute is not mandatory.
                "country": country_value(subject_dn),
                "openssl_ok": "yes" if ok else "no",
                "tbs": cert["tbs"],
                "signature": cert["signature"],
                "sources": {name},
                "vendors": {name.split("/")[0]},
            }

    if not found:
        raise SystemExit("error: no certificates were extracted from any update file")

    check_against_index(found, index)
    for c in found.values():
        c["pk_role"] = "platform-key" if c["sha1"] in index else "pk-issuer"
    stats = verify_signatures(found)

    unexpected = sorted(set(payload_counts) - set(KNOWN_PAYLOAD_CERTS))
    if unexpected:
        print(
            "note: the payloads now install a certificate this store did not expect:\n"
            + "\n".join(f"      {d}" for d in unexpected)
            + "\n      Re-read WHAT THE PAYLOADS HOLD before assuming it is already\n"
            "      vendored in uefi-secureboot.",
            file=sys.stderr,
        )

    certs = list(found.values())
    # Depth by fixpoint on the DER encoding of the Name; see DEPTH.
    by_subject = {c["subject_der"]: 0 for c in certs if c["subject_der"] == c["issuer_der"]}
    for c in certs:
        c["depth"] = 0 if c["subject_der"] == c["issuer_der"] else None
    changed = True
    while changed:
        changed = False
        for c in certs:
            if c["depth"] is not None or c["issuer_der"] not in by_subject:
                continue
            c["depth"] = by_subject[c["issuer_der"]] + 1
            prior = by_subject.get(c["subject_der"])
            if prior is None or c["depth"] < prior:
                by_subject[c["subject_der"]] = c["depth"]
            changed = True
    for c in certs:
        if c["depth"] is None:
            # Not self-signed and no issuer here: firmware holds it with
            # nothing above it, so this is as far up as the store reaches.
            c["depth"] = 0
    certs.sort(key=lambda c: (c["depth"], c["sha256"]))

    summary = {
        "files": len(paths),
        "pairs": pairs,
        "bag_sizes": dict(bag_sizes),
        "index_entries": len(index),
        "payload": dict(payload_counts),
        **stats,
    }
    return certs, summary


def to_pem(der: bytes) -> str:
    b = base64.b64encode(der).decode()
    body = "\n".join(b[i : i + 64] for i in range(0, len(b), 64))
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----"


#: This store's own trailing columns, after the shared ones. See THE
#: TRAILING COLUMNS for what each holds.
EXTRA_COLUMNS = [
    "pk_role",
    "vendor",
    "pubkey",
    "serial_octets",
    "serial_sign",
    "bc_state",
    "ku_state",
    "dn_string_types",
    "nonascii_dn",
    "crit_exts",
    "openssl_x509_ok",
    "source",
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
                    c["pk_role"],
                    ";".join(sorted(c["vendors"])),
                    c["pubkey"],
                    str(c["serial_octets"]),
                    c["serial_sign"],
                    c["bc_state"],
                    c["ku_state"],
                    c["dn_types"],
                    c["nonascii"],
                    c["crit_exts"],
                    c["openssl_ok"],
                    ";".join(sorted(c["sources"])),
                ]
            )
        )
    return pem, "\n".join(lines) + "\n"


def report(certs: list[dict], summary: dict) -> None:
    """Print the headline measurements, recomputed rather than quoted."""
    n = len(certs)
    roles = collections.Counter(c["pk_role"] for c in certs)
    print(
        f"  {summary['files']} update files -> {summary['pairs']} file-certificate pairs "
        f"-> {n} distinct certificates"
    )
    print(f"  bag sizes: {summary['bag_sizes']}; publisher index entries: {summary['index_entries']}")
    print("  roles: " + ", ".join(f"{k}: {v}" for k, v in sorted(roles.items())))
    print(
        f"  signatures: {summary['self_verified']}/{summary['self_signed']} self-signed verify "
        f"under their own key; {summary['verified']} of {n} verify against an issuer here; "
        f"{summary['no_issuer']} have no issuer here; {summary['unverified']} resolvable but "
        "unverifiable"
    )
    sign = collections.Counter(c["serial_sign"] for c in certs)
    print(
        f"  serials: {sign['negative']} negative, {sign['zero']} zero, "
        f"{sum(1 for c in certs if c['serial_octets'] > 20)} over 20 octets"
    )
    bc = collections.Counter(c["bc_state"] for c in certs)
    ku = collections.Counter(c["ku_state"] for c in certs)
    print("  basicConstraints: " + ", ".join(f"{k} {v}" for k, v in sorted(bc.items())))
    print("  keyUsage: " + ", ".join(f"{k} {v}" for k, v in sorted(ku.items())))
    print(f"  X.509 v1 certificates: {sum(1 for c in certs if c['version'] == 1)}")
    print(f"  openssl x509 refused: {sum(1 for c in certs if c['openssl_ok'] == 'no')}")
    print(f"  non-ASCII DNs: {sum(1 for c in certs if c['nonascii'] == 'yes')}")
    with_country = [c for c in certs if c["country"]]
    oversize_country = [c for c in with_country if len(c["country"]) != 2]
    print(
        f"  countryName: {len(with_country)} carry one, "
        f"{len(oversize_country)} are not 2 characters (RFC 5280 App A.1)"
    )
    for c in oversize_country:
        print(f"    C={c['country']!r}: {c['subject']}  [{c['sha256'][:16]}]")
    print(f"  multi-valued RDNs: {sum(c['multi_rdn'] for c in certs)}")
    types: collections.Counter = collections.Counter()
    for c in certs:
        types.update(c["dn_types"].split(";") if c["dn_types"] else [])
    print("  DN string types present: " + ", ".join(f"{k}:{v}" for k, v in types.most_common()))
    repeated = [c for c in certs if c["ku_state"].startswith("repeated")]
    for c in repeated:
        print(f"  REPEATED keyUsage ({c['ku_state']}): {c['subject']}  [{c['sha256'][:16]}]")
    crit = collections.Counter()
    for c in certs:
        crit.update(c["crit_exts"].split(";") if c["crit_exts"] else [])
    print("  critical extension OIDs: " + ", ".join(f"{k}:{v}" for k, v in crit.most_common()))
    deprecated = sum(1 for c in certs if "2.5.29.1" in c["ext_oids"])
    print(f"  carrying the 1988 authorityKeyIdentifier OID 2.5.29.1: {deprecated}")
    now = calendar.timegm(datetime.datetime(2026, 11, 28).timetuple())
    print(f"  expired at 2026-11-28: {sum(1 for c in certs if c['not_after'] < now)}")
    gt = sum(1 for c in certs if c["time_kinds"][1] == "GeneralizedTime")
    print(f"  notAfter as GeneralizedTime: {gt}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="compare against the committed fixtures")
    args = ap.parse_args()

    try:
        certs, summary = collect()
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
                "the OEM Platform Key collection has drifted from the committed fixtures:",
                file=sys.stderr,
            )
            for d in drifted:
                print(f"  {d}", file=sys.stderr)
            print(
                f"\nRe-run this script without --check, read the {STORE}-cas.tsv diff,\n"
                "and commit it. An OEM contributing or replacing a Platform Key is a\n"
                "reviewed change, not a failure to paper over -- and this store drifts\n"
                "more than its neighbours, because it grows by pull request from sixty\n"
                "vendors rather than by a programme's annual review. The publisher's\n"
                "index agreed with the update files and every self-signed certificate\n"
                "verified under its own key, so the data is authentic.",
                file=sys.stderr,
            )
            return EXIT_DRIFT
        print(f"the OEM Platform Keys match the committed fixtures ({len(certs)} certificates)")
        report(certs, summary)
        return EXIT_OK

    for name, data in files.items():
        (HERE / name).write_bytes(data)
    print(f"verified and wrote {len(certs)} OEM Platform Key certificates")
    report(certs, summary)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
