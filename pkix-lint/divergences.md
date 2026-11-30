# `pkix-lint` — divergences from the RFCs it is named for

This crate's lints are named after standards-body documents —
`rfc5280.*`, `rfc6125.*`, `rfc8398.*`, `rfc8551.*` — and AGENTS.md
non-negotiable #5 puts those documents in the class the workspace
commits to transcribing faithfully. Mostly it does. This file records
where it knowingly does not, and why.

Three kinds of entry, kept apart because they carry different weight:

1. **Departures** — the lint accepts something the spec forbids, or
   rejects something it does not forbid. A reader comparing this crate's
   verdicts against another linter's will see a difference here.
2. **Interpretations** — the spec text admits more than one reading and
   the lint picks one. Another linter reading it the other way is not
   wrong.
3. **Scope** — the lint's id or citation suggests a wider rule than it
   enforces, or the lint is silent in a case a reader would expect it to
   speak.

Each lint's own rustdoc carries the full reasoning; this file exists so
you do not have to already know which lint to look at.

For comprehensive conformance checking against the web PKI's own rules,
see `pkix-policy-zlint` (wraps zlint) and `pkix-policy-pkilint`.

## Lint coverage

| Lint | Citation | Severity | Applies to |
|---|---|---|---|
| `rfc5280.cert.serial_number.max_octets` | RFC 5280 §4.1.2.2 | Error | Any |
| `rfc5280.cert.signature.algorithm_match` | RFC 5280 §4.1.1.2 | Error | Any |
| `rfc5280.cert.extensions.syntax` | RFC 5280 §4.2 | Error | Any |
| `rfc5280.cert.extensions.criticality` | RFC 5280 §4.2 | Error | Any |
| `rfc5280.cert.policies.explicit_text_encoding` | RFC 5280 §4.2.1.4 (RFC 6818 §3) | Error | Any |
| `rfc5280.cert.no_rev_avail.encoding` | RFC 9608 §2 | Error | Any |
| `rfc5280.cert.no_rev_avail.exclusive` | RFC 9608 §3 | Error | Any |
| `rfc5280.crl.extensions.criticality` | RFC 5280 §5.2, §5.3 | Error | *(CRL)* |
| `rfc5280.crl.signature.algorithm_match` | RFC 5280 §5.1.1.2 | Error | *(CRL)* |
| `rfc5280.cert.aki.required` | RFC 5280 §4.2.1.1 | Error | Any |
| `rfc5280.cert.ski.required` | RFC 5280 §4.2.1.2 | Error | `IntermediateCa` |
| `rfc5280.cert.ku.keycertsign_ca_only` | RFC 5280 §4.2.1.9 | Error | Any |
| `rfc5280.cert.bc.leaf_not_ca` | RFC 5280 §4.2.1.9 | Error | Leaf |
| `rfc5280.cert.san.required_when_subject_empty` | RFC 5280 §4.2.1.6 | Error | Any |
| `rfc5280.cert.san.dnsname_syntax` | RFC 5280 §4.2.1.6 | Error | Any |
| `rfc5280.cert.nc.ca_only` | RFC 5280 §4.2.1.10 | Error | Leaf |
| `rfc5280.cert.nc.non_empty` | RFC 5280 §4.2.1.10 | Error | Any |
| `rfc5280.cert.nc.dnsname_syntax` | RFC 5280 §4.2.1.10 | Error | Any |
| `rfc5280.cert.nc.rfc822_host_or_domain` | RFC 5280 §4.2.1.10 (RFC 9549 §2.2) | Error | Any |
| `rfc5280.cert.eku.server_auth` | RFC 5280 §4.2.1.12 | Error | Leaf |
| `rfc5280.cert.aia.non_empty` | RFC 5280 §4.2.2.1 | Error | Any |
| `rfc8551.cert.eku.email_protection` | RFC 8551 §3.3 | Error | Leaf |
| `rfc9525.cert.san.identifier_required` | RFC 9525 §4.1 rule 1 | Error | Leaf |
| `rfc9525.cert.san.dns_id_baseline` | RFC 9525 §4.1 rule 2 | Warn | Leaf |
| `rfc9598.cert.san.mailbox` | RFC 8550 §3 | Warn | Leaf |
| `rfc9598.cert.san.mailbox_local_part` | RFC 9598 §3 | Error | Leaf |
| `rfc9598.cert.san.mailbox_domain_a_label` | RFC 9598 §3 | Error | Leaf |

## Departures

### `rfc5280.cert.san.dnsname_syntax` accepts a wildcard label

RFC 5280 §4.2.1.6 requires a `dNSName` to be in the "preferred name
syntax" of RFC 1034 §3.5 as modified by RFC 1123 §2.1 — ASCII letters,
digits and hyphens. `*` is none of those, so `*.example.com` is not a
conforming `dNSName` by the letter of the spec.

The lint accepts it anyway. RFC 6125 §6.4.3 and the CA/B Forum Baseline
Requirements both provide for wildcard certificates and the public web
PKI issues them in volume; a lint reading §4.2.1.6 literally would
report an `Error` across a large fraction of any real corpus, which is
not a finding but noise that teaches an operator to ignore the lint.

The exception is as narrow as RFC 6125 draws it: `*` is accepted only as
the entire first label of a name that has further labels under it.
`*foo.example.com`, `foo.*.example.com`, `www.*` and a bare `*` are all
reported.

`rfc5280.cert.nc.dnsname_syntax` does **not** accept a wildcard, because
no specification permits one in a name-constraint base and a
`GeneralSubtree` already covers everything below its base.

### `rfc5280.cert.nc.dnsname_syntax` rejects a leading period

RFC 5280 §4.2.1.10 grants a leading period to exactly one name form, and
it is not `dNSName`:

> For URIs, the constraint applies to the host part of the name. [...]
> Examples would be "host.example.com" and ".example.com".

For `dNSName` the section describes the subtree relation without any
leading-period spelling, and never says the form is forbidden. The lint
rejects `.example.com` all the same, reasoning from §4.2.1.6's
preferred-name-syntax requirement — which the `dNSName` form carries
wherever it appears — against the URI-only allowance above.

This is a departure in the sense that matters practically: OpenSSL
accepts a leading-period `dNSName` constraint, so issuers emit them and
other implementations accept them in turn. A verifier honouring one has
to guess whether the period means "subdomains only"; one applying the
subtree rule literally gets a constraint matching nothing, since no
domain label is empty. x509-limbo's
`rfc5280::nc::invalid-dnsname-leading-period` is the test case, and its
own description calls the permissive reading a misreading of RFC 5280.

### Two retired lints enforced rules their cited RFCs do not contain

Found while migrating off RFC 6125 and RFC 8398 under `PKIX-vmur`, and
recorded here because both ids were published and both reported `Error`
on conforming certificates.

**`rfc8398.cert.san.mailbox_equivalence`** required an `rfc822Name` and
a `SmtpUTF8Mailbox` in one certificate to name the same mailbox, and
documented that requirement as a block quote attributed to RFC 8398 §3.
That quote appears nowhere in RFC 8398. The rule is also backwards: both
RFC 8398 §3 and RFC 9598 §3 partition the two name forms by whether the
Local-part is ASCII, and RFC 9598 §5 states the consequence outright —
"an SmtpUTF8Mailbox and rfc822Name will never match". A certificate
carrying both forms carries two different addresses, legitimately, and
the lint reported `Error` on exactly that. It is replaced by the two
rules RFC 9598 §3 does state: `mailbox_local_part` and
`mailbox_domain_a_label`.

**`rfc6125.cert.san.dns_or_ip`** required a `dNSName` or `iPAddress`,
citing RFC 6125 §6.4.1. The supporting quote is from §6.4.4, and it is a
rule for a *client deciding what to match*, not for a CA deciding what
to issue. RFC 9525 §4.1 states the issuance rules and contradicts the
lint: rule 1 requires at least one identifier, rule 2 makes a DNS-ID a
SHOULD, and says why — "it is legitimate for a certificate to include
only an SRV-ID or URI-ID so as to scope its use to a particular
application type". The lint reported `Error` on the XMPP and SIP shapes
the document names. It is replaced by `identifier_required` (`Error`,
rule 1) and `dns_id_baseline` (`Warn`, rule 2).

Both retired ids alias in `pkix-lint/src/ids.rs`. Neither alias
preserves the old verdict, because neither old verdict was correct.

### `rfc9598.cert.san.mailbox` is a SHOULD, and was an Error

The same pass found this lint reporting `Error` when an S/MIME leaf
carried no email identity, citing "RFC 8398 §3 (+ RFC 5280 §4.2.1.6)".
Neither section requires one; they say which form to use when an address
is present. RFC 8550 §3 governs S/MIME certificate contents and says the
address "SHOULD be in the subjectAltName extension", then puts a MUST on
the other side: "Receiving agents MUST recognize and accept certificates
that contain no email address." The lint is now `Warn` and cites RFC
8550 §3.

### `rfc5280.cert.nc.rfc822_host_or_domain` reports a constraint form `pkix-path` still enforces

RFC 9549 §2.2 removed the per-mailbox `rfc822Name` name-constraint form
from RFC 5280 §4.2.1.10, replacing the paragraph so that a base may name
only a host (`example.com`) or a domain (`.example.com`). The reason is
given in the same section: the removal is what "allows name constraints
to apply to email addresses in rfc822Name and SmtpUTF8Mailbox within
otherName", since a constraint naming one mailbox could never match a
`SmtpUTF8Mailbox`, whose local-part is non-ASCII by definition.

The lint reports such a base as an `Error`. `pkix-path` nonetheless
continues to enforce one, and the split is deliberate rather than
inherited:

- RFC 9549 removes the **ability to include** the form. That is a rule
  addressed to issuers, and it is what the lint checks.
- It says nothing about what a relying party does with a certificate
  that already carries one, and the two available readings are not
  symmetric in risk. Declining to honour a mailbox base in
  `excludedSubtrees` would stop it excluding anything — fail-open on
  precisely the constraint a CA wrote down in order to forbid a mailbox.
  Honouring it can only ever refuse more, never less.

So a certificate carrying one gets a finding telling the CA to stop, and
a path containing one is still constrained by it.

### A duplicate CRL entry is refused only for the serial under test

RFC 5280 §5.1.2.6 does not forbid a CRL listing one serial twice, and
`pkix-revocation` refuses the part of that which is a defect rather than
a profile preference.

Entry lookup returned the **first** match, so a serial listed once with
`removeFromCRL` and once with `keyCompromise` resolved by encoding order,
and two CRLs holding the same entries in a different order gave different
answers about the same certificate. That ambiguity is now
`Error::CrlDuplicateSerial`, scoped to the certificate being asked about.

A duplicate of some *other* serial is left alone. It says nothing about
the certificate under test, and refusing the whole CRL for one would be
enforcing a CA/Browser Forum CRL profile — which AGENTS.md non-negotiable
#5 puts outside this workspace, standards-body specifications being
transcribed in-workspace while industry-forum policy shells out.

x509-limbo's `crl::structure::crl-duplicate-revoked-serial` therefore
still disagrees: its duplicated serial is not the leaf's, and its own
description cites a CA/Browser Forum servercert issue rather than an RFC
clause. Classified `corpus-expectation` in
`pkix-difftest/disagreements.toml`.

**There is no CRL lint layer to put the blanket rule in.**
`pkix_lint::Scope` is `Certificate` and `Path`; nothing lints a
`CertificateList`. That is why this is recorded as a scope limit rather
than as a lint that exists — `PKIX-rhmc` carries the note that building
one is a larger piece than the finding that exposed it.

### `rfc5280.cert.extensions.criticality` covers the MUSTs, not the SHOULDs

RFC 5280 §4.2 states a criticality **MUST** for ten certificate
extensions, and the lint covers all ten: four requiring critical
(`basicConstraints` in a CA certificate, `nameConstraints`,
`policyConstraints`, `inhibitAnyPolicy`) and six requiring non-critical
(`authorityKeyIdentifier`, `subjectKeyIdentifier`,
`subjectDirectoryAttributes`, `freshestCRL`, `authorityInfoAccess`,
`subjectInfoAccess`).

The same section expresses criticality as a preference in six more
places, and the lint is silent on every one:

| extension | §4.2 says | why not linted |
|---|---|---|
| `keyUsage` | SHOULD be critical (§4.2.1.3) | advisory |
| `policyMappings` | SHOULD be critical (§4.2.1.5) | advisory |
| `issuerAltName` | SHOULD be non-critical (§4.2.1.7) | advisory |
| `cRLDistributionPoints` | SHOULD be non-critical (§4.2.1.13) | advisory |
| `subjectAltName` | SHOULD be non-critical **when the subject DN is non-empty** (§4.2.1.6) | conditional on another field |
| `extendedKeyUsage` | SHOULD NOT be critical **when `anyExtendedKeyUsage` is asserted** (§4.2.1.12) | conditional on the extension's own contents |

Mixing them in would make a finding's weight ambiguous, because the
lint's `Severity::Error` would then cover a MUST and a preference alike.
That split is not idiosyncratic: `pkilint` reports RFC 5280 §4.2's
criticality MUSTs at `ERROR` and its SHOULDs at `WARNING`, and `zlint`
carries lints for all six preferences separately from the MUSTs. Adding
the `Warn` half is `PKIX-tl42`.
The precedent for splitting on strength rather than on subject is
`rfc9525.cert.san.identifier_required` (`Error`, §4.1 rule 1) beside
`rfc9525.cert.san.dns_id_baseline` (`Warn`, §4.1 rule 2). A
`Severity::Warn` sibling for the six is a reasonable thing to add; it has
not been added, and this is where that is recorded rather than left for a
reader to infer from the table's absence.

One of the ten is conditional and worth stating because a careless
reading over-reports: §4.2.1.9 requires `basicConstraints` critical "in
all CA certificates", so an end-entity certificate carrying a
non-critical one is addressed nowhere in that sentence and the lint
passes it.

### `rfc5280.crl.extensions.criticality` takes §5's explicit MUSTs only

The CRL counterpart of the certificate criticality lint, and the first
`Scope::Crl` lint here. It covers the five places RFC 5280 §5 states a
criticality requirement in a sentence addressed to the issuer:
`cRLNumber` (§5.2.3, non-critical), `deltaCRLIndicator` (§5.2.4,
critical), `freshestCRL` (§5.2.6, non-critical), `authorityInfoAccess`
(§5.2.7, non-critical) and the `certificateIssuer` CRL *entry* extension
(§5.3.3, critical).

§5 also specifies criticality **declaratively** — "the issuing
distribution point is a critical CRL extension" — with no sentence
telling an issuer what to do. Three extensions are described that way and
only that way, and none is in the table:

| extension | § | §5 says |
|---|---|---|
| `issuingDistributionPoint` | 5.2.5 | "is a critical CRL extension" |
| `reasonCode` | 5.3.1 | "is a non-critical CRL entry extension" |
| `invalidityDate` | 5.3.2 | "is a non-critical CRL entry extension" |

Reading the declarative form as normative is defensible. §5.2.4 uses it
for `deltaCRLIndicator` and then backs it with "MUST include a critical
delta CRL indicator extension", which is why that one *is* in the table —
so the form clearly can carry normative weight. The position taken here
is narrower: this lint reports `Severity::Error`, and an `Error` should be
able to quote a sentence. Anyone adding those three should record the
reasoning rather than just the rule.

`issuingDistributionPoint` is not unchecked in practice.
`pkix-revocation` refuses a CRL carrying an unrecognised critical
extension and processes IDP itself, so the only unreported case is a
*non*-critical IDP, which cannot change a revocation verdict.

### What the CRL lint layer is for, beside `pkix-revocation`

`Scope::Crl` and [`LintRunner::run_crl`] exist because RFC 5280 profiles
a `CertificateList` in §5 as carefully as it profiles a certificate in
§4, and until `PKIX-rhmc` there was nowhere in this workspace to say so.

The division matches the one already drawn for certificates.
`pkix-revocation` decides whether a CRL can be **used**: it checks the
part of §5 that §6.3.3 needs in order to reach a revocation verdict, and
refuses a CRL it cannot draw a conclusion from. The lint layer reports the
rest of §5 — what a conforming issuer must emit — advisorily.

So the two overlap on purpose in places. A critical `cRLNumber` is
refused outright by `pkix-revocation` (`Error::CrlNumberCritical`) and
also reported here, because an operator may want to know what their CA
emits rather than only that a check failed. A critical
`authorityInfoAccess` is reported only here; nothing about it obstructs a
verdict.

**There is no CABF CRL profile yet.** The CA/Browser Forum rule that a
CRL must not list a serial twice — the one that leaves x509-limbo's
`crl::structure::crl-duplicate-revoked-serial` disagreeing — would now
have somewhere to live, in `pkix-lint-cabf` with `Scope::Crl`. It has not
been written.

### RFC 6818 reversed §4.2.1.4's encoding rule, and the lint follows RFC 6818

`rfc5280.cert.policies.explicit_text_encoding` reports an `explicitText`
encoded as `IA5String`. Under **unamended** RFC 5280 that was an explicit
`MAY`, so a CA that chose it was following the specification as written.
RFC 6818 §3 replaced the paragraph:

| encoding | RFC 5280 | RFC 6818 §3 |
|---|---|---|
| `utf8String` | SHOULD | SHOULD |
| `ia5String` | MAY | **MUST NOT** |
| `visibleString` | MUST NOT | acceptable, less preferred |
| `bmpString` | MUST NOT | acceptable, less preferred |

Both directions flipped. The lint reports the RFC 6818 reading, including
*accepting* `visibleString` and `bmpString`, which unamended RFC 5280
forbade — so on this rule the lint is deliberately looser than the base
document in two places and stricter in one. RFC 6818 has been what
updates the profile since January 2013; RFC 5280 unamended has not been
the specification for that long.

Only the `MUST NOT` is reported. The preference for `utf8String` over the
other two is a SHOULD, and this lint's `Severity::Error` is for the
prohibition.

### The `explicitText` tag is read directly, not decoded

`x509_cert::ext::pkix::certpolicy` cannot represent two of the four
`DisplayText` alternatives — `visibleString` and `bmpString` are absent
from the enum as of x509-cert 0.3.1, and the type's own documentation says
so. It also declares `UserNotice::notice_ref` as
`Option<GeneralizedTime>` where RFC 5280 says `NoticeReference`, which it
defines correctly in the same module and never uses.

Using the typed API would therefore invert the lint: the one encoding RFC
6818 prohibits decodes cleanly, and the two it newly permits fail to
decode and would be reported as malformed. So the lint walks the
`UserNotice` SEQUENCE at the TLV level and reads the `DisplayText` tag,
which is all the rule needs — the prohibition is about the encoding, and
the encoding is the tag.

A malformed qualifier produces no finding here;
`rfc5280.cert.extensions.syntax` owns a malformed extension (PKIX-64rb).

### RFC 6818 §5's domainComponent conversion is not a verifier rule

RFC 6818 §5 replaced RFC 5280 §7.3's first paragraph, adding that the
`ToASCII` conversion for an IDN label in a `domainComponent` attribute
must be performed "with the UseSTD3ASCIIRules flag set".

Nothing here implements it, and nothing should: §7.3 tells whoever
*constructs* a distinguished name how to encode a label into it. This
workspace compares distinguished names as DER — byte-wise, per RFC 5280
§7.1's requirement — and performs no IDN conversion on a
`domainComponent` anywhere. There is no conversion step for the flag to
apply to.

An implementation that did convert would need the flag. Recorded here so
that if one is ever added, the requirement is already written down rather
than rediscovered.

### `rfc5280.cert.no_rev_avail.exclusive` reports a rule addressed to verifiers

RFC 9608 §3 lists four things a certificate carrying `noRevAvail` must
not also contain, and ends: "If any of the above are violated in a
certificate, then the relying party MUST consider the certificate
invalid."

That is an instruction to a verifier, not to an issuer, so unlike most of
what this module reports the rule has a second home in path validation —
and `pkix-path` now enforces it there, with
`Error::NoRevAvailProfileViolation`.

It has to. §4 says a certificate carrying `noRevAvail` is not
revocation-checked at all: RFC 5280 §6.1.3 step (a)(3) is skipped, and
`pkix_chain::sans_io::revocation_targets` implements that by omitting
such a certificate. So the certificate gets to tell a relying party not
to check its revocation status. §3 is the whole of what keeps that from
being an escape hatch, because a conforming `noRevAvail` certificate
names nowhere revocation information could be published — without the
guard, anyone who could get the extension into a certificate would
escape revocation permanently.

This lint remains the issuance-side half and reports the same
certificate advisorily. The overlap is deliberate: a caller that lints
before issuing finds the fault with no chain to validate, and a relying
party that never lints anything is still protected.

### An undecodable `authorityInfoAccess` is this lint's finding, not the syntax lint's

Everywhere else in this module an extension that does not decode is
`rfc5280.cert.extensions.syntax`'s finding and the reading lint returns
`NotApplicable` — PKIX-64rb settled that, so one lint owns every decode.

`rfc5280.cert.no_rev_avail.exclusive` is the exception. RFC 9608 §3
permits an `authorityInfoAccess` alongside `noRevAvail` but forbids it
from carrying an `id-ad-ocsp` accessMethod, and the consequence of a
violation is that the certificate is invalid. A prohibition that cannot
be shown to hold has not been met, so an AIA that does not decode is
reported here rather than passed over. The syntax lint reports the decode
as well, and both findings are correct about the same certificate.

### `rfc5280.cert.aki.required` has a second exception, from RFC 9925

RFC 5280 §4.2.1.1 requires the `keyIdentifier` field in every certificate
a conforming CA issues, with one exception for a self-signed certificate
distributing a public key. This lint applies that exception on the weaker
self-*issued* test, for the reason recorded on `is_self_issued`.

RFC 9925 §3.3 adds a second exception by amending §4.2.1.1 directly:
"This document updates [RFC5280] to also permit omitting the authority
key identifier in unsigned certificates." The lint honours it.

It is not a widening of the first exception. RFC 9925 §3.2 says an
unsigned certificate "is not considered self-signed or self-issued", and
§3.2's short placeholder-issuer form — one RDN holding `id-rdna-unsigned`
with a zero-length `UTF8String` — is not structurally self-issued either,
since that name is not the subject. Before this exception the lint
reported that form for omitting an extension the document defining it
says to omit.

### Nothing in this workspace implements the rest of RFC 9925, deliberately

RFC 9925 §4 says how an X.509 validator should comply with it, and the
answer is to do nothing:

> X.509 applications are thus RECOMMENDED to satisfy these requirements
> by ignoring this document and instead treating id-alg-unsigned as the
> same as an unrecognized signature algorithm.

`pkix-path` recognises no such algorithm, so §4's "receivers MUST reject
id-alg-unsigned" holds by construction. `pkix-path/tests/unsigned_certificates.rs`
pins that rather than assuming it, because it is a claim about an absence
and §5 names what reintroducing it would be: "vulnerabilities analogous
to those described in [JWT]", which is `alg: none`.

There is no lint for §3's construction rules — parameters omitted, a
zero-length `signatureValue`, `issuerUniqueID` omitted, authority key
identifier and issuer alternative name omitted, key usage and basic
constraints reflecting the subject. Those are requirements on a sender,
and the one that interacts with an existing RFC 5280 lint is handled
above. `is_unsigned_certificate` is public, so a downstream crate that
produces unsigned certificates can lint its own output against §3
without re-deriving the predicate.

## Interpretations

### `rfc5280.cert.serial_number.max_octets` reads "20 octets" as encoded content

RFC 5280 §4.1.2.2 says "Conforming CAs MUST NOT use serialNumber values
longer than 20 octets" without saying whether that counts the DER
INTEGER's content bytes (including a leading `0x00` sign-padding byte) or
the unsigned value after stripping it. The two differ by one octet
whenever the unsigned high bit is set.

The lint uses the encoded-content reading, matching zlint and pkilint and
the literal text. `x509-cert` itself straddles the ambiguity — its
`SerialNumber` refuses 21 bytes on construction but accepts them on
decode. An operator wanting the other reading sets the `max-octets`
parameter to 21.

### `rfc9598.cert.san.mailbox_domain_a_label` reports an encoding choice, not Punycode validity

RFC 9598 §3 requires a `SmtpUTF8Mailbox` domain label containing
non-ASCII characters to be stored in A-label form. The lint reports a
label carrying a non-ASCII octet, which is a U-label and therefore
prohibited. It does **not** check that an existing `xn--` label is
well-formed Punycode decoding to a valid U-label under RFC 5891 §4 —
that is label syntax, which `rfc5280.cert.san.dnsname_syntax` covers.

The suggested A-label in the finding's detail is computed with the
`idna` crate, which implements IDNA 2008. RFC 9598 cites RFC 5890 and
does not pin an IDNA revision; IDNA 2003 differs for a handful of
inputs, so the suggestion is advisory and the finding stands without it
when conversion fails.

### `rfc9525.cert.san.identifier_required` does not count application-specific identifiers

RFC 9525 §4.1 rule 1 requires at least one identifier. Rule 6 permits
"other application-specific identifiers for compatibility with a
deployed base" and declares them out of scope for the specification,
naming no OIDs. The lint counts only the four types RFC 9525 §1.5
defines — DNS-ID, IP-ID, SRV-ID, URI-ID — so a certificate whose only
identifier is an `otherName` the document does not define gets an
`Error`.

That is the conservative direction for a MUST, and it is a deliberate
divergence: such a certificate may satisfy rule 1 as its own protocol
reads it. The alternative is to treat every unrecognised `otherName` as
an identifier, which makes the lint unable to report the case it exists
for — a leaf with a SAN that binds it to nothing a TLS client can match.
A deployment with such an identifier should record a deviation rather
than have the lint guess.

## Scope

### A malformed extension is reported by one lint, not by every reader

Every lint whose rule is about an extension's *contents* returns
`NotApplicable` when the extension does not decode. `rfc5280.cert.extensions.syntax`
is the one lint that reports the decode, under §4.2.

The consequence worth knowing: an `rfc5280.*` lint can stay silent on a
certificate that is definitely non-conforming, and **a lint set holding
any content lint must also hold `rfc5280.cert.extensions.syntax`** or
the defect is reported by nothing at all. The three profiles in this
workspace that bundle content lints all do.

The reasoning, and the measurement that chose this over the alternative
(each reader reporting its own `Error`), are in the `rfc5280` module
documentation under "A malformed extension is one lint's finding, not
every reader's". PKIX-64rb.

### `rfc5280.cert.extensions.syntax` covers seventeen extensions, not all of them

The seventeen RFC 5280 defines for a certificate: §4.2.1.1 through
§4.2.1.15, §4.2.2.1 and §4.2.2.2. Two further certificate extensions
this crate's dependency can decode are deliberately out:
`privateKeyUsagePeriod` (2.5.29.16) was RFC 3280 §4.2.1.4 and RFC 5280
dropped it, and the Signed Certificate Timestamp List is RFC 6962.

An `extnID` outside the seventeen is not examined and is not a defect:
§4.2 provides for private extensions, and the rule about *unrecognised
critical* extensions is a path-validation rule that `pkix-path`
enforces.

### `rfc5280.cert.san.required_when_subject_empty` covers one half of §4.2.1.6

§4.2.1.6 states two rules about `subjectAltName` criticality. The MUST —
critical when the subject is an empty SEQUENCE — is this lint. The other
half is a SHOULD ("conforming CAs SHOULD mark the subjectAltName
extension as non-critical" when the subject is non-empty) and is not
enforced here at all, because an `Error` would assert a MUST the RFC
does not contain. CA/B Forum BR §7.1.2.7.12 states it as a MUST NOT, and
`pkix_lint_cabf::cabf_tls_br::SanCriticalityLint` enforces that.

### Five lints are use-case specific and will produce false positives if misregistered

`rfc5280.cert.eku.server_auth`,
`rfc9525.cert.san.identifier_required`,
`rfc9525.cert.san.dns_id_baseline`, `rfc9598.cert.san.mailbox` and
`rfc8551.cert.eku.email_protection` each assert a property their spec
requires of one kind of end-entity certificate and only that kind. Registered against arbitrary leaves they
report an `Error` on every certificate of another kind — an S/MIME cert
has no `id-kp-serverAuth` and should not.

Register them through a use-case-specific `LintProfile` that bundles
them with their siblings: `pkix_profiles::BasicTlsProfile` and
`pkix_profiles::BasicSmimeProfile` are the canonical bundlers. There is
deliberately no "generic RFC-conformance" bundle that mixes them.

## Cross-references

- AGENTS.md non-negotiable #5 — the three policy classes, and why
  standards-body specs are transcribed in-workspace while
  industry-forum policy is not
- AGENTS.md non-negotiable #8 — lint id naming, and the retired-id table
- `pkix-lint-cabf/divergences.md` — the same file for the CA/B Forum
  lint set
- `pkix-lint/src/ids.rs` — every retired lint id and its replacement
