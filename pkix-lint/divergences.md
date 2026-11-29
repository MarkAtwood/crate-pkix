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
| `rfc5280.cert.aki.required` | RFC 5280 §4.2.1.1 | Error | Any |
| `rfc5280.cert.ski.required` | RFC 5280 §4.2.1.2 | Error | `IntermediateCa` |
| `rfc5280.cert.ku.keycertsign_ca_only` | RFC 5280 §4.2.1.9 | Error | Any |
| `rfc5280.cert.bc.leaf_not_ca` | RFC 5280 §4.2.1.9 | Error | Leaf |
| `rfc5280.cert.san.required_when_subject_empty` | RFC 5280 §4.2.1.6 | Error | Any |
| `rfc5280.cert.san.dnsname_syntax` | RFC 5280 §4.2.1.6 | Error | Any |
| `rfc5280.cert.nc.ca_only` | RFC 5280 §4.2.1.10 | Error | Leaf |
| `rfc5280.cert.nc.non_empty` | RFC 5280 §4.2.1.10 | Error | Any |
| `rfc5280.cert.nc.dnsname_syntax` | RFC 5280 §4.2.1.10 | Error | Any |
| `rfc5280.cert.eku.server_auth` | RFC 5280 §4.2.1.12 | Error | Leaf |
| `rfc5280.cert.aia.non_empty` | RFC 5280 §4.2.2.1 | Error | Any |
| `rfc6125.cert.san.dns_or_ip` | RFC 6125 §6.4.1 | Error | Leaf |
| `rfc8398.cert.san.mailbox` | RFC 8398 §3 | Error | Leaf |
| `rfc8398.cert.san.mailbox_equivalence` | RFC 8398 §3 | Error | Leaf |
| `rfc8551.cert.eku.email_protection` | RFC 8551 §3.3 | Error | Leaf |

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

### `rfc8398.cert.san.mailbox_equivalence` picks a case rule and an IDN library

RFC 8398 §3 requires an `rfc822Name` and a `SmtpUTF8Mailbox` naming the
same mailbox to be consistent, without specifying the comparison. The
lint compares the domain case-insensitively (RFC 5321 §2.4 makes DNS
domains case-insensitive) and the local-part case-sensitively (RFC 5321
§2.4 admits case-sensitive local-parts, so the conservative reading is
to require an exact match). Domains are normalised to A-label form with
the `idna` crate, which implements IDNA 2008; RFC 8398 does not pin an
IDNA revision, and IDNA 2003 differs for a handful of inputs.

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

### Four lints are use-case specific and will produce false positives if misregistered

`rfc5280.cert.eku.server_auth`, `rfc6125.cert.san.dns_or_ip`,
`rfc8398.cert.san.mailbox` and `rfc8551.cert.eku.email_protection` each
assert a property their spec requires of one kind of end-entity
certificate and only that kind. Registered against arbitrary leaves they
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
