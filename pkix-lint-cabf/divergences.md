# `pkix-lint-cabf` — divergences from current CA/B Forum BR

This crate is a hand-authored snapshot of a small curated subset of CA/B
Forum Baseline Requirements predicates, exposed as `pkix-lint::Lint`
impls per AGENTS.md non-negotiable #5's "unprincipled exception"
clause. It is **reference, not authoritative.** The BR text is the
only canonical source.

This file records:

1. Which CA/B Forum specs and which version of each this crate was last
   refreshed against.
2. Known divergences between this crate's shipped lints and the
   upstream BR text — both intentional and unintentional.
3. The policy under which this crate is refreshed.

For **comprehensive** CA/B Forum predicate coverage, see the sibling
crate `pkix-policy-zlint`, which wraps zlint's ~400 BR-conformance
checks via subprocess at runtime (PKIX-jy95.10).

## Last refresh

| Spec | Version | Refresh date |
|---|---|---|
| CA/B Forum TLS BR | 2.2.6 | 2026-05-13 |

The S/MIME and CS BR documents are also audited at the workspace
level (see `pkix-profiles-cabf/divergences.md`), but this crate
currently ships lints only for TLS BR.

## Lint coverage

| Lint | Citation | Severity | Applies to |
|---|---|---|---|
| `cabf.br.tls.validity.max` | TLS BR §6.3.2 (SC-081) | Error | Leaf |
| `cabf.br.tls.signature.sha1_prohibited` | TLS BR §7.1.3 | Error | Any |
| `cabf.br.tls.spki.rsa_key_size` | TLS BR §6.1.5 | Error | Any |
| `cabf.br.tls.san.required` | TLS BR §7.1.2.7.12 | Error | Leaf |
| `cabf.br.tls.eku.server_auth` | TLS BR §7.1.2.7.10 | Error | Leaf |
| `cabf.br.tls.bc.ca_flag` | TLS BR §7.1.2.10.4 | Error | `IntermediateCa` |
| `cabf.br.tls.san.criticality` | TLS BR §7.1.2.7.12 | Error | Leaf |
| `cabf.br.tls.cn.matches_san` | TLS BR §7.1.4.3 | Error | Leaf |
| `cabf.br.tls.aki.root_profile` | TLS BR §7.1.2.1.3 | Error | `IntermediateCa` |
| `cabf.br.tls.bc.subscriber_ca_flag` | TLS BR §7.1.2.7.8 | Error | Leaf |
| `cabf.br.tls.bc.subscriber_path_len` | TLS BR §7.1.2.7.8 | Error | Leaf |
| `cabf.br.tls.spki.ec_named_curve` | TLS BR §7.1.3.1.2 | Error | Any |
| `cabf.br.tls.crl.version.v2` | TLS BR §7.2.1 | Error | *(CRL)* |
| `cabf.br.tls.crl.extensions.criticality` | TLS BR §7.2.2 | Error | *(CRL)* |
| `cabf.br.tls.crl.entry.reason_code` | TLS BR §7.2.2 | Error | *(CRL)* |
| `cabf.br.tls.crl.validity.next_update` | TLS BR §7.2 | Error | *(CRL)* |
| `cabf.br.tls.crl.scope.indirect` | TLS BR §7.2 | Error | *(CRL)* |

Seventeen lints: twelve certificate lints and, since `PKIX-74lu`, five
`Scope::Crl` lints for the §7.2 CRL profile. The table above was stale by
two before `PKIX-u2py` added the third:
`cabf.br.tls.bc.subscriber_ca_flag` arrived from `pkix-lint` with the
citation audit and `cabf.br.tls.spki.ec_named_curve` under `PKIX-mxj4`,
and neither was added here. The authority is
`cabf_tls_br::all_lints()`, which a test pins id by id; this table is a
reader's copy of it and the count is the part that rots first. `all_lints()` holds both
sets, so one `LintRunner` serves `run_cert` and `run_crl` with each
reaching only its own scope.

Nine lints, up from six under PKIX-9kag. The three added then are
recorded against AGENTS.md non-negotiable #5's marquee bar in that
bead: `cn.matches_san` clears it comfortably, and the other two were
admitted on a corpus-coverage motive that the rule now explicitly
refuses. They were kept; the motive was not.

A lint set holding any of these must also hold
`rfc5280.cert.extensions.syntax`, which is the one lint that reports a
malformed extension — five of the nine read an extension's contents and
return `NotApplicable` when it does not decode (PKIX-64rb).
`pkix_profiles_cabf::WebPkiProfile` bundles it, which is why its lint
list is `all_lints()` plus one non-CA/B-Forum id.

## Intentional divergences

### There is no CA/B Forum lint for the `signatureAlgorithm` match

BR §7.2's CRL Fields table requires the encoded `signatureAlgorithm` to
be "byte-for-byte identical to the `tbsCertList.signature`". No
`cabf.br.tls.crl.*` lint checks it, because
`rfc5280.crl.signature.algorithm_match` already does.

RFC 5280 §5.1.1.2 states the same rule in weaker words — the outer field
"MUST contain the same algorithm identifier as the signature field in the
sequence TBSCertList" — which on a literal reading admits two encodings
of one algorithm, such as absent versus explicit NULL parameters. The
forum's phrasing closes that.

The RFC lint compares the decoded `AlgorithmIdentifier` structurally, so
the `parameters` field compares as the ASN.1 value it is and the two
encodings are not equal. The stricter rule is therefore already enforced,
and a second lint would fire on the same certificate for the same reason
with a different id — which costs an operator two deviations for one
defect. There is a test for the distinguishing case
(`the_same_oid_with_different_parameter_encodings_is_refused`) so that
this claim is checked rather than asserted.


### The duplicate-serial rule is not in the BRs, so no lint asserts it

`PKIX-74lu` was filed to write it, and it cannot be written as stated.

x509-limbo's `crl::structure::crl-duplicate-revoked-serial` expects a CRL
listing one serial twice to be rejected, and cites
[cabforum/servercert#589](https://github.com/cabforum/servercert/issues/589).
**That issue is open.** Its first sentence is "Neither RFC 5280 nor the
TLS Baseline Requirements (BRs) clearly specify whether a serial number
can be listed multiple times on a Certificate Revocation List", and it
ends by proposing that the BRs be changed. The words "more than once" and
"duplicate" appear nowhere in the current BR text.

So the rule exists in neither document this workspace transcribes, and a
`cabf.br.tls.crl.*` lint for it would cite a requirement that has not
been ratified. None does.

What *is* real about the underlying concern is handled where it belongs.
`pkix-revocation` refuses a CRL whose duplicate entry concerns the
certificate under test (`Error::CrlDuplicateSerial`, `PKIX-rhmc`),
because entry lookup returned the first match and the verdict therefore
depended on encoding order — which is #589's "greater concern", stated as
a defect rather than a profile preference. The blanket rule, covering a
duplicate of any serial, waits for a ballot.

x509-limbo's testcase stays classified `corpus-expectation` in
`pkix-difftest/disagreements.toml` for exactly this reason.

### `cabf.br.tls.crl.validity.next_update` reads "12 months" as 366 days

BR §7.2 allows `nextUpdate` "at most 12 months after the `thisUpdate`"
for CRLs not covering Subscriber Certificates. Neither the BRs nor RFC
5280 define a month, and twelve real months span between 365 and 366
days.

The lint uses 366, the longest reading, so it reports only a CRL that
exceeds the bound however a month is counted. It therefore under-reports
a CRL exceeding twelve calendar months by less than a day. That is the
right direction to miss in: the alternative is an `Error` on a
conforming CRL, and a lint's false positive costs an operator a change
they did not need to make.

### The 10-day Subscriber bound is applied only when the CRL says so

The same BR §7.2 row allows "at most 10 days" for CRLs covering
Subscriber Certificates — a far tighter bound, and the one that bites in
practice. Whether a CRL covers Subscriber Certificates is not generally
visible in the CRL.

It is visible in one case: an `issuingDistributionPoint` asserting
`onlyContainsUserCerts` declares the scope to be end-entity
certificates. The lint applies the 10-day bound then, and the 12-month
bound otherwise.

Assuming Subscriber scope in the absence of an IDP would report every
conforming CA-certificate CRL with a monthly cadence, so the gap is
deliberate. A caller who knows the scope out of band knows more than the
CRL does, and nothing here can.


### Not predicate-comprehensive

This crate ships six marquee lints. Full TLS BR predicate coverage
(roughly one Lint per BR sub-section, matching zlint's CA/B Forum
ruleset) is intentionally out of scope here.

### `BcCaFlagLint` cites the umbrella `BasicConstraints` section

The lint's `applies_to = IntermediateCa` scope covers every kind of
TLS BR Sub CA certificate (Cross-Cert §7.1.2.2, Tech-Constrained
Non-TLS §7.1.2.3, Tech-Constrained TLS §7.1.2.5, TLS §7.1.2.6). All
four of those Sub CA profiles cross-reference §7.1.2.10.4 (CA
Certificate Basic Constraints) for the `cA=TRUE` rule, so this lint
cites the umbrella section directly rather than pinning a single Sub
CA flavor. Earlier versions cited §7.1.2.5 (Tech-Constrained TLS)
specifically, which was structurally too narrow.

### No S/MIME BR or CS BR lint module

`pkix-profiles-cabf` ships `SmimeMailboxValidated` and `CodeSigningProfile`
profile types, but this crate currently has no corresponding lint
modules. Per-predicate enforcement for those BR families is the job
of `pkix-policy-zlint`.

### `cabf_tls_br` lints are not gated by a `LintProfile::version`

`pkix_profiles_cabf::WebPkiProfile::version()` returns `"2.2.6"` after
the most recent refresh. The six lint checks in `cabf_tls_br` evaluate
the same predicates regardless of which BR version a caller is
targeting — lint behavior does not branch on the version string.
Callers needing per-version behavioral differences should layer their
own profile.

## Out of scope by design

- `pkix-lint-mozilla`, `pkix-lint-fedramp`, `pkix-lint-dod`,
  `pkix-lint-etsi` — barred by the AGENTS.md non-negotiable #5
  "not a template" clause. Other industry-forum / vendor policies
  must come in via policy-adapter crates that defer to upstream tools,
  not via workspace-internal transcription.
- Per-cert lints requiring cross-cert correlation (e.g. CA name
  consistency across a chain) — out of scope for the per-cert `Lint`
  shape.

## Refresh policy

Same wholesale-audit policy as `pkix-profiles-cabf`: refreshed when
the workspace maintainer pulls in updated BR sources under `specs/`,
not per-ballot. Between refreshes, citations may drift behind the
upstream specs.

If you depend on bit-exact CA/B Forum conformance, **fork and review**.
The crate-level rustdoc says so explicitly.

PRs that point out a divergence (citation, behavior, or coverage gap)
are welcome. File the divergence here first, then either propose the
fix in the same PR or split it into a follow-up.

## Cross-references

- AGENTS.md non-negotiable #5 — three-mode policy-class architecture
  and the unprincipled-exception clause that admits this crate.
- AGENTS.md spec-taxonomy principle (PKIX-mzsk).
- `pkix-policy-zlint` — principled predicate-comprehensive CA/B Forum
  coverage (PKIX-jy95.10).
- `pkix-profiles-cabf/divergences.md` — sibling divergence record for
  the profile side of the unprincipled exception.
