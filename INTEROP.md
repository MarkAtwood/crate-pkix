# Real-world interoperability divergences

This document captures **concrete cases** where `pkix-path` produces a
verdict that disagrees with one or more other shipping X.509 path
validators (OpenSSL, pyca/cryptography, …), along with our reasoning
for which behaviour `pkix-path` follows.

The findings here are sourced from `pkix-difftest`
([`pkix-difftest/`](pkix-difftest/)), the differential testing harness
that runs every chain through `pkix-path` plus one or more external
oracles and classifies the verdict tuple. The PKITS baseline in
`pkix-difftest/baseline-pkits-analysis.md` is the canonical artefact
this document distils.

## Reading this document

Each section names a concrete divergence class, with:

* A characteristic chain (PKITS test name, which is stable across
  PKITS releases).
* The verdict each oracle produces on that chain.
* Our reasoning ("we side with X because Y").
* The status: **intentional** (we will not change), **bug**
  (`pkix-path` is wrong, follow-up bead filed), or **harness limitation**
  (the chain shape exposes a `pkix-difftest` gap, not a real
  divergence).

This is a living document. PRs that change `pkix-path` verdict
behaviour and affect any divergence here MUST update this file in the
same commit.

## Current status

* **Zero correctness regressions detected** against OpenSSL across the
  247 PKITS chains the harness can classify. Every chain where
  `pkix-path` and OpenSSL disagree is documented below as either
  intentional or harness limitation.
* That is a statement about PKITS, not about everything. §9 below is a
  divergence found by building a chain PKITS has no vector for, and it
  is the only entry here where `pkix-path` is the **more lenient** of
  the two. A corpus cannot report a gap it contains no case for.
* §10 is sourced from x509-limbo rather than PKITS, and is a class
  rather than a single chain: 32 of the 35 chains where `pkix-path`
  disagrees with that corpus are one stance, stated once there instead
  of thirty-two times. Reading past them is what found the three defects
  its carve-outs record.

## 1. pyca rejects critical PolicyMappings, InhibitAnyPolicy, PolicyConstraints

* **Characteristic chain**: `4.10.1.1 Valid Policy Mapping Test1
  (Subpart 1)` (and 27 similar)
* **Verdicts**:
  * `pkix-path`: Pass
  * `openssl`: Pass
  * `pyca`: `Fail (VerificationError: ... invalid extension: 2.5.29.33:
    certificate contains unaccounted-for critical extensions)`
* **Reasoning**: pyca's `PolicyBuilder.build_client_verifier()` uses
  the CA/B Forum-flavoured extension policies and explicitly does not
  handle PolicyMappings (OID 2.5.29.33), InhibitAnyPolicy (2.5.29.54),
  or PolicyConstraints (2.5.29.36). When these extensions appear
  marked critical, pyca rejects the cert because *any* unhandled
  critical extension is rejected per its policy. RFC 5280 §6.1.4
  *requires* a path validator to process these extensions; OpenSSL
  and `pkix-path` do, so they accept. **`pkix-path` sides with the
  RFC.** `pyca`'s behaviour is a deliberate design choice for WebPKI
  conformance, not an interpretation we should match.
* **Status**: intentional. No action.

## 2. pyca DN comparison stricter than RFC 4518

* **Characteristic chain**: `4.3.3 Valid Name Chaining Whitespace
  Test3` (and 4 similar)
* **Verdicts**:
  * `pkix-path`: Pass
  * `openssl`: Pass
  * `pyca`: `Fail (VerificationError: ... candidates exhausted: all
    candidates exhausted with no interior errors)`
* **Reasoning**: PKITS 4.3.3 / 4.3.4 / 4.3.5 / 4.3.10 / 4.3.11 chain
  certs whose Subject and Issuer DNs differ in whitespace,
  capitalisation, or PrintableString-vs-UTF8String encoding. RFC 4518
  defines string preparation that normalises away these differences;
  RFC 5280 §6.1 requires DN comparison to follow that normalisation.
  `pkix-path` and OpenSSL implement the normalisation; pyca uses
  byte-equal comparison, which rejects these chains. **`pkix-path`
  sides with the RFC.**
* **Status**: intentional. (Note: `pkix-path`'s RFC 4518 implementation
  is partial — see PKIX-l63j for the planned RFC 4518 work.)

## 3. pyca rejects negative serial numbers and pre-1950 GeneralizedTime

* **Characteristic chains**:
  * `4.4.15 Invalid Negative Serial Number Test15` (negative serial)
  * `4.2.4 Valid GeneralizedTime notBefore Date Test4` (date in 1950–2049 range)
* **Verdicts**:
  * `pkix-path`: Pass
  * `openssl`: Pass
  * `pyca`: `Fail` with reasons "certificate serial number cannot be
    negative" or "validity dates between 1950 and 2049 must be UtcTime"
* **Reasoning**: RFC 5280 §4.1.2.2 says "the serial number MUST be a
  positive integer", and §4.1.2.5 says dates ≤ 2049 MUST use UTCTime
  rather than GeneralizedTime. pyca enforces both literally; OpenSSL
  and `pkix-path` are lenient because real-world certs in the wild
  violate these MUSTs and the validators that ship with browsers and
  TLS stacks accept them. **`pkix-path` sides with the wild here**:
  rejecting these chains breaks more real-world traffic than it
  protects against.
* **Status**: intentional, but worth flagging if you operate in a
  regulated environment that wants strict RFC 5280. If so, file an
  issue requesting a `ValidationPolicy` flag.

## 4. pkix-path enforces NameConstraints; OpenSSL is lenient on some types

* **Characteristic chain**: 12 PKITS §4.13 NameConstraint tests
* **Verdicts**:
  * `pkix-path`: `Fail (name constraints violated at certificate index 0)`
  * `openssl`: Pass
  * `pyca`: Pass (when supported), `Fail (unsupported name constraint
    type)` for URI nameConstraints
* **Reasoning**: OpenSSL ships a partial NameConstraint implementation
  with documented gaps on some general-name types (particularly URI
  and DirName). `pkix-path` implements the full §4.2.1.10 set per RFC
  5280. **`pkix-path` sides with the RFC.** This is the kind of
  divergence where being stricter than OpenSSL is the right call —
  NameConstraints exist to bound CA authority and OpenSSL's leniency
  has been the subject of real-world CVEs.
* **Status**: intentional.

## 5. pkix-path enforces RFC 5280 §6.1.5 policy state machine

* **Characteristic chain**: 30 PKITS chains around `4.8.* Certificate
  Policies` and `4.9.* RequireExplicitPolicy`
* **Verdicts**:
  * `pkix-path`: `Fail (certificate policy violation at chain index N)`
  * `openssl`: Pass
* **Reasoning**: RFC 5280 §6.1.5 specifies a complex policy
  intersection state machine (`valid_policy_tree`, `explicit_policy`,
  `policy_mapping_inhibit`, `inhibit_any_policy`). The spec is
  famously underspecified at the edges and OpenSSL implements a
  lenient version that accepts more chains than the literal RFC
  reading. `pkix-path` implements the literal reading. **`pkix-path`
  sides with the RFC.** This is exactly the kind of feature that
  exists for a reason — policy constraints let CAs scope their
  delegations to specific OIDs.
* **Status**: intentional. If a downstream consumer needs the lenient
  OpenSSL behaviour, file an issue requesting a permissive
  `ValidationPolicy` flag.

## 6. PKITS chains where pkix-path appears to fail signature validation

* **Characteristic chains**: 13 PKITS §4.4 (Separate Cert/CRL Keys)
  and §4.14 (Indirect CRL / cRLIssuer) plus some §4.5 self-issued
  rollover chains
* **Verdicts**:
  * `pkix-path`: `Fail (signature invalid at chain index N)`
  * `openssl`: Pass
* **Reasoning**: PKITS' `vectors.json` `CertPath` field is intended as
  a *bundle* for path-builders, not a pre-ordered signature chain. For
  these specific tests, `CertPath` includes a CRL-signing cert in a
  position that does not match the actual signature linkage.
  `pkix-path` is positional — it expects `chain[i+1]` to be the
  issuer of `chain[i]` — so it correctly rejects the chain on
  signature. OpenSSL does its own path-building from the bundle and
  finds the actual signature path.
* **Status**: **harness limitation**, not a real divergence. The
  harness's PKITS loader passes `CertPath` through verbatim; the
  proper fix is path-building integration, tracked as
  [PKIX-t0w4](.beads/).

## 7. PKITS §4.7.4 / §4.7.5 (cRLSign on intermediate) — opt-in via policy flag

* **Characteristic chains**:
  * `4.7.4 Invalid keyUsage Critical cRLSign False Test4`
  * `4.7.5 Invalid keyUsage Not Critical cRLSign False Test5`
* **Verdicts (default policy)**:
  * `pkix-path`: Pass
  * `openssl`: Pass (RFC-literal reading)
  * PKITS metadata: must-fail
* **Reasoning**: RFC 5280 §6.1.4(n) only requires the `keyCertSign` bit
  on intermediates; the literal §6.1 state machine does not check
  `cRLSign`. PKITS conflates path validation with revocation
  infrastructure: a CA cert without `cRLSign` cannot revoke certs it
  issued, so PKITS treats such chains as invalid even at path-validation
  time. `pkix-path` defaults to the RFC-literal reading.
* **Configurable strictness**: set
  `ValidationPolicy::require_crl_sign_on_cas = true` to opt into PKITS
  conformance. With the flag on, any intermediate whose `KeyUsage`
  extension is present but lacks `cRLSign` is rejected with
  `Error::CrlSignMissing { index }`. Default remains `false`; existing
  callers see no behavioural change.
* **Status**: intentional default; opt-in flag exposed. Tracked as
  PKIX-0x9z.

## 8. PKITS DSA chains — DSA verification is opt-in and not yet implemented

* **Characteristic chains**:
  * `4.1.4 Valid DSA Signatures Test4`
  * `4.1.5 Valid DSA Parameter Inheritance Test5`
* **Verdicts**:
  * `pkix-path`: `Fail (unsupported signature algorithm)`
  * `openssl`: Pass
  * `pyca`: Fail (`Forbidden public key algorithm`)
  * PKITS metadata: must-pass
* **Reasoning**: FIPS 186-5 (3 February 2023) removed DSA as an approved
  algorithm, specifying RSA, ECDSA and EdDSA for generation and
  retaining DSA "only for the purposes of verifying existing
  signatures". NIST cited security analysis against DSA implementations
  and industry's move to ECDSA; the FIPS 186-4 transition ended
  3 February 2024. TLS 1.3 dropped DSA outright and rustls-webpki never
  carried it. PKITS predates all of that — version 1.0.1 was posted in
  April 2011, when DSA was a mainstream federal algorithm.
* **Project stance**: DSA is **verify-only and opt-in**. Nothing in this
  workspace signs with DSA, and no default or umbrella feature enables
  verifying it. Verification stays on the roadmap because a chain issued
  under DSA before it was retired either verifies or it does not, and a
  library that cannot tell you which is less useful than one that can.
  Refusing to *generate* is the part the standard settled. The feature
  will sit outside `default` and outside the `rustcrypto` umbrella, as
  the SHA-1 features already do.
* **Note for implementers**: RFC 3279 §2.3.2 lets a DSA key omit its
  domain parameters and inherit them from the issuer's certificate.
  That is DSA-only and is the substance of `4.1.5` — an implicit-state
  parse reaching outside the certificate under test.
* **Status**: intentional, not yet implemented. Of the three oracles
  only OpenSSL accepts these chains. Recorded as exemptions in
  `known_gaps()` in `pkix-difftest/tests/pkits_ground_truth.rs`, which
  fails if either starts passing, so implementing DSA means removing
  them in the same change. Tracked as PKIX-vb4o.

## 9. pkix-path never applies dNSName constraints to the commonName; OpenSSL does

* **Characteristic chains**: not from PKITS — built for this finding.
  `root -> ICA (nameConstraints) -> EE`, where the EE presents **no**
  dNSName SAN and carries a hostname in its `commonName`.
* **Verdicts**:

  | EE `commonName` | EE SANs | ICA constraint | `openssl` | `pkix-path` |
  | --- | --- | --- | --- | --- |
  | `bar.example.com` | none | excluded `DNS:bar.example.com` | Fail — excluded subtree violation | Pass → **Fail** |
  | `John Smith` | email only | permitted `DNS:example.com` | OK | Pass |
  | `notallowed.test` | email only | permitted `DNS:example.com` | Fail — permitted subtree violation | Pass — **deliberate** |

* **Reasoning**: OpenSSL applies dNSName constraints to the
  `commonName` when a certificate presents no dNSName SAN, in both
  directions, skipping a CN that is not hostname-shaped — which is why
  `John Smith` is accepted and `notallowed.test` is not. `pkix-path`
  consults only dNSName SANs, so a certificate with no SAN escapes
  dNSName constraints entirely. RFC 5280 does not require the CN check,
  and reading a CN as a hostname is deprecated by RFC 6125 §6.4.4 —
  which `pkix_identity::verify_dns_name` honours, returning
  `MissingSan` rather than falling back.
* **Why it still matters**: RFC 7672 §3.2.3 *requires* CN fallback for
  SMTP DANE, and `pkix_dane::verify_smtp_name` performs it. That path is
  reachable only under `TlsaUsage::DaneTa` — DANE-EE(3) returns
  `NotRequired` per §3.2.1 and the PKIX usages are refused — and
  DANE-TA validates a chain, so an intermediate's constraints are in
  play. Composed: an intermediate forbidden from `bar.example.com`
  issues a SAN-less certificate with that CN, the path validates because
  no dNSName SAN exists to violate the exclusion, and the DANE name
  check then matches the CN.
* **Status**: **fixed, narrowly** — `pkix-path` now reads a
  host-name-shaped `commonName` as a dNSName identity and bounds it
  against the subtrees in both directions, but **only when the
  certificate carries no `subjectAltName` extension at all**. Wildcard
  CN spellings are included, since `pkix-identity`'s matcher honours
  them. A CN that is not host-name shaped is never read as one.
  Tracked as PKIX-55jb.
* **Where OpenSSL goes too far**: it bounds the CN whenever no *dNSName*
  SAN is present, which rejects a certificate presenting
  `IP:127.0.0.1` with `CN=test.localhost` under an excluded
  `DNS:localhost`. That certificate asserts the address — RFC 5280
  §4.1.2.6 makes `subjectAltName` the place identities live once it is
  present — so the CN is not an identity and bounding it refuses a
  certificate nobody can misuse. x509-limbo's
  `bettertls::nameconstraints` suite expects 88 such chains to validate,
  and `pkix-path` matching OpenSSL here broke every one of them. Row
  three above is the same shape and is now a deliberate divergence from
  OpenSSL.
* **Not a live bypass**: `pkix-chain`'s SMTP DANE entry point already
  refused this whole shape unconditionally with
  `SmtpDaneFailure::ConstrainedPathWithoutDnsId`, closed earlier under
  PKIX-skxt. The divergence was real and worth fixing — `pkix-path` is
  published on its own, and a consumer validating a path without the
  umbrella got the lenient answer — but the DANE composition was never
  exploitable. No wildcard is involved either, so this is distinct from
  PKIX-bhtl, whose fix bounds a wildcard SAN's coverage and cannot see a
  certificate with no SAN at all.

## 10. Issuance-profile MUSTs are not enforced during path validation

**Characteristic chains**: `webpki::cn::not-in-san` and
`rfc5280::ski::root-missing-ski` (x509-limbo; PKITS has no vector for
either — see the note under "Current status").

| Oracle | Verdict |
|---|---|
| x509-limbo expected result | FAILURE |
| `pkix-path` | **pass** |
| OpenSSL, permissive | pass |
| OpenSSL, `-x509_strict -purpose sslserver` | fail |

**Our reasoning**: RFC 5280 §6.1 is an algorithm over the certificates in
a path, not a conformance check on each of them. A rule of the form
"conforming CAs MUST …" — CA/B Forum BR 7.1.4.3's `commonName`/`SAN`
copy rule, §4.2.1.2's `subjectKeyIdentifier` — is real and is not §6.1's
to enforce. `pkix-lint` and `pkix-lint-cabf` own those, and can report
every finding on a certificate rather than stopping at the first.
Rejecting a chain for an issuance defect also tells the caller the wrong
thing: "this chain is invalid" when the truth is "this certificate is
non-conforming in a way that does not affect whether the chain is
valid".

That the two OpenSSL columns differ is the useful part: it localises
these to a profile switch rather than a path-validation rule, and it is
how 32 of the 35 current x509-limbo disagreements were classified. The
normative statement, the per-rule counts and the three cases where the
line is deliberately drawn the other way are in `pkix-path`'s crate
documentation under "Scope: what §6.1 asks, and what it does not";
`pkix-difftest/disagreement-classification.md` names the rule behind
each entry.

**Where those rules belong is now also where they are.** Running the
lint layer over all 32 finds each one caught by its own owning lint,
out of a total implemented catalogue of 26.

It was 4 of 32 when PKIX-x2gx first ran that measurement: 27 entries
named a rule no lint here implemented and 1 named a lint that existed
and missed its case. PKIX-9kag wrote the missing ones — eight RFC 5280
lints, three CA/B Forum TLS BR lints, and the widening of
`cabf.br.tls.spki.rsa_key_size` to BR 6.1.5's second bullet. The gap is
recorded rather than quietly closed: the stance in this section was
asserted before anyone checked it, and only the check made it true.

This is not a CA/B Forum conformance claim. 32 entries of one corpus is
not the Baseline Requirements, and a consumer who needs that should
still run zlint or pkilint.

One of the 32 changed owner afterwards, under PKIX-64rb, which settled
what a lint reports when the extension it reads does not decode: one
lint, `rfc5280.cert.extensions.syntax`, reports every extension
decode, and every reader returns `NotApplicable`.
`webpki::malformed-aia` therefore belongs to that lint rather than to
`rfc5280.cert.aia.non_empty`, because an `authorityInfoAccess` holding
the ASCII bytes of the word "malformed" violates RFC 5280 §4.2 and
never reaches §4.2.2.1's `SIZE (1..MAX)`. The measurement behind the
decision is in `pkix-lint`'s `x509_profile` module documentation.

**Status**: **intentional**, with three carve-outs that are also
intentional and are *stricter* than §6.1: the trust anchor is validated
(PKIX-2mof), a CA's `extendedKeyUsage` constrains what it may issue
(PKIX-etms), and a CA certificate must have a non-empty subject
(PKIX-5wak). The last is itself an issuance MUST (§4.1.2.6), enforced
because it changes what §6.1 computes — §6.1.3(a)(4) compares
distinguished names and an empty name compares equal to an empty name,
so an unnamed CA's certificates chain to any other unnamed CA's.

The test, rather than the list: does the non-conformance change what
§6.1 computes, or create a confusion its state machine cannot see? Then
it is this crate's problem wherever the requirement is written. The
shorter stance — "path validation does not enforce issuance-profile
MUSTs" — is the formulation that would have licensed all three, and two
of them were live defects when it was first proposed.

## Reproducing these findings

```sh
# 1. Bootstrap pyca venv (one-time):
./pkix-difftest/python/setup-venv.sh

# 2. Re-run the baseline:
cargo run --release -p pkix-difftest -- run pkits pkix-path/tests/pkits \
  --oracles pkix-path,openssl,pyca \
  --output-md pkix-difftest/baseline-pkits.md \
  --output-json pkix-difftest/baseline-pkits.json

# 3. Compare against the committed baseline:
git diff pkix-difftest/baseline-pkits.json
```

The `baseline-pkits.json` is the source of truth. Any verdict-affecting
change to `pkix-path` should produce a clean `git diff` of this file
naming exactly the chains that moved between classes.
