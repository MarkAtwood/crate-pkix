# PKIX — X.509 Certificate Path Validation

Pure Rust, `no_std`-capable implementation of RFC 5280 X.509 certificate path
validation with pluggable cryptography and revocation checking.

## Why this exists

The Rust ecosystem has good X.509 *parsing* (`x509-cert`, `der`) and good
*TLS-specific* certificate validation (`rustls-webpki`), but no general-purpose
RFC 5280 path validator that is:

- **Not Web-PKI-shaped** — certificate policies and policy mapping, delta and
  indirect CRLs, OCSP, Certificate Transparency, DANE and attribute
  certificates, for code signing, S/MIME and device attestation as well as TLS
- **Separable** — RFC 5280 §6.1 over a chain the caller has ordered, so path
  building, revocation and name checking are each a decision the caller makes
- **`no_std`** — usable in firmware, TPMs, HSMs and embedded attestation
- **Crypto-agnostic** — swappable backends (RustCrypto, wolfCrypt/FIPS, hardware)
- **Built on the RustCrypto `formats` crates** — takes and returns
  `x509_cert::Certificate`, so it composes with the rest of that ecosystem

Only the first two bullets and the last distinguish this from `rustls-webpki`,
and saying so matters more than the list does. webpki is also `no_std` — `default-features =
false` builds it with no crypto provider at all — and its signature
verification is also a caller-supplied trait, with `ring` and `aws-lc-rs` as
optional backends rather than requirements. The difference is scope: webpki
declined policy trees, delta and indirect CRLs, OCSP, CT, DANE and attribute
certificates, which is a defensible allocation of effort for a TLS verifier and
is why "complement" rather than "replacement" is the honest framing.

webpki is also smaller and faster, which `pkix-bench` measures rather than
estimates: **1.2–2.0× smaller** as a binary and **about 3× faster** end-to-end
on RSA and P-256 chains, though within 12% on a P-384 chain. Almost all of the
speed gap is RustCrypto's portable Rust against `ring`'s assembly — signature
arithmetic is 88–98% of every chain measured, it is the price of the pure-Rust
posture, and it is recoverable by supplying your own `SignatureVerifier`. Of
what remains, more is `x509-cert`'s owned certificate tree than is path
validation. See [`pkix-bench/README.md`](pkix-bench/README.md) for the method
and the numbers.

## Crate map

Per-crate versions live on crates.io and in each crate's `Cargo.toml`.

### Core workspace crates

| Crate | What it does | `no_std` | Status |
|-------|-------------|----------|--------|
| [`pkix-path`] | RFC 5280 §6 path validation, pluggable crypto | ✓ | released |
| [`pkix-revocation`] | CRL and OCSP revocation checking (offline) | core only[^revocation-no-std] | released |
| [`pkix-chain`] | Umbrella: combines path + revocation | — | released |
| [`pkix-chain-simple`] | Opinionated validator with extension whitelist | — | released |
| [`pkix-path-builder`] | RFC 4158 path building from unordered certs | ✓ | released |
| [`pkix-profiles`] | `Profile` trait + RFC-baseline profile pre-configurations | — | released |
| [`pkix-lint`] | Advisory lint engine + RFC-conformance lint bundle | — | released |
| [`pkix-revocation-http`] | Online CRL/OCSP fetching from CDP/AIA | — | planned |
| [`pkix-ct`] | Certificate Transparency SCT verification | — | planned |
| [`pkix-composite`] | Composite classical+PQC signature verifier | ✓ | planned |
| [`pkix-ac`] | RFC 5755 attribute certificate validation | ✓ | ✓ |

### Industry-forum reference crates (not authoritative)

These crates encode specific industry-forum requirements (e.g., CA/B Forum
Baseline Requirements) on top of the core framework. They are explicit
reference implementations — snapshot-style, not maintained as canonical
encodings. See [framework / policy split](#framework--policy-split) for the
rationale and the caveat they carry.

| Crate | What it does | `no_std` | Status |
|-------|-------------|----------|--------|
| [`pkix-profiles-cabf`] | CA/B Forum TLS BR / S/MIME BR / Code Signing BR profile pre-configurations (reference) | — | released |
| [`pkix-lint-cabf`] | CA/B Forum TLS BR lint bundle (`cabf_tls_br`) (reference) | — | released |

[^revocation-no-std]: `pkix-revocation`'s core (`NoRevocation`, the
    `RevocationChecker` trait, `Error` enum) is `no_std`. The `crl` and
    `ocsp` features both require `std` (CRL/OCSP parsing pulls in
    `x509-cert`/`x509-ocsp` types that need allocation).

## Quick start

Add to `Cargo.toml`:

```toml
[dependencies]
pkix-chain = "0.4"
```

Verify a certificate chain:

```rust
use pkix_chain::{verify_chain_default, NoRevocation, TrustAnchor, ValidationPolicy};
use der::Decode as _;
use x509_cert::Certificate;

// Parse your certificates (leaf first)
let chain: Vec<Certificate> = vec![
    Certificate::from_der(leaf_der)?,
    Certificate::from_der(intermediate_der)?,
];

// Configure trust anchors
let root = Certificate::from_der(root_der)?;
let anchors = vec![TrustAnchor::try_from(root)?];

let policy = ValidationPolicy::new(1_780_272_000); // seconds since Unix epoch

// Validate — no revocation checking
let validated = verify_chain_default(&chain, &anchors, &policy, &NoRevocation)?;
println!("chain depth: {}", validated.depth);
```

With CRL revocation checking (requires the `crl` Cargo feature, e.g.
`pkix-chain = { version = "0.4", features = ["crl"] }`):

```rust
use pkix_chain::{verify_chain_default, CrlChecker, DefaultVerifier};

let crl_checker = CrlChecker::new(crl_der_bytes, now_unix, DefaultVerifier)?;
let validated = verify_chain_default(&chain, &anchors, &policy, &crl_checker)?;
```

With a custom (e.g. FIPS-validated) signature backend:

```rust
use pkix_chain::verify_chain;

// Implement pkix_path::SignatureVerifier for your backend
let validated = verify_chain(&chain, &anchors, &policy, &my_fips_verifier, &NoRevocation)?;
```

## Architecture

```
pkix-chain-simple          (strict single-call API, extension whitelist)
pkix-chain                 (umbrella: combines path + revocation)
       │                        │
       ▼                        ▼
  pkix-path              pkix-revocation
  (RFC 5280 §6           (CRL, OCSP —
   path validation,       offline)
   no_std)
       │
       ▼
  SignatureVerifier trait
  (pluggable crypto seam)
       │
  ┌────┴────────────────────────┐
  │                             │
  DefaultVerifier          (your backend)
  (RustCrypto: RSA,         wolfCrypt, FIPS,
   ECDSA P-256/P-384)       hardware HSM
```

The `SignatureVerifier` trait is the crypto seam. Swap it to change the
entire cryptographic foundation without touching validation logic.

Path building (turning an unordered bag of certificates into an ordered chain)
is handled by `pkix-path-builder`. Profile-specific policy pre-configuration
lives in `pkix-profiles`. Advisory linting lives in `pkix-lint`.

## Framework / policy split

The workspace ships standards-based **mechanisms** (the `Profile` trait,
`ValidationPolicy`, the `Lint` trait, `LintRunner`, …) and
**RFC-baseline implementations** in the core crates. It does **not**
ship canonical encodings of any single organization's policy —
CA/B Forum, DoD, Mozilla / Apple / Microsoft root programs, individual
CA CPSs — in the core crates. The serialization format for externalized
policy data is an open design question: `pkix-lint` ships an optional
OSCAL Catalog / Profile / Assessment Results bridge (`oscal` feature)
as one supported wire format, but it is not the workspace-mandated
encoding — callers may equally use the Rust APIs directly or wrap
them in any other format.

Industry-forum content (CA/B Forum TLS BR, S/MIME BR, Code Signing BR) lives
in sibling **`-cabf` reference crates** carrying a "reference / not
authoritative" header in their rustdoc. They are a starting point that you
are expected to fork and adapt to your deployment's current interpretation
of the BR text.

| Concern | Core crate | Reference crate |
|---------|-----------|-----------------|
| `Profile` trait + RFC-baseline (`BasicTlsProfile`, `BasicSmimeProfile`) | [`pkix-profiles`] | — |
| CA/B Forum profiles (`WebPkiProfile`, `SmimeMailboxValidated`, `CodeSigningProfile`) | — | [`pkix-profiles-cabf`] |
| `Lint` trait, `LintRunner`, `EvaluationReport`, RFC-conformance lints | [`pkix-lint`] | — |
| CA/B Forum TLS BR lints (`cabf_tls_br`) | — | [`pkix-lint-cabf`] |

Encoded as workspace stance in [`AGENTS.md`] non-negotiable #5 (PKIX-amgn).

[`AGENTS.md`]: ./AGENTS.md

## What is validated

`pkix-path::validate_path` implements RFC 5280 §6.1:

- **Signatures** — each certificate's signature is verified against the issuer's SPKI
- **Validity period** — `notBefore ≤ now ≤ notAfter` for every certificate
- **Name linkage** — `cert.issuer == issuer.subject` for each adjacent pair
- **Trust anchor** — final issuer matches a provided trust anchor
- **BasicConstraints** — intermediates must have `cA = TRUE`
- **pathLenConstraint** — enforced if present on intermediate CA certificates
- **KeyUsage** — `keyCertSign` bit enforced on CAs (configurable via policy)
- **Critical extensions** — any unrecognised critical extension causes failure
- **Certificate policies** — RFC 5280 §6.1 policy state machine
- **Policy mappings** — RFC 5280 §6.1.3–6.1.5 mapping and constraint enforcement
- **Name constraints** — RFC 5280 §4.2.1.10 (DNS, RFC 822, URI, DirectoryName, IP address)
- **Duplicate certificate detection** — issuer+serial uniqueness in the chain

`pkix-revocation` adds:
- **CRL checking** — RFC 5280 §5 offline CRL with delta CRL support
- **OCSP checking** — RFC 6960 offline OCSP response with CertID hash verification

## Gaps

### Must harden before 1.0

**pkix-ct API shape.** The Certificate Transparency crate has correctness issues
that will fossilize if shipped: `verify_sct_for_cert` silently treats every SCT
as an `x509_entry` (wrong for precerts, surfaces as `InvalidSignature`);
`SignedCertificateTimestamp`, `CtLog`, `SignedTreeHead`, and `MerkleAuditPath`
all lack `#[non_exhaustive]` with every field public; `SctList`'s inner `Vec`
is public, letting callers bypass parser invariants; and
`verify_embedded_scts` coalesces all SCT failures into `count=0` with no
diagnostic. Tracked as epic **PKIX-d4h** (8 items).

**pkix-revocation-http cache and async.** The HTTP fetcher crate's cache uses
`SystemTime::now()` for freshness checks while the validator uses
caller-supplied `now_unix` — the two can disagree on whether a CRL/OCSP
response is fresh. The cache has no expired-entry eviction (unbounded memory
growth), the async path replicates the `RevocationChecker` default-skip
footgun, and `InMemoryCache` silently swallows lock poisoning. Tracked as
epic **PKIX-cr8** (10 items).

**pkix-identity edge cases.** `ServerName` and `MailboxName` have no
`into_owned()` escape hatch (the `'a` lifetime forces callers to hold the
borrow forever); an ASCII `MailboxName` incorrectly matches
`SmtpUTF8Mailbox` SAN entries contradicting the rustdoc; and `find_san`
returns the first SAN extension only, silently ignoring duplicates. Tracked
as epic **PKIX-bue** (3 items).

### Algorithm coverage

`DefaultVerifier` dispatches RSA-PKCS1v15-SHA-{256,384,512}, RSA-PSS,
ECDSA-P-{256,384,521} and Ed25519. The `rustcrypto` umbrella is the
default feature and enables all of them.

Legacy SHA-1 verification ships too, behind `rsa-sha1` and `ecdsa-sha1`,
deliberately outside `default` and outside `rustcrypto` — that umbrella
means "algorithms we recommend" and these are not recommended. They are
split because the populations differ: RSA-PKCS1v15+SHA-1 is everywhere
in pre-2018 government PKI, federal bridge cross-certs and long-lived
enterprise CAs, while ECDSA+SHA-1 is real but rare. Verification only;
nothing here signs with SHA-1.

**DSA is verify-only and opt-in**, and is the one signature algorithm
not yet implemented. Nothing here signs with DSA, and no default or
umbrella feature will enable verifying it — the feature will sit outside
`default` and outside `rustcrypto`, exactly as the SHA-1 features above
do. This follows FIPS 186-5 (February 2023), which retains DSA "only
for the purposes of verifying existing signatures". Verification stays on the roadmap because a chain
issued under DSA before it was retired either verifies or it does not,
and a library that cannot tell you which is less useful than one that
can. See [INTEROP.md](INTEROP.md) §8 for the two PKITS chains this
affects and the RFC 3279 §2.3.2 parameter-inheritance wrinkle. Tracked
as **PKIX-vb4o**.

### Not yet implemented

- RFC 4518 full Unicode NFKC DN normalization (BMPString/TeletexString transcoding)
- CRL Distribution Points fetching — caller supplies the CRL DER directly today
- MTA-STS durable policy storage — `PolicyStore` is the trait and
  `InMemoryPolicyStore` a complete in-process implementation; a store that
  survives a restart is the caller's, since the workspace depends on no
  filesystem
- TLSRPT report delivery — `pkix-tlsrpt` builds and parses reports;
  `mailto` delivery needs DKIM signing (RFC 8460 §3 MUST) and `https`
  delivery is a POST, both of which belong to the MTA
- TLSRPT report compression (RFC 8460 §5.2, a SHOULD) — needs a gzip
  dependency; `ReportFilename` already distinguishes `json` from `json.gz`
- Composite post-quantum + classical signature verification (`pkix-composite`, stub only)
- PKCS#11 / HSM trust store adapter (`pkix-truststore-pkcs11`, stub only)

Stub crates are tracked as epic **PKIX-ljt**.

`pkix-truststore-system` was on that list and is not a stub: the portable
bundle and directory reader, the macOS Keychain backend and the Windows
`ROOT` backend all work, and the two native ones are compiled and run on
`macos-latest` and `windows-latest` on every change to the crate. Its
limits are now stated rather than pending — Windows enumeration is
permanently incomplete because the OS fetches roots on demand, and iOS
and Android have no native backend by decision. Read the crate's
"consider the platform's own verifier" section before reaching for it on
Windows, macOS or iOS: for web-PKI TLS there, the platform's verifier is
the right tool and this crate is not.

### Review debt

The workspace has been through 30+ review passes. The current review
(**PKIX-rm8**, June 2025) closed 59 findings and flagged 16 design
decisions requiring human judgment — mostly breaking API changes
(error type wrapping, `Cow<str>` → typed enums, inverted dependencies)
and security design choices (CertPool size cap, AIA byte cap, SSRF URI
filtering). These are deferred, not forgotten.

## Roadmap

Our goal is to become the standard PKIX library for Rust — the way
`rustls` is the standard TLS library but for the certificate validation
layer underneath.

### Shipping today

- **RFC 5280 §6 path validation** with full policy tree, name constraints,
  and policy mappings (`pkix-path`, `no_std`)
- **CRL + OCSP revocation checking** with delta CRL and indirect CRL
  support (`pkix-revocation`, offline)
- **Path building** from unordered certificate bundles (`pkix-path-builder`)
- **High-level chain verification** with use-case wrappers for TLS server,
  TLS client, S/MIME, code signing, timestamping, and OCSP responder
  delegation (`pkix-chain`)
- **Pluggable crypto** — swap `DefaultVerifier` (RustCrypto) for wolfCrypt
  FIPS, a hardware HSM, or any custom backend
- **RFC 6125 hostname + RFC 8398 mailbox identity binding** (`pkix-identity`)
- **Trust anchor loading** from PEM/DER files and bytes (`pkix-truststore`)
- **Advisory lint engine** with RFC-conformance lints and CA/B Forum
  reference bundles (`pkix-lint`, `pkix-lint-cabf`)
- **Profile framework** with RFC-baseline and CA/B Forum reference
  profiles (`pkix-profiles`, `pkix-profiles-cabf`)
- **Certificate Transparency** SCT parsing and verification (`pkix-ct`)
- **DANE / TLSA** matching for all four usages, with a DNSSEC-validating
  resolver and SMTP-DANE delivery (RFC 7672) end to end (`pkix-dane`,
  `pkix-dane-resolver`, `pkix-chain`)
- **MTA-STS** (RFC 8461) policy parsing, MX matching, the policy cache and
  §3.3's fetch backoff (`pkix-mta-sts`, `no_std`), with `_mta-sts` TXT
  lookup (`pkix-mta-sts-resolver`) and HTTPS policy fetching
  (`pkix-mta-sts-http`) — discovery end to end — the CA-rooted alternative to DANE for SMTP, which
  deploys where DNSSEC does not
- **TLSRPT** (RFC 8460) SMTP TLS reporting — the `_smtp._tls` record, the
  report schema, and classification of this workspace's own failures into
  §4.3 result types (`pkix-tlsrpt`, `no_std`)
- **Destination policy for outbound fetches** — non-public addresses refused
  at resolution time, closing the DNS-rebinding window (`pkix-net-guard`,
  shared by `pkix-aia-http` and `pkix-mta-sts-http`)
- **AIA chain reassembly** — automatic intermediate fetching via
  `id-ad-caIssuers` (`pkix-aia`, `pkix-aia-http`)
- **External lint adapters** — zlint and pkilint integration via
  subprocess bridges (`pkix-zlint-bridge`, `pkix-policy-zlint`)
- **Differential testing** against OpenSSL and pyca/cryptography on the
  NIST PKITS corpus (`pkix-difftest`)

### Critical path to standard-library status

| Priority | Workstream | What it unblocks |
|----------|-----------|-----------------|
| **P1** | **Rust TLS ecosystem integration** — `pkix-rustls`, ring backend, reqwest/hyper examples | Lets the existing Rust TLS stack use PKIX as the certificate verifier |
| **P2** | **Documentation** — getting started guide, cookbook, migration guides from rustls-webpki and openssl | 30-minutes-to-working adoption experience |

Three of the five workstreams this table opened with have landed, and
are listed under what the workspace implements rather than here:
algorithm coverage (`PKIX-77k9.1`), online revocation hardening
(`PKIX-77k9.3`) and CT correctness (`PKIX-77k9.5`).

**OS trust store integration is off the critical path.** It was here as
"the #1 adopter question", and the portable bundle and directory reader
answers that question on Linux, the BSDs, illumos, Android and in
containers, which is where most Rust deployments run. The native
backends that remain serve a narrower audience than the framing implied:
on Windows, macOS and iOS a consumer doing web-PKI TLS wants the
platform's own verifier rather than its anchors, for reasons the
`pkix-truststore-system` documentation sets out. The crate works and is
maintained -- `PKIX-77k9.2` keeps the open questions -- it is simply not
what stands between this workspace and adoption.

### Future work

| Crate | What | Status |
|-------|------|--------|
| `pkix-composite` | Post-quantum + classical composite signatures | stub |
| `pkix-ac` | RFC 5755 attribute certificate validation | ✓ |
| `pkix-pkilint-bridge` | pkilint subprocess integration | name reserved |
| `pkix-policy-pkilint` | pkilint → pkix-lint adapter | name reserved |
| `pkix-truststore-pkcs11` | HSM / smart card trust store adapter | stub |

### Contributing

Contributions are welcome. The critical-path items above are tracked as
beads epic `PKIX-77k9` in the repository's issue tracker. The ecosystem
integration work (`pkix-rustls`) may involve upstream PRs to
other projects — we are happy to collaborate.

## Interoperability

### It runs PKITS over itself and passes — take that as you will

`cargo test -p pkix-path` runs the NIST PKITS certification-path vectors
against this implementation: **181 tests pass, none fail, six are
`#[ignore]`d** with the reason in the attribute — three DSA vectors
(deprecated, will not implement), two that need
`ValidationPolicy::require_crl_sign_on_cas` because RFC 5280 §6.1 only
requires `keyCertSign` by default (`PKIX-0x9z`), and one carrying a
1950 `UTCTime` the `der` crate will not parse, which is a deliberate
1970–2049 range choice rather than a defect to fix here.

That sentence is worth less than it sounds, and it is worth saying why.
PKITS is a fixed, published corpus. Anyone can download the same 249
vectors and run them, so passing them demonstrates that we ran them —
not that the implementation is correct, and not that anything was
independently checked. A paid audit of this layer would consist
substantially of someone else running these same public files and
signing a statement that they did. There is no certification regime for
RFC 5280 path validation in any case: FIPS 140-3 validates
cryptographic modules, not path builders, and WebTrust and ETSI audit a
CA's operations rather than a validator's code.

So treat the number as a floor on obvious breakage, not as evidence of
conformance. Two things in this repository are designed to do what
self-run vectors cannot:

- [**COMPARISON.md**](COMPARISON.md) measures 9,944 verdicts against an
  independent implementation through one harness. A disagreement there
  is a question neither project can answer by testing itself.
- [`pkix-lint/divergences.md`](pkix-lint/divergences.md) records where
  reading the normative text contradicted our own code. Three lints were
  found asserting requirements their cited RFCs do not contain, one of
  them quoting a passage that does not appear in the document it was
  attributed to. Every PKITS and x509-limbo case passed throughout,
  because no corpus tests whether a rule's citation supports it.

`pkix-path`'s verdict behaviour is differential-tested against
[OpenSSL](https://www.openssl.org/) and
[pyca/cryptography](https://cryptography.io/) on the
[NIST PKITS](https://csrc.nist.gov/projects/pki-testing) corpus via
the [`pkix-difftest`](pkix-difftest/) harness. The PKITS baseline
is committed at
[`pkix-difftest/baseline-pkits.json`](pkix-difftest/baseline-pkits.json)
(machine-readable source of truth) and
[`pkix-difftest/baseline-pkits-analysis.md`](pkix-difftest/baseline-pkits-analysis.md)
(human-readable bucket analysis).

Concrete real-world divergences from the major implementations,
along with our reasoning for each, are documented in
[**INTEROP.md**](INTEROP.md). If `pkix-path`'s verdict on your chain
disagrees with another validator, that document is the first place to
look.

### Beside `rustls-webpki`

[**COMPARISON.md**](COMPARISON.md) runs `pkix-path` and
[`rustls-webpki`](https://github.com/rustls/webpki) through the *same*
harness over three corpora — x509-limbo, BetterTLS and NIST PKITS —
so the numbers are comparable rather than quoted from two projects'
READMEs. It covers verdict agreement per corpus, every disagreement
grouped by the design decision behind it, binary size and throughput.

The two agree on the verdict for **9,838 of the 9,944 chains both
attempt**. Of the 106 that differ, 53 are `webpki` being deliberately
different and 16 are `pkix-path` being deliberately different; the
table names which in every row.

It is deliberately not a scoreboard. `rustls-webpki` validates web PKI
TLS chains and declines certificate policy processing, delta CRLs,
indirect CRLs and OCSP by design — PKITS is largely about exactly
those, and scoring a scope decision as a failure would be both unfair
and uninformative. What the size and speed columns buy is also stated
plainly: `pkix-path` costs 1.2x to 2.0x the bytes and about 3x the
time, and the 20x and 2x this project's own prose once claimed were
both wrong.

## Standards

| Document | Title |
|----------|-------|
| [RFC 5280] | Internet X.509 PKI Certificate and CRL Profile |
| [RFC 6960] | X.509 Internet PKI Online Certificate Status Protocol (OCSP) |
| [RFC 4158] | Internet X.509 PKI: Certification Path Building |
| [RFC 4518] | LDAP: Internationalized String Preparation (DN normalization) |
| [RFC 5755] | An Internet Attribute Certificate Profile for Authorization |
| [RFC 6962] | Certificate Transparency |
| [RFC 9162] | Certificate Transparency Version 2.0 |
| [FIPS 186-5] | Digital Signature Standard (ECDSA) |
| [FIPS 204] | Module-Lattice-Based Digital Signature Standard (ML-DSA) |
| [CA/B Forum TLS BR] | Baseline Requirements for TLS Server Certificates |
| [CA/B Forum S/MIME BR] | Baseline Requirements for S/MIME Certificates |
| [CA/B Forum CS BR] | Baseline Requirements for Code Signing |
| [draft-ietf-lamps-pq-composite-sigs] | Composite Post-Quantum Signatures |

Local copies of all referenced specifications are in [`specs/`](specs/).

## Commercial support

PKIX is developed by [wolfSSL](https://www.wolfssl.com/).

- **FIPS 140-3 validation** — The `SignatureVerifier` trait accepts
  [wolfCrypt](https://www.wolfssl.com/products/wolfcrypt/) as a backend,
  giving your path validator access to
  [FIPS 140-3 validated cryptography](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/4718)
  (CMVP certificate #4718).
- **Commercial support contracts** — wolfSSL offers support for PKIX
  and the broader wolfSSL product family.
- **NRE / custom engineering** — Need a custom `SignatureVerifier`
  backend, HSM integration, or help meeting a compliance requirement?
  wolfSSL's engineering team can help.

Contact [facts@wolfssl.com](mailto:facts@wolfssl.com) or call
+1 425 245 8247. See also:
[wolfProvider FIPS for 35+ open-source packages](https://www.wolfssl.com/wolfprovider-expansion-35-new-fips-open-source-integrations/).

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or
[MIT License](LICENSE-MIT) at your option.
