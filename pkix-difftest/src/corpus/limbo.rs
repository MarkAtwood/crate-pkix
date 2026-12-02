//! x509-limbo corpus loader (PKIX-g9vc.2).
//!
//! Reads the [x509-limbo] `limbo.json` testsuite manifest (~40 MB, ~9.7k
//! testcases) and emits [`crate::corpus::CorpusItem`]s. The pyca-maintained
//! corpus is the project's Tier-2 differential coverage source, complementing
//! the Tier-1 PKITS pack.
//!
//! [x509-limbo]: https://github.com/C2SP/x509-limbo
//!
//! # Filter rationale
//!
//! `LimboCorpus::load` pre-filters testcases before yielding. Filtered-out
//! cases are dropped at load time, not at iteration time, so `iter()` only
//! sees in-scope work. The filter is intentionally RFC-5280-shaped (NOT
//! pedantic-webpki). A testcase is dropped when ANY of the following hold:
//!
//! * `validation_kind != Server` — drops 10 CLIENT cases. S/MIME validation
//!   (RFC 8550 etc.) is not yet wired into the harness.
//! * any of its features returns true from `Feature::out_of_scope` — drops
//!   40 cases at the pinned commit. That method is the list, and it carries
//!   a reason per feature rather than one reason for all of them.
//! * `max_chain_depth.is_some()` — a configured limit rather than a
//!   certificate property; the clause itself says why that is dropped
//!   rather than classified as a divergence.
//!
//! 9,759 of the corpus's 9,807 testcases are evaluated.
//!
//! ## This used to drop every featured case, and that hid three subsystems
//!
//! Until `PKIX-ady7.3` the second clause was `!features.is_empty()`: any
//! tag at all meant the testcase was dropped, on the reasoning that a tag
//! marks a "non-baseline subsystem". That reasoning does not survive
//! contact with the taxonomy. `denial-of-service` and `pedantic-*` really
//! are out of scope; `has-crl`, `has-policy-constraints` and
//! `name-constraint-dn` name subsystems `pkix-revocation` and `pkix-path`
//! fully implement, and dropping those meant three bodies of working code
//! had no corpus evidence either way — while the gate reported a clean
//! 9,731 of 9,731 and nobody could tell from its output which subsystems
//! were being measured.
//!
//! Lifting the four in-scope features added 28 chains and found five
//! defects, now classified in `disagreements.toml` under `[corpus.limbo]`
//! with a bead each. One of them, `PKIX-1y95`, is that RFC 5280 §6.3.3(f)
//! is skipped when the CRL issuer is the trust anchor — which had left
//! `PKIX-4ech`'s RFC 10007 work unobservable from any corpus, because the
//! 22 testcases that would exercise it were dropped before an oracle ran.
//!
//! `name-constraint-dn` produced no disagreements at all across its five
//! chains: `directoryName` subtrees were already right.
//!
//! ## The one deliberate divergence among the CRL cases
//!
//! `crl::issuer-no-keyusage-extension` expects SUCCESS and quotes the
//! pre-RFC-10007 wording of §6.3.3(f) in its own description: "If a key
//! usage extension is present in the CRL issuer's certificate, verify that
//! the cRLSign bit is set." RFC 10007 §4 (2026) replaced that sentence — a
//! v3 CRL issuer must now carry the extension, not merely be consistent
//! with it — and `pkix-revocation` implements the amended step.
//!
//! So this chain is a `corpus-expectation` entry in
//! `disagreements.toml`: the corpus cites a superseded sentence, and the
//! document that superseded it is a Proposed Standard updating the profile
//! this workspace implements. It is not a regression and not a gap.
//!
//! Its sibling `crl::issuer-missing-crlsign` agrees, and the two moved
//! together: `PKIX-1y95` made step (f) reach the anchor-issued case these
//! testcases are built on, which fixed the second and created the first.
//! One left the disagreement set and one joined it.
//!
//! # `validation_time` handling
//!
//! Each testcase optionally carries an RFC 3339 `validation_time`. When
//! present, the loader parses it to Unix seconds and threads it into
//! [`crate::Chain::validation_time_unix`] via
//! [`crate::Chain::with_validation_time`] so every oracle pins to that
//! instant. When `null`, the loader uses a deterministic default
//! (`1_700_000_000` = 2023-11-14T22:13:20Z, "middle of the limbo era")
//! instead of `SystemTime::now()` — reproducibility over wall-clock-now.
//! Limbo testcases are calibrated to specific moments (cert validity
//! windows, name-constraints date math); pinning the default keeps the
//! corpus output stable across runs.
//!
//! # Limitations
//!
//! * `expected_peer_name` / `expected_peer_names` are applied: they
//!   become `Chain::expected_peer_names`, and the pkix-path oracle
//!   checks the leaf against each after path validation succeeds. Until
//!   they were, every one of the 2895 ground-truth disagreements in the
//!   corpus was a testcase stating an identity nobody checked -- a chain
//!   valid for the wrong name passes RFC 5280 §6.1 and the corpus calls
//!   that a FAILURE, so the harness reported its own gap as pkix-path
//!   being wrong.
//! * `extended_key_usage` is applied: it becomes
//!   `Chain::required_leaf_ekus`, and the pkix-path oracle sets
//!   `ValidationPolicy::required_leaf_eku` from it. Until it was, the
//!   third input of this shape was going unapplied after the §6.1.1
//!   policy inputs and the peer identity, and the one testcase it
//!   decides -- `rfc5280::eku::ee-wrong-eku`, a leaf asserting only
//!   `clientAuth` against a testcase asking `serverAuth` -- read as
//!   pkix-path being wrong. 14 of 9,807 testcases state a purpose, 10
//!   `clientAuth` and 4 `serverAuth`, so the other 13 were already
//!   agreeing by luck rather than by checking. (PKIX-bnh7)
//! * `signature_algorithms` and `key_usage` are inert — the corpus
//!   populates `signature_algorithms` on no testcase at all and
//!   `key_usage` on two, so neither has an oracle yet.
//! * `peer_certificate_key` (the EE's private key) is deserialised but
//!   ignored — the harness does no TLS handshake.
//! * Multi-anchor `trusted_certs` is not yet supported. If a testcase
//!   ships more than one trusted cert, only `trusted_certs[0]` is used.
//!   The full multi-anchor surface is tracked separately.

use std::fs;
use std::io;
use std::path::Path;

use der::Decode as _;
use pem_rfc7468 as pem;
use pkix_path::{DefaultVerifier, TrustAnchor, ValidationPolicy};
use pkix_path_builder::{CertPool, build_first_valid_path};
use serde::Deserialize;
use x509_cert::Certificate;

use crate::corpus::{Corpus, CorpusItem};
use crate::{Chain, InitialPolicyInputs, Verdict};

/// Deterministic default validation time used when a testcase's
/// `validation_time` field is `null`. Unix seconds = 2023-11-14T22:13:20Z.
const DEFAULT_VALIDATION_TIME_UNIX: u64 = 1_700_000_000;

// ---------------------------------------------------------------------------
// JSON schema mirror
// ---------------------------------------------------------------------------

/// Top-level `limbo.json` shape: `{"version": ..., "testcases": [...]}`.
///
/// We do NOT use `#[serde(deny_unknown_fields)]`. The pyca-maintained corpus
/// has historically added new top-level keys (e.g. `version`); ignoring
/// unknown fields keeps us tolerant when that happens. The schema-defined
/// fields we DO consume are individually required to deserialise correctly.
#[derive(Debug, Deserialize)]
struct LimboManifest {
    testcases: Vec<Testcase>,
}

/// One testcase from `limbo.json`. Field set mirrors `limbo-schema.json`'s
/// `Testcase` definition 1:1. The 8 fields with schema-level defaults
/// (`conflicts_with`, `features`, `importance`, `peer_certificate_key`,
/// `validation_time`, `expected_peer_name`, `max_chain_depth`, `crls`) carry
/// `#[serde(default)]` here. `signature_algorithms` is marked required in
/// the schema but always serialised as an empty list by the renderer; we
/// keep `#[serde(default)]` defensively for the same tolerance reason.
#[derive(Debug, Deserialize)]
struct Testcase {
    id: String,
    #[allow(dead_code)] // human description, not used by the harness
    description: String,
    validation_kind: ValidationKind,
    trusted_certs: Vec<String>,
    untrusted_intermediates: Vec<String>,
    peer_certificate: String,
    #[serde(default)]
    #[allow(dead_code)] // private key, not consumed by the harness
    peer_certificate_key: Option<String>,
    #[serde(default)]
    validation_time: Option<String>,
    #[serde(default)]
    #[allow(dead_code)] // inert (no constraint oracle yet)
    signature_algorithms: Vec<SignatureAlgorithm>,
    #[serde(default)]
    #[allow(dead_code)] // inert (no constraint oracle yet)
    key_usage: Vec<String>,
    #[serde(default)]
    #[allow(dead_code)] // inert (no constraint oracle yet)
    extended_key_usage: Vec<String>,
    expected_result: ExpectedResult,
    #[serde(default)]
    #[allow(dead_code)] // inert (no SAN oracle yet)
    expected_peer_name: Option<PeerName>,
    #[serde(default)]
    expected_peer_names: Vec<PeerName>,
    #[serde(default)]
    max_chain_depth: Option<u32>,
    #[serde(default)]
    crls: Vec<String>,
    #[serde(default)]
    #[allow(dead_code)] // metadata, not used by the harness
    importance: Option<String>,
    #[serde(default)]
    #[allow(dead_code)] // metadata, not used by the harness
    conflicts_with: Vec<String>,
    #[serde(default)]
    features: Vec<Feature>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
enum ValidationKind {
    Client,
    Server,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
enum ExpectedResult {
    Success,
    Failure,
}

/// Schema-defined feature tags. The harness's default filter drops any
/// testcase carrying *any* feature; we still enumerate every variant so
/// schema drift surfaces as a parse error rather than a silent skip.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[allow(dead_code)] // variants are matched structurally via `Vec::is_empty`
enum Feature {
    HasPolicyConstraints,
    HasCertPolicies,
    NoCertPolicies,
    PedanticPublicSuffixWildcard,
    NameConstraintDn,
    PedanticWebpkiSubscriberKey,
    PedanticWebpkiEku,
    PedanticSerialNumber,
    MaxChainDepth,
    PedanticRfc5280,
    Rfc5280IncompatibleWithWebpki,
    DenialOfService,
    HasCrl,
    /// ML-DSA (FIPS 204) signatures. Upstream added these after the
    /// corpus was first wired up here, and because this enum is
    /// deliberately exhaustive their arrival made the whole 41 MB
    /// manifest fail to deserialize -- "unknown variant `has-mldsa`" --
    /// rather than dropping six testcases. That is the intended loud
    /// failure, but it is only actionable if someone is watching
    /// upstream, which `.github/dependabot.yml` now arranges.
    ///
    /// Nothing in this workspace verifies ML-DSA, so the default filter
    /// dropping these is correct rather than a limitation to lift.
    HasMldsa,
}

impl Feature {
    /// Whether a testcase carrying this feature is outside what this
    /// workspace sets out to do.
    ///
    /// `false` means the subsystem is implemented and the testcase runs;
    /// a wrong verdict is then a real finding. `true` means the harness
    /// drops it, and every `true` below is a decision with a reason
    /// rather than a blanket "not baseline".
    ///
    /// `PKIX-ady7.3` lifted the blanket drop this replaced. The features
    /// that became live are the ones whose subsystems `pkix-path` and
    /// `pkix-revocation` already implement: CRLs, policy constraints,
    /// certificate policies, and `directoryName` name constraints.
    //
    // `match_same_arms` is allowed deliberately. Collapsing the `true`
    // arms into one, or the `false` arms, would lose the per-feature
    // comment, and the comment is the entire content of this function:
    // a reader needs to know why `denial-of-service` is dropped for a
    // different reason than `pedantic-rfc5280`. The old blanket filter
    // this replaced is what happens when the reasons are not written
    // down one at a time.
    #[allow(clippy::match_same_arms)]
    const fn out_of_scope(&self) -> bool {
        match self {
            // Implemented. `pkix-revocation`'s CrlChecker, reached through
            // the `crls` the loader now carries.
            Self::HasCrl => false,
            // Implemented. RFC 5280 §6.1.4 policy processing, including
            // requireExplicitPolicy and inhibitPolicyMapping.
            Self::HasPolicyConstraints | Self::HasCertPolicies | Self::NoCertPolicies => false,
            // Implemented. `directoryName` subtrees compare through
            // `dn_within_subtree`, and `NcTypeMask::DIRECTORY_NAME` tracks
            // which types a path has constrained.
            Self::NameConstraintDn => false,

            // Resource-exhaustion shapes. A verdict here measures a
            // defensive limit, not RFC 5280 semantics, and the two
            // implementations pick their limits independently -- so a
            // disagreement would say nothing about either being wrong.
            Self::DenialOfService => true,
            // No ML-DSA (FIPS 204) verifier in this workspace.
            Self::HasMldsa => true,
            // Deliberately stricter than the RFC 5280 baseline this
            // harness measures. The corpus tags them precisely so an
            // implementation can decline them; declining is the correct
            // answer, not a gap.
            Self::PedanticRfc5280
            | Self::PedanticSerialNumber
            | Self::PedanticPublicSuffixWildcard
            | Self::PedanticWebpkiEku
            | Self::PedanticWebpkiSubscriberKey => true,
            // Tagged by upstream as a case where RFC 5280 and webpki
            // cannot both be satisfied. Running it would manufacture a
            // disagreement the corpus already explains.
            Self::Rfc5280IncompatibleWithWebpki => true,
            // A configured limit rather than a certificate property; the
            // separate `max_chain_depth.is_some()` clause drops these and
            // says why.
            Self::MaxChainDepth => true,
        }
    }
}

/// Signature algorithms enumerated in `limbo-schema.json`. Inert today — the
/// corpus never populates `signature_algorithms` — but spelt out fully so a
/// future schema update fails loudly at parse rather than silently widening.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
#[allow(dead_code)]
#[allow(clippy::upper_case_acronyms)]
enum SignatureAlgorithm {
    #[serde(rename = "RSA_WITH_MD5")]
    RsaWithMd5,
    #[serde(rename = "RSA_WITH_SHA1")]
    RsaWithSha1,
    #[serde(rename = "RSA_WITH_SHA224")]
    RsaWithSha224,
    #[serde(rename = "RSA_WITH_SHA256")]
    RsaWithSha256,
    #[serde(rename = "RSA_WITH_SHA384")]
    RsaWithSha384,
    #[serde(rename = "RSA_WITH_SHA512")]
    RsaWithSha512,
    #[serde(rename = "RSA_WITH_SHA3_224")]
    RsaWithSha3_224,
    #[serde(rename = "RSA_WITH_SHA3_256")]
    RsaWithSha3_256,
    #[serde(rename = "RSA_WITH_SHA3_384")]
    RsaWithSha3_384,
    #[serde(rename = "RSA_WITH_SHA3_512")]
    RsaWithSha3_512,
    #[serde(rename = "RSASSA_PSS")]
    RsassaPss,
    #[serde(rename = "ECDSA_WITH_SHA1")]
    EcdsaWithSha1,
    #[serde(rename = "ECDSA_WITH_SHA224")]
    EcdsaWithSha224,
    #[serde(rename = "ECDSA_WITH_SHA256")]
    EcdsaWithSha256,
    #[serde(rename = "ECDSA_WITH_SHA384")]
    EcdsaWithSha384,
    #[serde(rename = "ECDSA_WITH_SHA512")]
    EcdsaWithSha512,
    #[serde(rename = "ECDSA_WITH_SHA3_224")]
    EcdsaWithSha3_224,
    #[serde(rename = "ECDSA_WITH_SHA3_256")]
    EcdsaWithSha3_256,
    #[serde(rename = "ECDSA_WITH_SHA3_384")]
    EcdsaWithSha3_384,
    #[serde(rename = "ECDSA_WITH_SHA3_512")]
    EcdsaWithSha3_512,
    #[serde(rename = "DSA_WITH_SHA1")]
    DsaWithSha1,
    #[serde(rename = "DSA_WITH_SHA224")]
    DsaWithSha224,
    #[serde(rename = "DSA_WITH_SHA256")]
    DsaWithSha256,
    #[serde(rename = "DSA_WITH_SHA384")]
    DsaWithSha384,
    #[serde(rename = "DSA_WITH_SHA512")]
    DsaWithSha512,
    Ed25519,
    Ed448,
    #[serde(rename = "GOSTR3411_94_WITH_3410_2001")]
    Gostr3411_94With3410_2001,
    #[serde(rename = "GOSTR3410_2012_WITH_3411_2012_256")]
    Gostr3410_2012With3411_2012_256,
    #[serde(rename = "GOSTR3410_2012_WITH_3411_2012_512")]
    Gostr3410_2012With3411_2012_512,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)] // inert; no SAN oracle yet
struct PeerName {
    kind: String,
    value: String,
}

// ---------------------------------------------------------------------------
// LimboCorpus
// ---------------------------------------------------------------------------

/// Filtered testcase normalised into harness-ready form.
///
/// Pre-decoded into the exact shapes `Corpus::iter` needs so iteration is
/// cheap: PEM bytes still encoded (the iterator base64-decodes per item; no
/// point holding ~9700 × ~4 KB of DER in memory).
#[derive(Debug)]
struct FilteredTestcase {
    id: String,
    expected: Verdict,
    validation_time_unix: u64,
    peer_certificate_pem: String,
    intermediates_pem: Vec<String>,
    trusted_certs_pem: Vec<String>,
    /// RFC 6125 reference identifiers the testcase requires the peer to
    /// present, resolved from `expected_peer_name(s)` at filter time.
    expected_peer_names: Vec<String>,
    /// PEM-encoded `CertificateList` blobs from the testcase, decoded to
    /// DER at iteration time like every other PEM here. Non-empty only
    /// for `has-crl` cases, which `PKIX-ady7.3` made live.
    crls_pem: Vec<String>,
    /// Extended Key Usage purposes the testcase requires of the leaf,
    /// carried verbatim from `extended_key_usage`. 14 of the corpus's
    /// 9,807 testcases state one: 10 `clientAuth` and 4 `serverAuth`.
    required_leaf_ekus: Vec<String>,
}

/// Loader for the x509-limbo corpus.
///
/// See the module-level docs for filter rationale, `validation_time` policy,
/// and known limitations.
#[derive(Debug)]
pub struct LimboCorpus {
    testcases: Vec<FilteredTestcase>,
}

impl LimboCorpus {
    /// Read and parse `limbo.json` from `manifest_path`, applying the
    /// default filter described in the module docs.
    pub fn load(manifest_path: &Path) -> io::Result<Self> {
        let bytes = fs::read(manifest_path).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "limbo corpus: cannot read manifest at {}: {e}",
                    manifest_path.display()
                ),
            )
        })?;
        Self::load_from_bytes(&bytes)
    }

    /// Parse a `limbo.json` byte slice and apply the default filter.
    ///
    /// Same behaviour as [`Self::load`] but consuming the JSON from memory.
    /// Used by integration tests to assemble synthetic manifests without
    /// touching the filesystem; also useful for callers that fetch the
    /// corpus over HTTP.
    pub fn load_from_bytes(bytes: &[u8]) -> io::Result<Self> {
        let manifest: LimboManifest = serde_json::from_slice(bytes).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("limbo corpus: malformed JSON: {e}"),
            )
        })?;

        let mut filtered: Vec<FilteredTestcase> = Vec::with_capacity(manifest.testcases.len());
        for tc in manifest.testcases {
            // --- Filter clauses -------------------------------------------
            // CLIENT testcases are S/MIME-shaped and out of scope until the
            // harness grows an S/MIME oracle.
            if tc.validation_kind != ValidationKind::Server {
                continue;
            }
            // Each feature is a separate decision about whether this
            // workspace implements the subsystem the testcase exercises.
            // See `Feature::out_of_scope`.
            if tc.features.iter().any(Feature::out_of_scope) {
                continue;
            }
            // `max_chain_depth` is a configured limit the validator is told
            // to apply, not a certificate property, so honouring it needs a
            // `Chain` field and an oracle that can be told a depth.
            // `pkix-path` could take one (`ValidationPolicy::max_path_len`);
            // `rustls-webpki` exposes no equivalent knob, so a lifted case
            // would disagree on harness capability rather than on
            // certificate semantics. Dropped here rather than classified as
            // a divergence. The condition also catches the one schema
            // corner-case that sets the field without the matching feature
            // tag (`pathological::intermediate-cycle-distinct-cas-max-depth`,
            // which sets 255).
            if tc.max_chain_depth.is_some() {
                continue;
            }

            let validation_time_unix = match tc.validation_time {
                Some(ref s) => parse_rfc3339_to_unix(s).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "limbo corpus: testcase '{}' has unparseable validation_time \
                             {s:?}: {e}",
                            tc.id
                        ),
                    )
                })?,
                None => DEFAULT_VALIDATION_TIME_UNIX,
            };

            let expected = match tc.expected_result {
                ExpectedResult::Success => Verdict::Pass,
                // Ground truth does not standardise the failure reason —
                // only the outcome. Same pattern as `PkitsCorpus`.
                ExpectedResult::Failure => Verdict::Fail {
                    reason: String::new(),
                },
            };

            // Resolved before `tc` is moved field-by-field below.
            let peer_names = expected_peer_names(&tc)?;

            filtered.push(FilteredTestcase {
                id: tc.id,
                expected,
                validation_time_unix,
                peer_certificate_pem: tc.peer_certificate,
                intermediates_pem: tc.untrusted_intermediates,
                trusted_certs_pem: tc.trusted_certs,
                expected_peer_names: peer_names,
                crls_pem: tc.crls,
                required_leaf_ekus: tc.extended_key_usage,
            });
        }

        Ok(Self {
            testcases: filtered,
        })
    }

    /// Number of testcases retained after filtering.
    #[must_use]
    pub fn len(&self) -> usize {
        self.testcases.len()
    }

    /// Whether the filtered corpus is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.testcases.is_empty()
    }
}

impl Corpus for LimboCorpus {
    fn iter(&self) -> Box<dyn Iterator<Item = io::Result<CorpusItem>> + '_> {
        Box::new(self.testcases.iter().map(|tc| {
            build_item(tc)
                .map_err(|e| io::Error::new(e.kind(), format!("limbo '{}': {}", tc.id, e)))
        }))
    }
}

/// Decode a single PEM CERTIFICATE block into DER.
///
/// Rejects non-CERTIFICATE labels loudly: a testcase whose `peer_certificate`
/// is actually a private key is a corpus bug, not silent-drop material.
fn pem_to_der(pem_text: &str) -> io::Result<Vec<u8>> {
    pem_block_to_der(pem_text, "CERTIFICATE")
}

/// A testcase's PEM `CertificateList` to DER.
///
/// Kept separate from [`pem_to_der`] because the label differs: limbo
/// emits `X509 CRL`, which is what OpenSSL and pyca/cryptography both
/// write. Checking the label rather than ignoring it means a corpus
/// update that puts a certificate where a CRL belongs fails loudly
/// instead of being handed to a CRL parser.
fn crl_pem_to_der(pem_text: &str) -> io::Result<Vec<u8>> {
    pem_block_to_der(pem_text, "X509 CRL")
}

fn pem_block_to_der(pem_text: &str, expected_label: &str) -> io::Result<Vec<u8>> {
    let (label, der) = pem::decode_vec(pem_text.as_bytes()).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("PEM decode failed: {e}"),
        )
    })?;
    if label != expected_label {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected {expected_label} PEM block, got {label}"),
        ));
    }
    Ok(der)
}

/// The identities this testcase requires the peer certificate to present.
///
/// limbo states one in `expected_peer_name` and, for ten testcases, a
/// list in `expected_peer_names`. Both are collected: the plural form
/// lists identities a verifier must accept, so each is a requirement
/// rather than an alternative.
///
/// `PeerName.kind` is the schema's discriminator. DNS and IP are the two
/// the corpus uses (5341 and 4455 testcases at the pinned commit);
/// anything else is returned as an error rather than skipped, because a
/// silently dropped identity turns an expected failure into a pass and
/// scores as the implementation being wrong.
fn expected_peer_names(tc: &Testcase) -> io::Result<Vec<String>> {
    let mut out = Vec::new();
    for p in tc
        .expected_peer_name
        .iter()
        .chain(tc.expected_peer_names.iter())
    {
        match p.kind.as_str() {
            // `ServerName::parse` accepts both forms, so the value
            // carries the distinction from here on.
            "DNS" | "IP" => out.push(p.value.clone()),
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "testcase {}: unsupported expected_peer_name kind {other:?}",
                        tc.id
                    ),
                ));
            }
        }
    }
    Ok(out)
}

/// Try to assemble the canonical leaf-first signature chain from a limbo
/// testcase's leaf-first DER bundle (peer at `[0]`, anchor at `[last]`,
/// intermediates in between) via
/// [`pkix_path_builder::build_first_valid_path`].
///
/// Returns `None` on any failure — parse error, no topological path found,
/// or every candidate rejected by [`pkix_path::validate_path`]. Callers
/// fall back to the testcase's positional ordering, which keeps the chain
/// bytes visible to every oracle for downstream classification.
///
/// **Why `build_first_valid_path` and not `build_path`?** PKIX-lwr9.4
/// (2026-05-11) found that `build_path` is single-shot: in cross-signed
/// pools containing intermediates whose signature algorithm
/// `DefaultVerifier` does not dispatch (e.g., the depth-6 `bettertls::tc60`
/// fixture with an `ecdsa-with-SHA1` cross-cert), the first DFS candidate
/// can fail signature verification while a valid alternative exists at a
/// later DFS position. `build_first_valid_path` iterates
/// `build_path_candidates` internally and returns the first chain that
/// also passes `validate_path` — exactly the build-then-validate retry
/// loop the limbo harness needs.
///
/// `now_unix` is the testcase's pinned `validation_time_unix`; threading
/// it through the builder ensures the validate step honors the same time
/// anchor the downstream oracles will use.
///
/// Empirical finding from PKIX-lwr9.1 (2026-05-11): of the 25
/// `bettertls::pathbuilding` fixtures sampled into
/// `pkix-path-builder/tests/bettertls.rs`, 23 of 25 pass end-to-end when
/// routed through the iterating helper. PKIX-lwr9.4.1 closes the tc60 gap
/// inside `pkix-difftest`. This mirrors PKITS's `pkits.rs::try_build_chain`,
/// but adapted for leaf-first input and the verifier-aware iteration.
fn try_build_chain(der_blocks: &[Vec<u8>], now_unix: u64) -> Option<Vec<Vec<u8>>> {
    if der_blocks.len() < 2 {
        return None;
    }

    let mut parsed: Vec<Certificate> = Vec::with_capacity(der_blocks.len());
    for bytes in der_blocks {
        parsed.push(Certificate::from_der(bytes).ok()?);
    }

    let ee_idx = 0;
    let anchor_idx = parsed.len() - 1;
    let ee = &parsed[ee_idx];
    let anchor = &parsed[anchor_idx];

    // Pool of candidates for path building: everything except the anchor.
    // Including the EE in the pool is harmless — the builder uses pool
    // only as a candidate source for intermediates and never tries to
    // re-add the target. Mirrors `pkits.rs::try_build_chain`.
    let pool: CertPool = parsed
        .iter()
        .enumerate()
        .filter(|&(i, _)| i != anchor_idx)
        .map(|(_, c)| c.clone())
        .collect();

    // A certificate that cannot be an anchor yields no path, which is
    // what the oracle will conclude anyway.
    let trust_anchors = [TrustAnchor::from_cert(anchor.clone()).ok()?];
    let policy = ValidationPolicy::new(now_unix);
    let built = build_first_valid_path(ee, &pool, &trust_anchors, &policy, &DefaultVerifier)
        .ok()?
        .0;

    // Map each built-chain cert back to its source DER bytes. `Certificate`
    // derives `PartialEq` over its full ASN.1 content, so equality is the
    // right oracle.
    let mut chain_der: Vec<Vec<u8>> = Vec::with_capacity(built.len() + 1);
    for built_cert in &built {
        let idx = parsed.iter().position(|p| p == built_cert)?;
        chain_der.push(der_blocks[idx].clone());
    }
    // Append the anchor (the builder returns the chain up to anchor-issued
    // but not the anchor itself; the oracles' `root_in_chain == true`
    // contract requires the anchor at the end).
    chain_der.push(der_blocks[anchor_idx].clone());
    Some(chain_der)
}

/// Build the [`CorpusItem`] for a filtered testcase.
///
/// Chain ordering is leaf-first per the harness contract (`Chain::certs_der`
/// is documented as canonical leaf-first):
///   `[peer_certificate, ..untrusted_intermediates, trusted_certs[0]]`.
///
/// The leaf-first positional bundle is routed through
/// [`pkix_path_builder::build_path`] before classification (PKIX-lwr9.6).
/// The bundle is a path-builder input, not a pre-ordered signature chain:
/// `bettertls::pathbuilding` testcases in particular ship multiple
/// candidate intermediates and rely on the consumer to pick the right
/// one. Falling back to positional ordering on build failure preserves
/// baseline coverage for negative testcases whose bundles deliberately
/// violate a topological invariant. Mirrors PKITS's `pkits.rs::build_item`.
///
/// The trust anchor at the tail is required for `root_in_chain = true`. If
/// a testcase ships multiple `trusted_certs`, only the first is used — see
/// the module-level limitations note.
fn build_item(tc: &FilteredTestcase) -> io::Result<CorpusItem> {
    let trusted_pem = tc.trusted_certs_pem.first().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "trusted_certs is empty (need at least one anchor)",
        )
    })?;

    let mut positional_der: Vec<Vec<u8>> = Vec::with_capacity(2 + tc.intermediates_pem.len());

    positional_der.push(pem_to_der(&tc.peer_certificate_pem)?);
    for inter in &tc.intermediates_pem {
        positional_der.push(pem_to_der(inter)?);
    }
    positional_der.push(pem_to_der(trusted_pem)?);

    // Try the path-builder reorder; fall back to the testcase's positional
    // leaf-first ordering on any builder failure. See `try_build_chain`
    // rustdoc and the function-level docstring above for rationale.
    //
    // `tc.validation_time_unix` is threaded into the builder so the inner
    // `validate_path` step honors the testcase's pinned time anchor —
    // otherwise certs that are valid at limbo-pinned-time but expired at
    // wall-clock-now would be rejected by the builder and silently dropped
    // into the positional fallback.
    let certs_der =
        try_build_chain(&positional_der, tc.validation_time_unix).unwrap_or(positional_der);

    let chain = Chain {
        expected_peer_names: tc.expected_peer_names.clone(),
        required_leaf_ekus: tc.required_leaf_ekus.clone(),
        // x509-limbo testcases do not vary the §6.1.1 inputs.
        initial_policy_inputs: InitialPolicyInputs::default(),
        // Limbo ships exactly the chain; nothing is dropped.
        aux_certs_der: Vec::new(),
        certs_der,
        crls: tc
            .crls_pem
            .iter()
            .map(|pem| crl_pem_to_der(pem))
            .collect::<Result<Vec<_>, _>>()?,
        root_in_chain: true,
        label: tc.id.clone(),
        validation_time_unix: None,
    }
    .with_validation_time(tc.validation_time_unix);

    Ok(CorpusItem {
        name: tc.id.clone(),
        expected: Some(tc.expected.clone()),
        chain,
    })
}

// ---------------------------------------------------------------------------
// RFC 3339 parser
// ---------------------------------------------------------------------------

/// Parse an RFC 3339 timestamp into Unix seconds.
///
/// Accepts the two shapes the limbo corpus actually uses today:
///
/// * `YYYY-MM-DDTHH:MM:SS+HH:MM` (the dominant form — all 33 unique
///   `validation_time` values currently end in `+00:00`).
/// * `YYYY-MM-DDTHH:MM:SSZ` (the canonical UTC suffix; accepted because
///   the schema explicitly permits `format: date-time`).
/// * Optional fractional seconds (`.fff` up to 6 digits) between the
///   `SS` and the offset, accepted but truncated to second precision
///   because [`Chain::validation_time_unix`] is `u64` seconds.
///
/// We do NOT pull in `chrono` / `time` — the format is tightly constrained
/// by a known producer (pyca's renderer), the parser is ~30 LOC, and the
/// harness already vendors an equivalent one in `pkix-ct/src/log_list.rs`
/// (see memory `pkix-baac-2-ct-log-list-google-json`).
fn parse_rfc3339_to_unix(s: &str) -> Result<u64, &'static str> {
    let bytes = s.as_bytes();
    // Minimum: 20 chars for `YYYY-MM-DDTHH:MM:SSZ`.
    if bytes.len() < 20 || bytes[10] != b'T' {
        return Err("too short or missing 'T'");
    }
    let year = i32::try_from(parse_digits(&bytes[0..4])?).map_err(|_| "year overflow")?;
    let month: u32 = parse_digits(&bytes[5..7])?;
    let day: u32 = parse_digits(&bytes[8..10])?;
    let hour: u32 = parse_digits(&bytes[11..13])?;
    let min: u32 = parse_digits(&bytes[14..16])?;
    let sec: u32 = parse_digits(&bytes[17..19])?;

    // Skip optional fractional seconds — we keep second precision only.
    let mut cursor = 19usize;
    if cursor < bytes.len() && bytes[cursor] == b'.' {
        cursor += 1;
        let mut count = 0;
        while cursor < bytes.len() && bytes[cursor].is_ascii_digit() {
            cursor += 1;
            count += 1;
        }
        if count == 0 || count > 6 {
            return Err("bad fractional-seconds length");
        }
    }

    // Parse the timezone offset. Either `Z` or `±HH:MM`.
    let (off_sign, off_hour, off_min): (i64, i64, i64) = match bytes.get(cursor) {
        Some(b'Z') => {
            if cursor + 1 != bytes.len() {
                return Err("trailing bytes after 'Z'");
            }
            (1, 0, 0)
        }
        Some(b'+' | b'-') => {
            let sign: i64 = if bytes[cursor] == b'+' { 1 } else { -1 };
            // Need: HH:MM exactly (5 more bytes).
            if cursor + 6 != bytes.len() || bytes[cursor + 3] != b':' {
                return Err("bad offset shape");
            }
            let oh = i64::from(parse_digits(&bytes[cursor + 1..cursor + 3])?);
            let om = i64::from(parse_digits(&bytes[cursor + 4..cursor + 6])?);
            (sign, oh, om)
        }
        _ => return Err("missing timezone designator"),
    };

    if month == 0 || month > 12 || day == 0 || day > 31 {
        return Err("bad month/day");
    }
    if hour > 23 || min > 59 || sec > 60 {
        // 60 tolerated for leap-second pedantry, though limbo never uses it.
        return Err("bad time-of-day");
    }
    if off_hour > 23 || off_min > 59 {
        return Err("bad offset value");
    }

    let days = days_from_civil(year, month, day)?;
    let local_secs = days * 86400 + i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec);
    let offset_secs = off_sign * (off_hour * 3600 + off_min * 60);
    let utc_secs = local_secs - offset_secs;
    u64::try_from(utc_secs).map_err(|_| "date before Unix epoch")
}

fn parse_digits(bytes: &[u8]) -> Result<u32, &'static str> {
    let mut out: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err("non-digit");
        }
        out = out
            .checked_mul(10)
            .and_then(|v| v.checked_add(u32::from(b - b'0')))
            .ok_or("overflow")?;
    }
    Ok(out)
}

/// Howard Hinnant's "days from civil" algorithm: maps a proleptic
/// Gregorian (year, month, day) to days since 1970-01-01. Public domain.
/// <https://howardhinnant.github.io/date_algorithms.html#days_from_civil>
fn days_from_civil(year: i32, month: u32, day: u32) -> Result<i64, &'static str> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err("bad month/day");
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    // `y - era * 400` is in [0, 399] by construction (era is floor-div by 400),
    // so the cast to u32 is sound. `try_from` here is just clippy hygiene; a
    // failure means the algebra above is wrong, not bad input.
    let yoe = u32::try_from(y - era * 400).map_err(|_| "yoe out of range")?;
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Ok(i64::from(era) * 146_097 + i64::from(doe) - 719_468)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_parses_plus_zero_offset() {
        // 2024-01-01T00:00:00+00:00 → 1704067200
        assert_eq!(
            parse_rfc3339_to_unix("2024-01-01T00:00:00+00:00").unwrap(),
            1_704_067_200
        );
    }

    #[test]
    fn rfc3339_parses_z_suffix() {
        assert_eq!(
            parse_rfc3339_to_unix("2024-01-01T00:00:00Z").unwrap(),
            1_704_067_200
        );
    }

    #[test]
    fn rfc3339_parses_non_zero_offset() {
        // 2024-06-15T14:00:00+02:00 == 2024-06-15T12:00:00Z == 1718452800
        assert_eq!(
            parse_rfc3339_to_unix("2024-06-15T14:00:00+02:00").unwrap(),
            1_718_452_800
        );
    }

    #[test]
    fn rfc3339_parses_with_fractional_seconds() {
        // Fractional part is dropped (second precision).
        assert_eq!(
            parse_rfc3339_to_unix("2024-01-01T00:00:00.500+00:00").unwrap(),
            1_704_067_200
        );
    }

    #[test]
    fn rfc3339_parses_corpus_examples() {
        // Sampled from limbo.json's actual `validation_time` values.
        assert_eq!(
            parse_rfc3339_to_unix("1970-01-01T00:00:03+00:00").unwrap(),
            3
        );
        assert_eq!(
            parse_rfc3339_to_unix("2016-09-01T00:00:00+00:00").unwrap(),
            1_472_688_000
        );
    }

    #[test]
    fn rfc3339_rejects_garbage() {
        assert!(parse_rfc3339_to_unix("not-a-date").is_err());
        assert!(parse_rfc3339_to_unix("2024-01-01T00:00:00").is_err()); // no tz
        assert!(parse_rfc3339_to_unix("2024-13-01T00:00:00Z").is_err()); // bad month
        assert!(parse_rfc3339_to_unix("2024-01-01 00:00:00Z").is_err()); // space, no T
    }
}
