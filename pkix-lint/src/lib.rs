#![forbid(unsafe_code)]
#![warn(missing_docs, rust_2018_idioms)]
#![cfg_attr(docsrs, feature(doc_cfg))]
// `crate::oscal::emit::assessment_results` and
// `LintRunner::apply_parameter_overrides` only exist behind `oscal`, and
// the docs link to them. See the equivalent attribute in `pkix-path` and
// `pkix-ct` for why this is allowed rather than the links demoted to code
// spans: docs.rs builds all features, so a code span costs every reader a
// working link to spare a configuration nobody publishes docs from.
#![cfg_attr(not(feature = "oscal"), allow(rustdoc::broken_intra_doc_links))]

//! Lint engine for X.509 certificate chains — structured soft-fail and advisory results.
//!
//! # What this crate provides
//!
//! `pkix-path` returns `Result<ValidatedPath, Error>` — hard pass or fail.
//! That model cannot express "this certificate is RFC 5280 valid but violates
//! CA/B Forum BR §7.1.4.2" without aborting the chain entirely.
//!
//! `pkix-lint` adds an advisory layer:
//!
//! - [`Lint`] — the unit of evaluation. Each lint has a stable ID, a normative
//!   citation, a severity, a scope (certificate vs. full chain path), and a
//!   subject-kind filter (leaf, intermediate CA, etc.).
//! - [`LintResult`] — `Pass | NotApplicable | Warn | Error | Fatal`. `Warn`,
//!   `Error` and `Fatal` carry a `Cow<'static, str>` detail. `Fatal` within
//!   `pkix-lint` means "stop evaluating further lints" — it is **not** a TLS
//!   hard-fail. See the advisory-only contract below.
//! - [`Finding`] — a lint ID paired with a [`LintResult`], optionally referencing
//!   the chain index of the offending certificate.
//! - [`LintRunner`] — evaluates a slice of `dyn Lint` objects against a certificate
//!   or validated path and returns `Vec<Finding>`.
//! - [`LintProfile`] — extends [`pkix_path::Profile`] with a `lints()` method so
//!   that a profile can bundle its own lint set.
//!
//! # Finding ID stability
//!
//! Finding IDs (returned by [`Lint::id`]) are part of the public API.
//! They MUST NOT change between crate versions without a semver-major bump.
//! Format convention: `<regime>.<section>.<noun>`, e.g.:
//! - `"cabf.br.tls.validity.max"`
//! - `"cabf.smime.san.type"`
//! - `"rfc5280.basic_constraints.ca_flag"`
//!
//! # Advisory-only contract
//!
//! **`pkix-lint` findings never cause a certificate to be rejected.** All runner
//! methods return `Vec<Finding>` — they never return `Result::Err` and they never
//! cause a TLS stack to abort a connection. Findings are advisory signals.
//!
//! Whether to act on a finding (reject a TLS connection, block a cert, alert an
//! operator) is the caller's decision, configured per finding-ID at the integration
//! layer (e.g., `pkix-chain` or a TLS stack binding). This design is intentional:
//!
//! - `pkix-lint` does not know whether you are in audit, monitoring, or enforcement
//!   context. The caller does.
//! - Spec ambiguity (CA/B Forum CPs, FPKI CPs, etc.) means some findings require
//!   human judgment before enforcement. Hard-fail by default would cause outages.
//! - The deviation/waiver mechanism (PKIX-jge) operates at this layer, not in
//!   `pkix-lint` core.
//!
//! The only in-engine effect of [`LintResult::Fatal`] is stopping further lint
//! evaluation for the current item — it does not escape as an error.
//!
//! # Design rationale
//!
//! Inspired by zlint and certlint but with several deliberate differences:
//!
//! - **Trait-based, not enum-based**: external crates can implement [`Lint`] and
//!   pass `Box<dyn Lint>` to [`LintRunner`] without modifying this crate.
//! - **Cow detail messages**: `LintResult::Warn`, `Error`, and `Fatal` carry
//!   `Cow<'static, str>` detail. Static string literals are zero-allocation
//!   (`Cow::Borrowed`); runtime-formatted strings such as `format!(...)` use
//!   `Cow::Owned` without leaking memory.
//! - **Temporality-aware**: [`LintRunner::run_cert`] takes `now_unix: u64` so lints
//!   can enforce rules that have effective dates (e.g., SC-081 validity caps).
//! - **Scope-separated**: certificate lints and path lints run in separate passes so
//!   path lints can see the full validated output.
//!
//! # Example
//!
//! ```rust,no_run
//! // `cert` and `now_unix` are obtained from the calling context (e.g., loaded
//! // from DER and current wall-clock time). They are not defined here so the
//! // example cannot be run in a doctest harness without external fixtures.
//! use pkix_lint::{Lint, LintResult, LintRunner, Scope, Severity, SubjectKind};
//! use x509_cert::Certificate;
//!
//! #[derive(Clone)]
//! struct MyLint;
//! impl Lint for MyLint {
//!     fn id(&self) -> &'static str { "example.my_lint" }
//!     fn citation(&self) -> &'static str { "Example Corp Policy §1.2" }
//!     fn severity(&self) -> Severity { Severity::Warn }
//!     fn scope(&self) -> Scope { Scope::Certificate }
//!     fn applies_to(&self) -> SubjectKind { SubjectKind::Leaf }
//!     fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
//!         if cert.tbs_certificate().subject().to_string().is_empty() {
//!             LintResult::warn("empty Subject DN")
//!         } else {
//!             LintResult::Pass
//!         }
//!     }
//! }
//!
//! let cert: Certificate = unimplemented!("load from DER");
//! let now_unix: u64 = unimplemented!("current Unix epoch seconds");
//! let runner = LintRunner::new(vec![Box::new(MyLint)]);
//! let findings = runner.run_cert(&cert, SubjectKind::Leaf, 0, now_unix);
//! for f in &findings {
//!     println!("{}: {:?}", f.lint_id, f.result);
//! }
//! ```
//!
//! # Limitations
//!
//! - **Framework, not a rule set.** This crate ships the [`Lint`] trait,
//!   [`LintRunner`], and a small RFC-conformance lint set in the
//!   [`x509_profile`], [`service_identity`] and [`email_identity`]
//!   modules. Industry-forum lint
//!   coverage at scale is the job of policy adapter crates
//!   (`pkix-policy-zlint` for zlint's ~700 rules, `pkix-policy-pkilint` for
//!   pkilint's S/MIME BR + ETSI coverage). CA/B Forum reference lints live
//!   in the sibling `pkix-lint-cabf` crate; that crate is also explicitly
//!   small and curated.
//! - **OSCAL adapter is one supported output, not the canonical format.**
//!   The `oscal` feature emits OSCAL Assessment Results JSON and parses
//!   OSCAL Risk-based deviations back into [`deviation::DeviationStore`].
//!   The workspace does not prescribe OSCAL as a canonical inter-tool
//!   wire format (AGENTS.md non-negotiable #5, three-mode policy
//!   architecture); each policy-adapter crate consumes its upstream
//!   tool's natural format.
//! - **No site-local policy DSL.** Site-local policy is the deployer's
//!   responsibility; implement [`Lint`] (or load lints from any
//!   deployer-chosen format) and feed [`LintRunner`].

use std::borrow::Cow;
pub use x509_cert::Certificate;

// Re-export so callers only need to depend on pkix-lint, not pkix-path.
pub use pkix_path::{Profile, ValidatedPath, ValidationPolicy};

// --- Upstream types this crate's public API names ---------------------------
//
// Re-exported so a caller never declares `x509-cert` or `der` themselves, and
// so an upstream major bump is "update the pkix crates" rather than lockstep
// coordination across every direct dependency. These are re-exported rather
// than wrapped because a caller reads their fields: there is nothing to wrap
// them in that is not a reimplementation of x509-cert. Contrast `DerError`,
// which a caller only reads a message from and which is therefore opaque.
// AGENTS.md non-negotiable #9 has the rule.
pub use der::Decode;
pub use der::asn1::ObjectIdentifier;

/// Compute SHA-256 of a DER-encoded certificate.
///
/// Used by [`LintRunner::run_cert`] to stamp [`Finding::cert_sha256`] for
/// evidence-pack provenance. `cert` is re-encoded to DER first so the
/// hash is over the canonical re-encoded form (matching what serialisers
/// downstream of pkix-lint would produce). For PKITS-style fixtures whose
/// DER round-trips losslessly through `x509-cert`, this equals the hash
/// of the original on-disk bytes.
///
/// Returns `None` when the certificate fails to re-encode to DER. This is
/// rare but not theoretical — `x509-cert` accepts some inputs through
/// `Decode` that its `Encode` impl cannot round-trip (DEFAULT-tagged
/// fields, BMPString edge cases). Returning `None` here is preferable to
/// silently stamping every finding with `SHA256(empty)`
/// (`e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`):
/// two distinct un-encodable certs would otherwise produce findings that
/// falsely claim identical provenance. Callers can distinguish
/// "provenance unavailable" (`None`) from a legitimate hash (`Some(_)`).
fn cert_sha256_of(cert: &Certificate) -> Option<[u8; 32]> {
    use der::Encode as _;
    Some(sha256_of_der(&cert.to_der().ok()?))
}

/// SHA-256 of an already-encoded certificate.
///
/// Factored out of [`cert_sha256_of`] so `LintRunner::run_chain`, which
/// holds the DER in order to deduplicate positions, hashes it by exactly
/// the same route. Two ways to compute a provenance hash is one too
/// many.
fn sha256_of_der(der: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();
    hasher.update(der);
    hasher.finalize().into()
}

#[cfg(feature = "serde")]
mod serde_helpers {
    //! Serde adapters for fields that prefer a different on-wire form than
    //! their in-memory shape.

    /// Hex-string codec for `Option<[u8; 32]>` (Finding.cert_sha256).
    ///
    /// JSON: `Some([..])` ↔ `"<64 lowercase hex chars>"`, `None` ↔ `null`.
    /// Binary serde formats fall through to the natural `Option<[u8; 32]>`
    /// encoding because serializers like postcard treat `with =` modules as
    /// JSON-style overrides only when wired this way. To be precise about
    /// formats: this module emits a `String` for `Some` and a `None` for
    /// `None`, in every serde format. For binary formats that's a length-
    /// prefixed string carrying 64 hex chars — slightly less compact than
    /// raw bytes, but consistent across formats and trivially decodable.
    pub(crate) mod cert_sha256_hex {
        use serde::{Deserialize as _, Deserializer, Serializer};

        pub(crate) fn serialize<S: Serializer>(
            v: &Option<[u8; 32]>,
            s: S,
        ) -> Result<S::Ok, S::Error> {
            match v {
                // Lowercase hex, no separators -- the digest convention
                // in OSCAL Link / Prop hrefs and in every Unix
                // sha256sum. `crate::hex::encode` is where that choice
                // lives for the whole crate.
                Some(bytes) => s.serialize_some(&crate::hex::encode(bytes)),
                None => s.serialize_none(),
            }
        }

        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            d: D,
        ) -> Result<Option<[u8; 32]>, D::Error> {
            let opt: Option<String> = Option::deserialize(d)?;
            let Some(hex) = opt else {
                return Ok(None);
            };
            // Length first, as a BYTE length, because that is what
            // bounds the decode. A 64-byte string of multi-byte UTF-8
            // (the JSON input `"\u00fc\u00fc..."`, say) passes this gate
            // and must still not panic: `crate::hex::decode` works on
            // the byte view and returns `None` for any non-ASCII-hex
            // byte, which is the panic surface PKIX-7f92.1 closed.
            if hex.len() != 64 {
                return Err(serde::de::Error::invalid_length(
                    hex.len(),
                    &"64 lowercase hex chars (32-byte SHA-256)",
                ));
            }
            let bytes = crate::hex::decode(&hex)
                .ok_or_else(|| serde::de::Error::custom("non-hex char in cert_sha256"))?;
            let out: [u8; 32] = bytes
                .try_into()
                .map_err(|_| serde::de::Error::custom("cert_sha256 is not 32 bytes"))?;
            Ok(Some(out))
        }
    }
}

/// Serde deserializer helper for `Cow<'static, str>` fields.
///
/// Deserializes any string input as an owned `String` wrapped in `Cow::Owned`.
/// This does not leak memory — the allocation is owned and freed when the
/// containing struct is dropped.
///
/// Used for `Finding.lint_id`, `Finding.citation`, and `DeviatedFinding` fields
/// that are `&'static str` at construction time (populated from lint metadata) but
/// need to round-trip through serde without leaking.
#[cfg(feature = "serde")]
pub(crate) fn de_cow_static<'de, D>(deserializer: D) -> Result<Cow<'static, str>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize as _;
    let s = String::deserialize(deserializer)?;
    Ok(Cow::Owned(s))
}

/// Documented cap (bytes) for attacker-controlled string content
/// interpolated into [`LintResult::error`] / [`LintResult::warn`]
/// detail strings. PKIX-7f92.52 closed a memory-amplification surface:
/// a malicious cert carrying a 100 MB rfc822Name SAN entry would
/// otherwise produce 100 MB Findings traveling through every emit
/// path (OSCAL serialization, evidence-pack persistence, downstream
/// JSON consumers), turning a single bad cert into N-lints × emit-copies
/// memory pressure.
///
/// 256 bytes is well above any legitimate RFC 5322 mailbox local-part
/// (max 64), full mailbox address (typical ~100), X.500 DN attribute
/// (typical ~64-128), or `der::Error` message (typical ~50). Truncated
/// values are still useful for operator debugging — the leading bytes
/// usually identify the offender uniquely.
///
/// Public because the cap is part of the contract
/// [`truncate_for_detail`] offers to out-of-crate [`Lint`]
/// implementations, not merely an internal constant.
pub const DETAIL_MAX_BYTES: usize = 256;

/// Truncate an attacker-controlled string for inclusion in a
/// [`LintResult`] detail message. Values longer than [`DETAIL_MAX_BYTES`]
/// are cut at the largest valid UTF-8 boundary at or below that limit
/// and suffixed with `... (truncated, N bytes total)` so operators
/// can see that truncation happened and what the full size was.
///
/// Use for every cert-derived string flowing into a `format!` /
/// `LintResult::error` / `LintResult::warn` call. See PKIX-7f92.52 for
/// the threat model rationale.
///
/// This is public because the rule applies to every `Lint`
/// implementation, not only the ones in this crate: a lint in
/// `pkix-lint-cabf`, or in a downstream crate, interpolates the same
/// attacker-controlled strings into the same `Finding` emit paths and
/// needs the same cap. Copying the function per crate would let the
/// copies drift.
///
/// # Examples
///
/// ```
/// use pkix_lint::{truncate_for_detail, LintResult, DETAIL_MAX_BYTES};
///
/// let common_name = "Example.COM";
/// let _ = LintResult::error(format!(
///     "subject CN \"{}\" is not a dNSName in the SAN",
///     truncate_for_detail(common_name)
/// ));
///
/// let huge = "a".repeat(DETAIL_MAX_BYTES * 4);
/// assert!(truncate_for_detail(&huge).ends_with("bytes total)"));
/// ```
#[must_use]
pub fn truncate_for_detail(s: &str) -> Cow<'_, str> {
    if s.len() <= DETAIL_MAX_BYTES {
        return Cow::Borrowed(s);
    }
    // Find the last UTF-8 char boundary at or below DETAIL_MAX_BYTES.
    // `str::is_char_boundary` is true at index 0 for every `str`, so the
    // search always finds one and the `unwrap_or` arm is unreachable.
    //
    // A reverse search rather than a decrementing counter, deliberately:
    // `while !s.is_char_boundary(cut) { cut -= 1 }` says the same thing,
    // but a sweep that rewrites the `-=` as `/=` turns it into a loop
    // that never leaves `cut`, and this function sits on the path every
    // cert-derived string takes. The operator a mutation can spoil is
    // better not written at all.
    let cut = (0..=DETAIL_MAX_BYTES)
        .rev()
        .find(|&i| s.is_char_boundary(i))
        .unwrap_or(0);
    Cow::Owned(format!(
        "{}... (truncated, {} bytes total)",
        &s[..cut],
        s.len()
    ))
}

#[cfg(test)]
#[path = "../tests/support/raw_cert.rs"]
pub(crate) mod raw_cert;

pub mod cert;
pub mod deviation;
pub mod email_identity;
// Every caller is behind `serde` or `oscal` -- the serde helper for
// `Finding::cert_sha256`, `ScopePropValue`'s Serialize impl, and the
// OSCAL emitter and parser. With neither feature the crate encodes no
// hex at all, so the module would be dead code.
#[cfg(any(feature = "serde", feature = "oscal"))]
pub(crate) mod hex;
pub mod ids;
#[cfg(feature = "oscal")]
#[cfg_attr(docsrs, doc(cfg(feature = "oscal")))]
pub mod oscal;
pub mod report;
pub mod service_identity;

// AGENTS.md #8: "A module is not named after a document. An id is." These
// two paths are kept so the rename is additive rather than breaking --
// pkix-lint 0.13.1 is published and a caller who wrote
// `pkix_lint::rfc5280::Rfc5280AkiRequiredLint` keeps compiling.
//
// WHAT THE DEPRECATION DOES AND DOES NOT DO, measured on rustc 1.100.0.
// It renders: docs.rs shows "Deprecated since 0.13.2" on the module and
// a deprecation banner on its page, which is the signal a reader gets.
// It does NOT lint: a caller writing `pkix_lint::rfc5280::X` gets no
// `deprecated` warning, because the attribute fires for a reference to
// the module as an item and not for a path through it to a re-export.
// Deprecating each `pub use` instead was tried and warns no more than
// this does. tests/deprecated_module_paths.rs is where that is pinned,
// and it carries no `#[expect(deprecated)]` for the same reason --
// an expectation there is unfulfilled and fails the build.
//
// So the rename cannot announce itself to a compiler, only to a reader.
// Anyone relying on these paths finds out from the rustdoc or from this
// comment, which is an argument for removing them at the next break
// rather than keeping them indefinitely.
//
// The lint IDS did not move and must not: an id's <spec> segment stays
// an RFC number on purpose, because an operator reading a finding needs
// to know which text to go argue with. So RETIRED_LINT_IDS has nothing
// to absorb here and no operator's deviation file is affected.
//
// Remove both at the next change that breaks this crate's API anyway.
/// Former name of [`x509_profile`]. Deprecated since 0.13.2.
#[deprecated(
    since = "0.13.2",
    note = "renamed to `x509_profile`: RFC 5280's subject matter is the X.509 \
            certificate and CRL profile, and the module also holds RFC 9608's \
            noRevAvail lints, so the old name was wrong about its contents"
)]
pub mod rfc5280 {
    pub use crate::x509_profile::*;
}

/// Former home of the S/MIME `emailProtection` lint, now in
/// [`email_identity`]. Deprecated since 0.13.2.
#[deprecated(
    since = "0.13.2",
    note = "folded into `email_identity`, which already covers certificates \
            used for email; its one lint is `Rfc8551EkuEmailProtectionLint`"
)]
pub mod rfc8551 {
    pub use crate::email_identity::Rfc8551EkuEmailProtectionLint;
}

// No outer doc comment here: the module's own `//!` header carries it.
// An outer `///` on a `mod` declaration CONCATENATES with the file's
// inner docs and the merged block then resolves its intra-doc links in
// THIS scope rather than the module's, which broke two links the header
// has always had -- [`Rfc5280MaxSerialLengthLint`] and
// [`Rfc5280ExtensionSyntaxLint`], both defined inside x509_profile.
// Measured under --all-features, which is what the cargo doc gate runs.
pub mod x509_profile;

// ---------------------------------------------------------------------------
// Severity
// ---------------------------------------------------------------------------

/// How seriously to treat a lint finding.
///
/// Severity is a property of the lint definition, not the result. A lint that
/// checks a MUST requirement from a normative spec should be [`Severity::Error`].
/// A lint that checks a SHOULD or advisory requirement should be [`Severity::Warn`].
///
/// # Ordering
///
/// `Severity` deliberately does NOT derive `PartialOrd` / `Ord`. Comparing
/// severities directly with `<` / `>=` would couple every caller's
/// comparison semantics to the source-order position of the variants —
/// inserting a new variant in the middle of the enum (e.g., a future
/// syslog-aligned `Critical` between `Error` and `Fatal`) would silently
/// change the meaning of every `>= Severity::Warn` predicate in caller
/// code. The `#[derive(Ord)] on a public enum` stability trap is a known
/// hazard in the Rust ecosystem.
///
/// Use [`Severity::rank`] for ordering: it returns a documented per-variant
/// `u8` where higher values are more severe. The ranks are stable across
/// variant insertions — a new variant picks a free `u8` slot in the right
/// semantic position without disturbing existing ranks.
///
/// Worked example: `if finding.severity.rank() >= Severity::Warn.rank()
/// { ... }` retains its meaning across pkix-lint versions even if a new
/// variant lands between `Info` and `Warn`.
///
/// The rank scale `Info=10, Notice=20, Warn=30, Error=40, Fatal=50` aligns
/// with both the zlint catalog ranking (`pass(3) < notice(4) < warn(5) <
/// error(6) < fatal(7)`, see `~/GIT/zlint/v3/lint/result.go`) and syslog
/// RFC 5424 §6.2.1 severity ranking (Informational > Notice > Warning).
/// Ranks are spaced by 10 to leave room for future insertions.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Severity {
    /// Advisory / best-practice — does not constitute a violation.
    Info,
    /// Minor observation — not a violation but worth surfacing.
    ///
    /// Aligns with zlint's `notice` verdict and syslog RFC 5424 §6.2.1
    /// severity 5 (Notice). Used by the planned `pkix-zlint-bridge`
    /// adapter to map zlint catalog notice-level checks into the
    /// workspace severity model.
    Notice,
    /// Violation of a SHOULD or RECOMMENDED requirement.
    Warn,
    /// Violation of a MUST or REQUIRED requirement.
    Error,
    /// Violation so severe that further evaluation is meaningless.
    ///
    /// For example: malformed DER structure that prevents parsing subsequent fields.
    Fatal,
}

impl Severity {
    /// Documented `u8` rank for stable ordering across variant
    /// insertions. Use this instead of comparing `Severity` values
    /// directly. See the struct rustdoc for the rationale.
    ///
    /// Ranks are spaced by 10 so a future mid-scale insertion can
    /// claim a free slot without disturbing existing ranks. For
    /// example, a syslog-aligned `Critical` between `Error` and
    /// `Fatal` would land at rank 45.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Info => 10,
            Self::Notice => 20,
            Self::Warn => 30,
            Self::Error => 40,
            Self::Fatal => 50,
        }
    }
}

// ---------------------------------------------------------------------------
// Scope
// ---------------------------------------------------------------------------

/// What object a lint evaluates.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Scope {
    /// The lint evaluates one certificate in isolation.
    Certificate,
    /// The lint evaluates the full [`ValidatedPath`] and all certificates together.
    Path,
    /// The lint evaluates one CRL in isolation.
    ///
    /// RFC 5280 profiles a `CertificateList` in §5 as carefully as it
    /// profiles a certificate in §4, and until `PKIX-rhmc` there was
    /// nowhere here to say so: a CRL profile rule had neither a lint that
    /// could express it nor a runner that would call one. `pkix-revocation`
    /// enforces what §6.3.3 needs to reach a verdict and deliberately not
    /// the rest, so the rest had no owner.
    ///
    /// Run these with [`LintRunner::run_crl`]. They are not reached by
    /// [`run_cert`][LintRunner::run_cert] or
    /// [`run_path`][LintRunner::run_path], which filter on this value.
    Crl,
}

// ---------------------------------------------------------------------------
// SubjectKind
// ---------------------------------------------------------------------------

/// Which certificate positions in the chain a lint applies to.
///
/// Used both as a filter in [`Lint::applies_to`] (which certs the lint checks)
/// and as the label in [`LintRunner`] when calling the lint (what cert we're at).
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SubjectKind {
    /// End-entity (leaf) certificate — the subject of the chain.
    Leaf,
    /// Intermediate CA certificate — has `BasicConstraints` cA=TRUE, not a trust anchor.
    IntermediateCa,
    /// Any certificate issued directly by a trust anchor (the top intermediate).
    AnchorIssued,
    /// All certificate positions (lint applies universally).
    Any,
}

impl SubjectKind {
    /// Returns `true` if a lint declared for `filter` should run against `self`.
    ///
    /// Rules:
    /// - `Any` filter matches everything.
    /// - An exact match always returns `true`.
    /// - `AnchorIssued` is a sub-category of `IntermediateCa`; a filter of
    ///   `IntermediateCa` also matches `AnchorIssued` certificates.
    #[must_use]
    pub fn matches(self, filter: Self) -> bool {
        match filter {
            Self::Any => true,
            Self::IntermediateCa => self == Self::IntermediateCa || self == Self::AnchorIssued,
            other => self == other,
        }
    }
}

// ---------------------------------------------------------------------------
// LintParameter (PKIX-9vnx.6.4)
// ---------------------------------------------------------------------------

/// Descriptor for a tunable parameter exposed by a [`Lint`] implementation.
///
/// `LintParameter` is the in-memory form of an OSCAL Catalog `Parameter` (see
/// the [OSCAL Catalog model][oscal-cat]). Each parameter has a stable
/// identifier (`id`), a human-readable label, and a default value rendered
/// as a string for OSCAL interchange.
///
/// `LintParameter` is **descriptor-only**. It does not hold the lint's
/// current value; the lint stores its own typed state (`usize`, `Duration`,
/// etc.) and serialises through the descriptor at OSCAL boundaries. The
/// "current value" plumbing happens via [`Lint::set_parameter`]:
/// implementations parse the supplied `value: &str` into their typed state
/// and update it in place. Callers wishing to inspect or override defaults
/// at OSCAL Profile composition time use the `id` to address parameters
/// across lint impls.
///
/// # OSCAL mapping
///
/// | `LintParameter` field | OSCAL `parameter` field |
/// |-----------------------|-------------------------|
/// | `id`                  | `id` (string token)     |
/// | `label`               | `label` (human-readable)|
/// | `default_value`       | `values[0]` (string)    |
///
/// OSCAL's richer parameter shape (constraint, guideline, select, link)
/// is not modelled here; callers needing that surface should serialise
/// `LintParameter` first and then graft on additional OSCAL fields at
/// the Catalog-emit boundary.
///
/// [oscal-cat]: https://pages.nist.gov/OSCAL/concepts/layer/control/catalog/
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LintParameter {
    /// Stable identifier — used to address the parameter in
    /// [`Lint::set_parameter`] and in OSCAL Profile `modify` directives.
    /// Example: `"max-octets"`.
    pub id: Cow<'static, str>,

    /// Human-readable label, suitable for UI display.
    /// Example: `"Maximum allowed serial number length in octets"`.
    pub label: Cow<'static, str>,

    /// Default value rendered as a string. Lints parse this back into their
    /// typed state if a caller has not supplied an override via
    /// [`Lint::set_parameter`].
    pub default_value: Cow<'static, str>,
}

impl LintParameter {
    /// Construct a [`LintParameter`] with the three required fields.
    ///
    /// Use this constructor instead of struct-literal syntax so the
    /// addition of future fields (OSCAL `constraint`, `guideline`,
    /// `select`, `link` shape mentioned in the type-level rustdoc)
    /// remains a non-breaking change. The struct carries
    /// `#[non_exhaustive]`.
    #[must_use]
    pub fn new(
        id: impl Into<Cow<'static, str>>,
        label: impl Into<Cow<'static, str>>,
        default_value: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            default_value: default_value.into(),
        }
    }
}

/// A lint id handed to [`LintRunner::filter_to_ids`] that no registered
/// lint claims.
///
/// Its own type rather than a variant of the OSCAL parser's error,
/// because filtering a runner to a subset of lints is not an OSCAL
/// operation — a caller selecting a lint subset from a config file, a
/// CLI flag or a hard-coded list has no OSCAL document in sight and
/// should not have to enable the `oscal` feature, nor match on an error
/// type named after it.
///
/// The OSCAL profile resolver converts this into
/// `oscal::parse::ParseError::UnknownLintId`, which carries the same id
/// plus the document context that only the resolver has.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct UnknownLintId {
    /// The id that matched no registered lint.
    pub id: String,
}

impl core::fmt::Display for UnknownLintId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "no registered lint has id {:?}", self.id)
    }
}

impl core::error::Error for UnknownLintId {}

/// Error reported by [`Lint::set_parameter`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ParameterError {
    /// The lint does not expose a parameter with the supplied id.
    UnknownParameter(String),
    /// The supplied value failed to parse or violated a domain constraint
    /// declared by the lint.
    InvalidValue {
        /// Parameter id the invalid value was supplied for.
        id: String,
        /// Human-readable explanation suitable for surfacing to operators.
        reason: String,
    },
}

impl core::fmt::Display for ParameterError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnknownParameter(id) => write!(f, "unknown lint parameter '{id}'"),
            Self::InvalidValue { id, reason } => {
                write!(f, "invalid value for lint parameter '{id}': {reason}")
            }
        }
    }
}

impl std::error::Error for ParameterError {}

// ---------------------------------------------------------------------------
// LintResult
// ---------------------------------------------------------------------------

/// The outcome of evaluating a single lint against a certificate or path.
///
/// # Stability
///
/// The variant names are stable. The detail field type is
/// `Cow<'static, str>`, accepting both static string literals (zero-cost,
/// via `Cow::Borrowed`) and runtime-formatted owned strings (via
/// `Cow::Owned`).
///
/// # Constructing
///
/// Use the helpers [`LintResult::warn`], [`LintResult::error`], and
/// [`LintResult::fatal`] for idiomatic construction from any
/// `Into<Cow<'static, str>>` source — string literals or owned `String`
/// values both work without explicit `Cow::Borrowed(...)` wrapping:
///
/// ```rust
/// use pkix_lint::LintResult;
///
/// // Static literal — zero-allocation Cow::Borrowed.
/// let r1 = LintResult::error("validity exceeds cap");
///
/// // Runtime-formatted — Cow::Owned, freed with the LintResult.
/// let actual_days = 400u64;
/// let r2 = LintResult::error(format!("validity {actual_days} days exceeds cap"));
/// ```
///
/// Pattern matches use the variant constructors directly:
///
/// ```rust
/// # use pkix_lint::LintResult;
/// # let r = LintResult::warn("x");
/// match &r {
///     LintResult::Warn(detail) => println!("warn: {}", detail),
///     LintResult::Error(detail) => println!("error: {}", detail),
///     _ => {}
/// }
/// ```
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LintResult {
    /// The lint check passed — no finding.
    Pass,
    /// The lint does not apply to this certificate or context.
    ///
    /// For example, a lint that checks SAN for leaves would return `NotApplicable`
    /// when called against an intermediate CA certificate.
    ///
    /// `NotApplicable` is not an error; the runner records it for audit completeness
    /// but it does not affect compliance status.
    NotApplicable,
    /// Advisory finding — the cert deviates from a SHOULD or best practice.
    ///
    /// The detail string is a human-readable explanation of the finding.
    /// Use [`LintResult::warn`] for ergonomic construction.
    Warn(Cow<'static, str>),
    /// Error finding — the cert violates a MUST or REQUIRED requirement.
    ///
    /// The detail string is a human-readable explanation of the finding.
    /// Use [`LintResult::error`] for ergonomic construction.
    Error(Cow<'static, str>),
    /// Fatal finding — further evaluation of this cert/path is not meaningful.
    ///
    /// The detail string is a human-readable explanation of the finding.
    /// The runner stops evaluating remaining lints for the current item when
    /// it encounters a `Fatal`. Use [`LintResult::fatal`] for ergonomic
    /// construction.
    ///
    /// # `Fatal` is report-only
    ///
    /// **`Fatal` does NOT cause the TLS stack to reject the certificate.**
    /// `pkix-lint` is an advisory layer only. All findings — including `Fatal` —
    /// are reported in the `Vec<Finding>` returned by [`LintRunner`]. Whether to
    /// act on a finding (e.g., reject a TLS connection, abort a certificate
    /// issuance, or log a compliance event) is the caller's decision, made at the
    /// integration boundary (e.g., `pkix-chain` or a TLS stack binding).
    ///
    /// The only effect of `Fatal` within `pkix-lint` itself is to stop evaluating
    /// further lints for the current certificate or path — it does not propagate
    /// as a `Result::Err` or cause any panic.
    Fatal(Cow<'static, str>),
}

impl LintResult {
    /// Returns `true` if this result represents a clean pass (no finding).
    #[must_use]
    pub const fn is_pass(&self) -> bool {
        matches!(self, Self::Pass)
    }

    /// Returns `true` if this result represents a finding (Warn, Error, or Fatal).
    #[must_use]
    pub const fn is_finding(&self) -> bool {
        matches!(self, Self::Warn(_) | Self::Error(_) | Self::Fatal(_))
    }

    /// Returns `true` if the runner should stop evaluating further lints for this item.
    #[must_use]
    pub const fn is_fatal(&self) -> bool {
        matches!(self, Self::Fatal(_))
    }

    /// Returns the detail message for `Warn`, `Error`, or `Fatal`; `None` for `Pass`/`NotApplicable`.
    ///
    /// The returned reference is borrowed from `self` and lives only as long
    /// as `self` does. To obtain an owned copy that outlives `self`, clone the
    /// `Cow` directly from the matched variant.
    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::Warn(d) | Self::Error(d) | Self::Fatal(d) => Some(d.as_ref()),
            _ => None,
        }
    }

    /// Construct a [`LintResult::Warn`] from any value convertible to
    /// `Cow<'static, str>`.
    ///
    /// Accepts string literals (zero-allocation `Cow::Borrowed`) and owned
    /// `String` values (allocated `Cow::Owned`). Use this for lints that
    /// report runtime-formatted detail.
    #[must_use]
    pub fn warn(detail: impl Into<Cow<'static, str>>) -> Self {
        Self::Warn(detail.into())
    }

    /// Construct a [`LintResult::Error`] from any value convertible to
    /// `Cow<'static, str>`.
    ///
    /// Accepts string literals (zero-allocation `Cow::Borrowed`) and owned
    /// `String` values (allocated `Cow::Owned`). Use this for lints that
    /// report runtime-formatted detail.
    #[must_use]
    pub fn error(detail: impl Into<Cow<'static, str>>) -> Self {
        Self::Error(detail.into())
    }

    /// Construct a [`LintResult::Fatal`] from any value convertible to
    /// `Cow<'static, str>`.
    ///
    /// Accepts string literals (zero-allocation `Cow::Borrowed`) and owned
    /// `String` values (allocated `Cow::Owned`). Use this for lints that
    /// report runtime-formatted detail.
    #[must_use]
    pub fn fatal(detail: impl Into<Cow<'static, str>>) -> Self {
        Self::Fatal(detail.into())
    }
}

// ---------------------------------------------------------------------------
// Display implementations
// ---------------------------------------------------------------------------

impl core::fmt::Display for Severity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Info => f.write_str("info"),
            Self::Notice => f.write_str("notice"),
            Self::Warn => f.write_str("warn"),
            Self::Error => f.write_str("error"),
            Self::Fatal => f.write_str("fatal"),
        }
    }
}

impl core::fmt::Display for LintResult {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Pass => f.write_str("Pass"),
            Self::NotApplicable => f.write_str("NotApplicable"),
            Self::Warn(msg) => write!(f, "Warn: {msg}"),
            Self::Error(msg) => write!(f, "Error: {msg}"),
            Self::Fatal(msg) => write!(f, "Fatal: {msg}"),
        }
    }
}

impl core::fmt::Display for Finding {
    /// Format: `"lint_id [severity]: message"` for findings,
    /// `"lint_id [severity]"` when the result carries no detail.
    ///
    /// # Not a stable format
    ///
    /// This is for a human reading a log line, and it is not parseable
    /// output. The severity labels (`warn`, `error`, `fatal`, `pass`,
    /// `n/a`), the bracket-and-colon punctuation, and the decision to
    /// omit the colon when there is no detail are all free to change.
    ///
    /// A caller that needs the parts should read the fields --
    /// `lint_id`, `result`, `citation`, `cert_index`, `cert_sha256` --
    /// which are public and are the stable surface. A caller that needs
    /// a machine-readable form should use the `serde` feature, or the
    /// OSCAL emitter under `oscal`, both of which have formats this
    /// crate does commit to.
    ///
    /// Stated because the alternative is a format that becomes stable by
    /// accident: a downstream `split(" [")` works, keeps working, and
    /// then breaks on the first time a label is reworded.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let severity_label = match &self.result {
            LintResult::Warn(_) => "warn",
            LintResult::Error(_) => "error",
            LintResult::Fatal(_) => "fatal",
            LintResult::Pass => "pass",
            LintResult::NotApplicable => "n/a",
        };
        match self.result.detail() {
            Some(msg) => write!(f, "{} [{}]: {}", self.lint_id, severity_label, msg),
            None => write!(f, "{} [{}]", self.lint_id, severity_label),
        }
    }
}

// ---------------------------------------------------------------------------
// Lint trait
// ---------------------------------------------------------------------------

/// Sealing for [`LintClone`].
///
/// [`LintClone`] exists so `Box<dyn Lint>` can be cloned, and its one
/// legitimate implementation is the blanket impl below, which delegates
/// to [`Clone`] on the concrete type. Without a seal a downstream crate
/// could implement it by hand for a `Lint` that is not `Clone` and
/// return something other than a copy of itself — a `clone_box` that
/// returned a *different* lint would silently corrupt
/// [`LintRunner::apply_parameter_overrides`], whose atomicity depends on
/// cloning the lint set, applying overrides to the clones and swapping
/// only on success.
///
/// Sealed rather than documented-as-don't, because the invariant is not
/// checkable at the call site: a wrong `clone_box` produces a runner
/// that works and lints the wrong things.
mod private {
    /// Implemented by the blanket impl for every `Lint + Clone`, and
    /// nameable only from inside this crate, so [`super::LintClone`]
    /// cannot be implemented downstream.
    pub trait LintCloneSealed {}

    impl<T> LintCloneSealed for T where T: 'static + super::Lint + Clone {}
}

/// Supertrait of [`Lint`] that lets `Box<dyn Lint>` be cloned.
///
/// **Implementors of [`Lint`] do NOT implement `LintClone` directly.**
/// A blanket impl provides `LintClone` for every type that is
/// `Lint + Clone + 'static`. Concrete lint types just need to derive
/// or implement [`Clone`].
///
/// The clone is used by [`LintRunner::apply_parameter_overrides`] to
/// validate parameter values against a fresh copy of the lint before
/// committing the change to the runner's registered state, giving
/// atomic application semantics on `set_parameter` failures
/// (PKIX-hy2e.6).
pub trait LintClone: private::LintCloneSealed {
    /// Clone the lint into a fresh `Box<dyn Lint>`.
    ///
    /// The default blanket impl uses [`Clone::clone`] on the concrete
    /// type; do not override this unless your lint has interior
    /// mutability that needs special handling.
    fn clone_box(&self) -> Box<dyn Lint>;
}

impl<T> LintClone for T
where
    T: Lint + Clone + 'static,
{
    fn clone_box(&self) -> Box<dyn Lint> {
        Box::new(self.clone())
    }
}

impl Clone for Box<dyn Lint> {
    fn clone(&self) -> Self {
        self.clone_box()
    }
}

/// A single, independently evaluable lint check.
///
/// # Implementing `Lint`
///
/// Each lint must have a stable, globally unique ID (see crate-level doc for the
/// naming convention). Both `check_cert` and `check_path` are provided so the
/// same trait covers both certificate-scoped and path-scoped lints. Implement
/// whichever method is appropriate for your lint and let the other return
/// [`LintResult::NotApplicable`] (the default).
///
/// # Use-case applicability — operator contract
///
/// Many RFC-conformance lints check a property that only applies to a
/// specific *use case* — e.g., TLS server, S/MIME, code-signing,
/// OCSP responder. The trait does not encode use case in its type
/// signature; instead, **use-case selection is the
/// [`LintProfile`] bundle's responsibility.**
///
/// Concretely:
///
/// - [`crate::service_identity::Rfc9525IdentifierRequiredLint`] asserts a
///   TLS-server-only property. It is bundled by
///   `pkix_profiles::BasicTlsProfile`. (It used to be named here
///   alongside `Rfc5280EkuServerAuthLint`, which the citation audit
///   deleted: RFC 5280 §4.2.1.12 requires no `extendedKeyUsage`
///   purpose, so the TLS-server EKU rule is CA/B Forum BR
///   §7.1.2.7.10's and lives in `pkix-lint-cabf`.)
/// - [`crate::email_identity::Rfc8550SmimeSanLint`] and
///   [`crate::email_identity::Rfc8551EkuEmailProtectionLint`] assert
///   S/MIME-only properties. They are bundled by
///   `pkix_profiles::BasicSmimeProfile`.
///
/// **These two bundles are mutually exclusive** — no single leaf
/// certificate satisfies all four lints simultaneously, because the
/// EKU requirements (`id-kp-serverAuth` vs `id-kp-emailProtection`) and
/// SAN requirements (dNSName/iPAddress vs rfc822Name/SmtpUTF8Mailbox)
/// describe different cert shapes.
///
/// **Operators MUST NOT create a single "all rfc-conformance lints"
/// bundle that mixes TLS-server and S/MIME lints.** Doing so produces
/// two or more mutually-contradictory `Error` findings on every leaf,
/// regardless of cert shape. The correct pattern is to choose the
/// `LintProfile` bundle that matches the cert's intended use case
/// (`BasicTlsProfile`, `BasicSmimeProfile`, etc.) and call
/// [`check_shape`] with it.
///
/// Each affected lint's struct-level rustdoc carries a
/// `# Use-case applicability — operator contract` section reiterating
/// this constraint and naming its canonical `LintProfile` bundler.
///
/// # Object safety
///
/// The trait is object-safe: `Box<dyn Lint>` and `&dyn Lint` both work.
///
/// # Cloneability
///
/// [`Lint`] requires the [`LintClone`] supertrait so `Box<dyn Lint>`
/// can be cloned. A blanket impl provides `LintClone` for every
/// `Lint + Clone + 'static`, so implementors just need to derive or
/// implement [`Clone`] on their concrete type — they do NOT need to
/// implement `LintClone` directly. This requirement is necessary for
/// [`LintRunner::apply_parameter_overrides`] to provide atomic
/// parameter-application semantics: the runner clones lints, applies
/// overrides to the clones, and only swaps on success
/// (PKIX-hy2e.6).
pub trait Lint: LintClone + Send + Sync {
    /// Globally unique, stable identifier for this lint.
    ///
    /// Format: `<regime>.<section>.<noun>` e.g. `"cabf.br.tls.validity.max"`.
    /// This string is part of the public API — never change it once published.
    ///
    /// # Why `&'static str`, and how a runtime-derived rule set supplies one
    ///
    /// The `'static` bound is what lets [`Finding::lint_id`] be a
    /// `Cow::Borrowed` — no allocation per finding, on a path that at
    /// batch scale produces findings in the millions. Relaxing it to
    /// `&str` would make every `Finding` own a copy of its id, which
    /// costs an allocation per finding to serve a caller who does not
    /// have a literal.
    ///
    /// It does not stop an adapter whose rules arrive at runtime, such
    /// as a bundle derived from another linter's rule list. The pattern
    /// is to leak the ids once, when the adapter builds its lint set:
    ///
    /// ```ignore
    /// // `rules` came from the upstream tool at startup.
    /// let lints: Vec<Box<dyn Lint>> = rules
    ///     .into_iter()
    ///     .map(|r| {
    ///         let id: &'static str = Box::leak(r.id.into_boxed_str());
    ///         Box::new(AdaptedLint { id, /* ... */ }) as Box<dyn Lint>
    ///     })
    ///     .collect();
    /// ```
    ///
    /// That is not a workaround for the bound; it is the bound being
    /// true. A lint's id must not change while the lint exists, and the
    /// lint lives in a [`LintRunner`] that lives as long as the process
    /// configuration it implements — so the id is `'static` in fact
    /// whether or not the type system is told. The leak is bounded by
    /// the rule set, happens once, and is never repeated per
    /// certificate or per finding.
    ///
    /// What this does rule out is a lint whose id varies across calls,
    /// which [`LintRunner::new`] would reject anyway: it panics on
    /// duplicate ids, and a changing id makes the deviation store, the
    /// OSCAL Catalog and every audit trail that cites an id
    /// meaningless.
    fn id(&self) -> &'static str;

    /// Human-readable citation: spec name, version, and section.
    ///
    /// Example: `"CA/B Forum TLS BR §6.3.2 (SC-081)"`.
    /// Not parsed by the engine; used in reports and error messages.
    fn citation(&self) -> &'static str;

    /// The declared severity of a positive finding from this lint.
    ///
    /// Note: [`LintResult::Warn`] and [`LintResult::Error`] can be returned
    /// regardless of the declared `severity()`. The declared severity is metadata
    /// used by report renderers and compliance dashboards.
    fn severity(&self) -> Severity;

    /// Whether this lint operates on individual certificates or the full path.
    fn scope(&self) -> Scope;

    /// Which certificate positions this lint applies to.
    ///
    /// For [`Scope::Certificate`] lints, the runner uses this to skip
    /// `check_cert` for positions that don't match, returning
    /// [`LintResult::NotApplicable`] automatically.
    ///
    /// For [`Scope::Path`] lints, `applies_to()` is **not consulted** by the
    /// runner — `check_path` is always called. Path-scope lints that need to
    /// restrict themselves to certain chain configurations should implement
    /// that logic inside `check_path` and return [`LintResult::NotApplicable`]
    /// when the path does not qualify.
    fn applies_to(&self) -> SubjectKind;

    // -- Standards-body metadata (PKIX-9vnx.6.1, renamed in pkix-lint 0.6.0)
    //
    // The next six methods declare per-lint metadata that is useful for any
    // report or serialization format. The OSCAL emit code in
    // `pkix_lint::oscal` is one consumer that maps these fields to OSCAL
    // Catalog Control properties, but the methods are not OSCAL-specific.
    // All are default-provided so existing impls keep compiling; shipped
    // lints should override at least `title` and one standards-body
    // citation field for a usable catalog.

    /// Short human-readable title for the lint.
    ///
    /// Default: returns [`id`](Self::id) verbatim. Override when the lint id
    /// is a slug (e.g., `"cabf.br.tls.validity.max"`) and the title needs to
    /// be a sentence (e.g., `"Leaf certificate validity must not exceed
    /// SC-081 cap"`). The OSCAL emit code maps this to `control.title` when
    /// producing an OSCAL Catalog.
    fn title(&self) -> &str {
        self.id()
    }

    /// Long-form description of the lint's purpose. Optional because not
    /// every lint has more to say than its title and citation.
    ///
    /// Default: `None`. The OSCAL emit code maps this to
    /// `control.parts[name=statement].prose` when producing an OSCAL Catalog.
    fn description(&self) -> Option<&str> {
        None
    }

    /// Standards-body section identifier in `<source>-<section>` shape.
    ///
    /// The slot accepts any standards-body section identifier — IETF RFC,
    /// ITU-T X.509, CA/B Forum Baseline Requirements, NIST SP, etc.:
    ///
    /// * `"rfc5280-4.2.1.9"` — RFC 5280 §4.2.1.9.
    /// * `"cabf-tls-br-6.3.2"` — CA/B Forum TLS BR §6.3.2.
    /// * `"x509-ed4-section-8"` — ITU-T X.509 Edition 4 §8.
    ///
    /// When this returns `Some`, [`spec_url`](Self::spec_url) should also
    /// return a permanent URL where one exists. The OSCAL emit code maps
    /// this to a stable `control.prop` when producing an OSCAL Catalog.
    ///
    /// Renamed from `rfc_section_id` in pkix-lint 0.6.0 because the slot
    /// was never RFC-specific: it also carries CA/B Forum, ITU-T and
    /// NIST section identifiers. The deprecated alias is gone — it
    /// doubled the trait's surface for one slot, and its default could
    /// not be symmetric with this one (one delegated, the other
    /// returned `None`, because two mutually-delegating defaults recurse
    /// forever when a lint overrides neither).
    ///
    /// Default: `None`.
    fn spec_section_id(&self) -> Option<&str> {
        None
    }

    /// Permanent URL to the standards-body section referenced by
    /// [`spec_section_id`](Self::spec_section_id).
    ///
    /// For IETF RFCs the canonical form is
    /// `"https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9"`. CA/B
    /// Forum has no stable per-section anchor URL (BR documents are
    /// versioned and re-published frequently); leave this `None` and let
    /// the citation carry the §-reference. The OSCAL emit code maps this
    /// to `control.links[rel=reference]` when producing an OSCAL Catalog.
    ///
    /// Renamed from `rfc_url` in pkix-lint 0.6.0 alongside
    /// `spec_section_id`, and its deprecated alias is gone for the same
    /// reason.
    ///
    /// Default: `None`.
    fn spec_url(&self) -> Option<&str> {
        None
    }

    // -- Tunable parameters (PKIX-9vnx.6.4) --------------------------------
    //
    // `parameters()` advertises tunable knobs the lint exposes;
    // `set_parameter` mutates the lint's typed internal state from a
    // string-rendered value. The OSCAL emit code maps `parameters()` to
    // `control.params[*]` and `set_parameter` is the bridge for OSCAL
    // Profile `modify` directives when consuming an OSCAL Profile; but
    // both methods are useful independent of OSCAL.

    /// Tunable parameters exposed by this lint.
    ///
    /// Returns descriptors for every knob the lint exposes. Each
    /// descriptor names the parameter, gives a human-readable label, and
    /// renders its default value as a string.
    ///
    /// The descriptors do not carry the lint's current value — the lint
    /// stores typed state internally. To update a parameter at runtime,
    /// use [`set_parameter`](Self::set_parameter).
    ///
    /// Default: empty slice (no tunable parameters).
    //
    // A sweep replaces this body with `Vec::leak(Vec::new())`, which is
    // also an empty `&[LintParameter]`. The two differ only in where the
    // (zero-length) allocation came from, and nothing a caller can
    // observe distinguishes them, so that mutant survives by
    // construction. `lint_parameters_default_is_empty` pins the contract
    // the default is actually here for.
    fn parameters(&self) -> &[LintParameter] {
        &[]
    }

    /// Update a tunable parameter from its string-rendered value.
    ///
    /// `id` is the [`LintParameter::id`] addressed by the caller; `value`
    /// is the string-rendered value the lint must parse back into its
    /// typed internal state. Returns [`ParameterError::UnknownParameter`]
    /// when the id is not exposed by this lint, and
    /// [`ParameterError::InvalidValue`] when the value fails to parse or
    /// violates a lint-defined constraint.
    ///
    /// # State on `Err`
    ///
    /// An implementation that returns `Err` **must leave the lint
    /// unchanged**. Partially applying a parameter and then failing
    /// gives the caller a lint configured neither the old way nor the
    /// new one, with no way to find out which.
    ///
    /// This is what lets [`LintRunner::apply_parameter_overrides`]
    /// promise all-or-nothing application across a whole override list:
    /// it clones the lints an override targets, applies to the clones,
    /// and swaps only on full success -- so a failing override discards
    /// a clone. That protects the runner from a *failing* call, and it
    /// cannot protect it from a call that fails after mutating, because
    /// the damage is inside the clone it is about to commit. A lint that
    /// validates before assigning satisfies this for free; one that
    /// assigns field by field must validate every field first.
    ///
    /// Default: returns [`ParameterError::UnknownParameter`] for every
    /// call. Lints with non-empty [`parameters`](Self::parameters) MUST
    /// override this method.
    ///
    /// # Mutability
    ///
    /// `set_parameter` takes `&mut self` because parameter updates change
    /// the lint's behaviour. Callers typically configure parameters before
    /// installing the lint into a [`LintRunner`]; the runner itself stores
    /// `Box<dyn Lint>` and does not expose mutation.
    #[expect(unused_variables)]
    fn set_parameter(&mut self, id: &str, value: &str) -> Result<(), ParameterError> {
        Err(ParameterError::UnknownParameter(id.to_owned()))
    }

    /// Evaluate the lint against a single certificate.
    ///
    /// `kind` is the role of this certificate in the chain (leaf, intermediate CA, etc.).
    /// `now_unix` is seconds since the Unix epoch at evaluation time.
    ///
    /// Default: returns [`LintResult::NotApplicable`].
    /// Lints with `scope() == Scope::Certificate` MUST override this method.
    #[expect(unused_variables)]
    fn check_cert(&self, cert: &Certificate, kind: SubjectKind, now_unix: u64) -> LintResult {
        LintResult::NotApplicable
    }

    /// Evaluate the lint against the full validated path.
    ///
    /// `chain` is the full certificate chain (leaf-first). `path` is the
    /// [`ValidatedPath`] returned by `pkix_path::validate_path`.
    /// `now_unix` is seconds since the Unix epoch at evaluation time.
    ///
    /// Default: returns [`LintResult::NotApplicable`].
    /// Lints with `scope() == Scope::Path` MUST override this method.
    #[expect(unused_variables)]
    fn check_path(&self, chain: &[Certificate], path: &ValidatedPath, now_unix: u64) -> LintResult {
        LintResult::NotApplicable
    }

    /// Evaluate the lint against a single CRL.
    ///
    /// `crl` is a decoded `CertificateList` (RFC 5280 §5.1). `now_unix` is
    /// seconds since the Unix epoch at evaluation time.
    ///
    /// Default: returns [`LintResult::NotApplicable`].
    /// Lints with `scope() == Scope::Crl` MUST override this method.
    ///
    /// # This is advisory, like every other lint here
    ///
    /// A finding does not make a CRL unusable. `pkix-revocation` decides
    /// that, and it checks the subset of §5 that RFC 5280 §6.3.3 needs in
    /// order to reach a revocation verdict — a CRL it refuses is one it
    /// cannot draw a conclusion from. A `Scope::Crl` lint reports the rest
    /// of §5: requirements on what a CRL issuer must emit, which a relying
    /// party can note without being unable to proceed.
    ///
    /// The two therefore overlap deliberately in places and disagree on
    /// severity by design. `rfc5280.crl.extensions.criticality` reports a
    /// critical `cRLNumber` that `pkix-revocation` also refuses outright;
    /// it reports a critical `authorityInfoAccess` that `pkix-revocation`
    /// has no reason to care about.
    #[expect(unused_variables)]
    fn check_crl(&self, crl: &x509_cert::crl::CertificateList, now_unix: u64) -> LintResult {
        LintResult::NotApplicable
    }
}

// ---------------------------------------------------------------------------
// Finding
// ---------------------------------------------------------------------------

/// A recorded lint outcome, associating a lint ID with its result.
///
/// # Evidence pack support
///
/// `Finding` carries the metadata needed to construct an evidence pack
/// (a bundle of cert + path + findings + citations exportable as structured JSON
/// or OSCAL Assessment Results). The `citation` field records the normative
/// citation from [`Lint::citation`]; `evaluated_at_unix` records when the lint
/// was run; `rule_bundle_version` records which version of the lint bundle was
/// active; `cert_sha256` pins the finding to a specific certificate by content
/// hash so the evidence is replayable.
///
/// # Serde deserialization
///
/// All string fields use `Cow<'static, str>` and deserialize as `Cow::Owned`
/// without leaking allocations. The earlier `'de: 'static` bound (required
/// when `LintResult` detail fields were `&'static str`) was removed in
/// pkix-lint 0.3.0 with the migration tracked as PKIX-ua6q.
///
/// `cert_sha256` is serialised as a lowercase hex string in JSON (`Option<String>`
/// shape; `None` for path-scope findings) so OSCAL `Link` / `Prop` consumers
/// see the conventional digest representation, while binary serde formats
/// (postcard, MessagePack) emit raw bytes via the same `Option<[u8; 32]>` field.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Finding {
    /// The stable ID of the lint that produced this finding (from [`Lint::id`]).
    #[cfg_attr(feature = "serde", serde(deserialize_with = "de_cow_static"))]
    pub lint_id: Cow<'static, str>,
    /// The normative citation for this lint (from [`Lint::citation`]).
    ///
    /// Included here so consumers of `Vec<Finding>` do not need to re-look up
    /// the lint to get the citation for report generation and evidence packs.
    #[cfg_attr(feature = "serde", serde(deserialize_with = "de_cow_static"))]
    pub citation: Cow<'static, str>,
    /// Version string of the rule bundle that produced this finding.
    ///
    /// Set by [`LintRunner::with_bundle_version`]. Defaults to `""` when the runner
    /// was constructed with [`LintRunner::new`] without a version.
    ///
    /// Example: `"pkix-lint-cabf/cabf_tls_br v0.2.0, sourced from TLS BR SC-081"`.
    ///
    /// This field enables the "yellow today, green tomorrow because we updated the
    /// rule bundle from v1.3 to v1.4" explanation that prevents operators from
    /// treating a finding change as a tool defect.
    #[cfg_attr(feature = "serde", serde(deserialize_with = "de_cow_static"))]
    pub rule_bundle_version: Cow<'static, str>,
    /// The outcome of the lint evaluation.
    pub result: LintResult,
    /// For certificate-scope lints, the zero-based chain index of the evaluated cert.
    /// `None` for path-scope lints.
    pub cert_index: Option<usize>,
    /// Unix epoch seconds at which the lint was evaluated.
    ///
    /// For audit-mode evaluations (pass issuance time), this records the issuance time.
    /// For operational-mode evaluations (pass current time), this records the current time.
    /// Together with `cert_index` and the chain, this is sufficient to reconstruct
    /// the evaluation context in an evidence pack.
    pub evaluated_at_unix: u64,
    /// SHA-256 of the DER-encoded certificate that triggered this finding.
    ///
    /// Populated by [`LintRunner::run_cert`] for certificate-scope findings.
    /// `None` for path-scope findings (no single cert triggered the finding —
    /// the whole chain did). This is the canonical provenance field for
    /// evidence packs: a given (`lint_id`, `cert_sha256`) pair uniquely
    /// identifies which cert produced which finding, replayable against the
    /// same cert bytes years later.
    ///
    /// JSON serialisation uses a lowercase hex string (`Some` →
    /// `"abc...32hex..."`, `None` → `null`). Binary serde formats emit the
    /// raw 32-byte array.
    #[cfg_attr(
        feature = "serde",
        serde(default, with = "serde_helpers::cert_sha256_hex")
    )]
    pub cert_sha256: Option<[u8; 32]>,
}

impl Finding {
    /// Returns `true` if this finding is actionable (Warn, Error, or Fatal).
    #[must_use]
    pub const fn is_finding(&self) -> bool {
        self.result.is_finding()
    }

    /// Construct a [`Finding`] with the required fields.
    ///
    /// Use this constructor instead of struct-literal syntax so the
    /// addition of future fields (e.g., `path_position`,
    /// `severity_actual`, `evidence_chain_sha256`) remains a
    /// non-breaking change. The struct carries `#[non_exhaustive]`.
    ///
    /// Optional fields ([`Self::cert_index`], [`Self::cert_sha256`])
    /// default to `None`; set them via the corresponding `with_*`
    /// methods or via field assignment from within the defining crate.
    #[must_use]
    pub fn new(
        lint_id: impl Into<Cow<'static, str>>,
        citation: impl Into<Cow<'static, str>>,
        rule_bundle_version: impl Into<Cow<'static, str>>,
        result: LintResult,
        evaluated_at_unix: u64,
    ) -> Self {
        Self {
            lint_id: lint_id.into(),
            citation: citation.into(),
            rule_bundle_version: rule_bundle_version.into(),
            result,
            cert_index: None,
            evaluated_at_unix,
            cert_sha256: None,
        }
    }

    /// Builder-style setter for [`Self::cert_index`]. Returns `self`
    /// for chaining.
    #[must_use]
    pub fn with_cert_index(mut self, cert_index: usize) -> Self {
        self.cert_index = Some(cert_index);
        self
    }

    /// Builder-style setter for [`Self::cert_sha256`]. Returns `self`
    /// for chaining.
    #[must_use]
    pub fn with_cert_sha256(mut self, cert_sha256: [u8; 32]) -> Self {
        self.cert_sha256 = Some(cert_sha256);
        self
    }
}

// ---------------------------------------------------------------------------
// LintRunner
// ---------------------------------------------------------------------------

/// Evaluates a collection of [`Lint`]s against certificates or a validated path.
///
/// The runner is stateless beyond the lint set — construct once, call many times.
///
/// # Findings are advisory only
///
/// `LintRunner` methods return `Vec<Finding>` — they never return `Result::Err`
/// and they never cause a certificate to be rejected by a TLS stack. Findings
/// are an advisory layer. Whether to act on a finding (reject a connection,
/// block a cert, page an operator) is the caller's responsibility, configured
/// per finding-ID at the integration boundary.
///
/// This separation is intentional and must not be violated:
/// - `pkix-lint` does not know whether you are in an audit context, a
///   monitoring context, or an enforcement context. The caller does.
/// - Hard-fail behavior per finding-ID is configured in the integration layer
///   (e.g., `pkix-chain` or a TLS stack binding), not here.
/// - `pkix-lint` will never introduce a code path that returns `Err` or
///   panics based on lint findings.
///
/// # Evaluation order
///
/// Lints are evaluated in the order they were supplied to [`LintRunner::new`].
/// If a lint returns [`LintResult::Fatal`], the runner stops evaluating further
/// lints for the current item (cert or path) and records the fatal finding.
/// See [`LintResult::Fatal`] for the definition of "fatal within lint evaluation."
///
/// # Duplicate lint IDs
///
/// While the runner does not reject duplicate lint IDs, supplying lints with
/// duplicate IDs interacts poorly with the deviation mechanism: a deviation
/// keyed on a given ID will apply to every finding with that ID, which is
/// unlikely to be the intended behavior and makes the audit trail ambiguous.
/// Avoid duplicate IDs; in debug builds [`LintRunner::new`] asserts uniqueness.
///
/// # Thread safety
///
/// `LintRunner` is `Send + Sync` as long as all supplied lints are `Send + Sync`
/// (enforced by the `Lint: Send + Sync` bound).
///
/// # `Clone`
///
/// Derived. `Box<dyn Lint>` is cloneable through the [`LintClone`]
/// supertrait, so a runner can be duplicated per worker thread or per
/// batch shard without rebuilding the lint set — which the
/// callbacks-over-threads shape in AGENTS.md non-negotiable #6 needs,
/// and which a caller cannot work around from outside the crate because
/// `lints` is private.
#[derive(Clone)]
pub struct LintRunner {
    lints: Vec<Box<dyn Lint>>,
    /// Version string stamped into every [`Finding`] produced by this runner.
    ///
    /// Set via [`LintRunner::with_bundle_version`]. Defaults to `""`.
    bundle_version: std::borrow::Cow<'static, str>,
}

impl core::fmt::Debug for LintRunner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LintRunner")
            .field("lint_count", &self.lints.len())
            .field("bundle_version", &self.bundle_version)
            .finish()
    }
}

impl LintRunner {
    /// Create a new runner from a set of lints, with no bundle version string.
    ///
    /// Lints are evaluated in the order supplied.
    ///
    /// # Panics
    ///
    /// Panics in **both debug and release builds** if any two lints share
    /// the same [`Lint::id`]. Duplicate IDs interact poorly with the
    /// deviation mechanism: a deviation keyed on a given ID would apply
    /// to every finding with that ID, silently halving the visible work
    /// and producing a false sense of compliance. The check is one sort +
    /// dedup over the lint id strings — `O(n log n)` over a typically
    /// small `n`, with no measurable cost for production lint bundles.
    ///
    /// To set a bundle version (recommended for production use), use
    /// [`LintRunner::with_bundle_version`].
    #[must_use]
    pub fn new(lints: Vec<Box<dyn Lint>>) -> Self {
        Self::check_unique_ids(&lints);
        Self {
            lints,
            bundle_version: Cow::Borrowed(""),
        }
    }

    /// Panic with a duplicate-ID message if `lints` contains two lints
    /// sharing the same [`Lint::id`]. Called from [`LintRunner::new`] and
    /// [`LintRunner::with_bundle_version`] so both constructors enforce
    /// the same invariant in both debug and release builds.
    fn check_unique_ids(lints: &[Box<dyn Lint>]) {
        // One pass. An earlier version sorted a copy of the ids, deduped
        // it, compared lengths, and then -- only on a mismatch -- walked
        // the originals with a HashSet to find which id was duplicated,
        // so that the panic could name it. The HashSet walk alone
        // answers both questions, which also removed an `unreachable!`
        // that existed purely to tie the two halves together.
        let mut seen: std::collections::HashSet<&str> =
            std::collections::HashSet::with_capacity(lints.len());
        for lint in lints {
            let id = lint.id();
            assert!(
                seen.insert(id),
                "LintRunner constructed with duplicate lint id {id:?}; \
                 duplicate IDs interact incorrectly with deviation matching \
                 and silently produce ambiguous audit trails. Deduplicate \
                 the lint set before constructing the runner."
            );
        }
    }

    /// Create a new runner with an explicit bundle version string.
    ///
    /// The `version` string is stamped into every [`Finding`] produced by this runner
    /// as [`Finding::rule_bundle_version`]. Use this in production to record which
    /// version of the rule bundle was active when findings were generated.
    ///
    /// Accepts any value that converts to `Cow<'static, str>`: string literals
    /// (zero-copy) or owned `String` values (for runtime-constructed versions):
    ///
    /// ```rust,no_run
    /// use pkix_lint::LintRunner;
    /// // `lints` is a Vec<Box<dyn pkix_lint::Lint>> from the calling context.
    /// let lints: Vec<Box<dyn pkix_lint::Lint>> = vec![];
    ///
    /// // Static literal — zero allocation
    /// let runner = LintRunner::with_bundle_version(
    ///     lints,
    ///     "pkix-lint-cabf/cabf_tls_br v0.2.0, sourced from TLS BR SC-081",
    /// );
    ///
    /// // Runtime-constructed version — e.g., read from config
    /// let lints2: Vec<Box<dyn pkix_lint::Lint>> = vec![];
    /// let ver = format!("my-bundle v{}", env!("CARGO_PKG_VERSION"));
    /// let runner2 = LintRunner::with_bundle_version(lints2, ver);
    /// ```
    ///
    /// # Panics
    ///
    /// Same duplicate-ID precondition as [`LintRunner::new`].
    #[must_use]
    pub fn with_bundle_version(
        lints: Vec<Box<dyn Lint>>,
        version: impl Into<std::borrow::Cow<'static, str>>,
    ) -> Self {
        Self::check_unique_ids(&lints);
        Self {
            lints,
            bundle_version: version.into(),
        }
    }

    /// Return a reference to the registered lints.
    #[must_use]
    pub fn lints(&self) -> &[Box<dyn Lint>] {
        &self.lints
    }

    /// Return the bundle version string set on this runner.
    #[must_use]
    pub fn bundle_version(&self) -> &str {
        &self.bundle_version
    }

    /// Return a new `LintRunner` containing only the lints whose
    /// [`Lint::id`] appears in `ids`, in the order `ids` lists them.
    ///
    /// This is the consumer half of the OSCAL Catalog round-trip
    /// introduced in PKIX-9vnx.6.3: a caller emits a Catalog via
    /// [`crate::oscal::catalog::catalog_from_lints`], serializes it to
    /// JSON, parses the JSON back, extracts the ids via
    /// [`crate::oscal::parse::lint_ids_from_catalog`], and reconstructs
    /// an equivalent runner with `filter_to_ids`. Running both runners
    /// on the same chain produces identical [`Finding`] sets — that is
    /// the closure the round-trip test pins.
    ///
    /// `bundle_version` is preserved unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`UnknownLintId`] on the first id in `ids` that does not
    /// match any registered lint. The
    /// caller is responsible for catching this when the Catalog and the
    /// registered lint set are not in sync (e.g., a Catalog was emitted
    /// from a newer pkix-lint with a lint that does not exist in the
    /// current runner's set).
    ///
    /// Lints whose id is registered but not present in `ids` are
    /// silently dropped — that is the intended filter semantic.
    pub fn filter_to_ids(self, ids: &[String]) -> Result<LintRunner, UnknownLintId> {
        // Index by id for O(1) lookup. We extract into Option<Box<dyn Lint>>
        // so we can take each lint out exactly once, preserving the original
        // Vec's ownership without cloning Box<dyn Lint> (which is not Clone
        // in general).
        let mut by_id: std::collections::HashMap<&'static str, Option<Box<dyn Lint>>> =
            std::collections::HashMap::with_capacity(self.lints.len());
        for lint in self.lints {
            by_id.insert(lint.id(), Some(lint));
        }

        let mut filtered: Vec<Box<dyn Lint>> = Vec::with_capacity(ids.len());
        for id in ids {
            // `HashMap<&'static str, _>` is keyed by `&str` for lookup:
            // `&'static str` borrows as `&str`, so a runtime `String`'s
            // `as_str()` is a valid key. An earlier version walked
            // `by_id.keys().find(...)` instead, on the belief that the
            // key lifetime forced it — it does not, and the walk made
            // the whole loop O(ids × lints), which is the cost the
            // HashMap was built to avoid.
            let slot = by_id
                .get_mut(id.as_str())
                .ok_or_else(|| UnknownLintId { id: id.clone() })?;
            // `take` yields the lint exactly once; a duplicate later in
            // `ids` finds `None` and is dropped, since OSCAL Catalogs
            // forbid duplicate Control ids anyway. Note the id is still
            // *known*, so a duplicate is not an `UnknownLintId` — which
            // is why the error above is raised on the lookup and not on
            // the take.
            if let Some(lint) = slot.take() {
                filtered.push(lint);
            }
        }

        Ok(LintRunner {
            lints: filtered,
            bundle_version: self.bundle_version,
        })
    }

    /// Apply OSCAL Profile `modify.set-parameters` overrides to the
    /// registered lints in place.
    ///
    /// `overrides` is the list produced by
    /// [`crate::oscal::profile::resolve_profile`]. Each entry's
    /// [`crate::oscal::profile::ParameterOverride::param_id`] is the
    /// composite id emitted by
    /// [`crate::oscal::catalog::catalog_from_lints`] in the form
    /// `<lint_id>.<param_id>`. This method matches each composite id
    /// against the set of registered lints using **longest-prefix
    /// matching**: for each override, the registered lint whose
    /// [`Lint::id`] is the longest prefix of `param_id` followed by `.`
    /// owns the override; the remainder after the matched prefix and
    /// dot is the unqualified parameter id passed to
    /// [`Lint::set_parameter`]. This correctly handles lint ids
    /// containing dots (`rfc5280.cert.serial_number.max_octets`) AND
    /// parameter ids containing dots (`thresholds.warn`); the
    /// resolution depends only on the registered lints, not on a
    /// fixed convention about which side may contain dots.
    ///
    /// Longest-prefix matching disambiguates the (rare) case where one
    /// registered lint's id is a strict prefix of another. Operators
    /// are still expected to keep lint ids globally unique, but the
    /// resolution rule is well-defined when prefixes overlap.
    ///
    /// Overrides are applied in the order supplied. For composed
    /// Profiles where inner and outer layers both target the same
    /// parameter, [`crate::oscal::profile::resolve_profile`] orders
    /// inner overrides first; the outer Profile's value takes effect
    /// because it is applied last.
    ///
    /// Composite param ids that contain no `.` separator, or whose
    /// prefix does not match any registered lint id, are rejected as
    /// [`crate::oscal::parse::ParseError::UnknownParameterOverride`].
    ///
    /// # Errors
    ///
    /// * [`crate::oscal::parse::ParseError::UnknownParameterOverride`]
    ///   on the first override whose composite id has no matching
    ///   registered lint. **All `UnknownParameterOverride` errors are
    ///   surfaced before any mutation is applied** — the method
    ///   resolves every override to a `(lint_index, param_id)` pair
    ///   first and fails fast if any cannot be resolved.
    /// * [`crate::oscal::parse::ParseError::InvalidParameterOverride`]
    ///   when the matched lint's
    ///   [`Lint::set_parameter`] rejects the value (wrapping the
    ///   underlying [`ParameterError`]).
    ///
    /// **Atomic on either error variant** (PKIX-hy2e.6): the method
    /// clones every affected lint, applies `set_parameter` to the
    /// clones, and swaps the clones into the runner only after every
    /// override has succeeded. On any error the runner state is
    /// unchanged. The clone is via the [`LintClone`] supertrait
    /// (blanket-impl-ed for every `Lint + Clone + 'static`).
    /// # Empty input, and duplicate param ids
    ///
    /// An empty `overrides` slice is a no-op returning `Ok(())`. A
    /// caller does not need to guard the call with
    /// `if !overrides.is_empty()`, and one that does is writing
    /// defensive code against a case this method already handles.
    ///
    /// Two overrides naming the same composite id both apply, **in
    /// slice order**, so the last one wins. Not an error: an OSCAL
    /// Profile chain legitimately produces repeats, because a profile
    /// layered over another may re-set a parameter its base already set,
    /// and last-wins is what makes that layering mean anything. The
    /// resolver emits them base-first, so the outermost profile's value
    /// is the one that survives.
    ///
    /// Both facts are stated here because the atomicity guarantee below
    /// would otherwise invite the wrong reading — that a duplicate is
    /// the kind of conflict the all-or-nothing application exists to
    /// reject. It is not. Atomicity is about a *failing* override
    /// leaving no partial state.
    ///
    /// # Why this one keeps the `oscal` gate
    ///
    /// Unlike [`Self::filter_to_ids`], which was ungated because it
    /// takes `&[String]` and had only an OSCAL-named *error*, this
    /// method takes `&[oscal::profile::ParameterOverride]`. The gate
    /// follows its input type rather than being incidental.
    ///
    /// A caller with no OSCAL document is not shut out. Parameter
    /// tuning's primitive is [`Lint::set_parameter`], which is ungated
    /// and returns the ungated [`ParameterError`]; configure a lint
    /// before boxing it into a runner, as that method's own docs
    /// describe. What this method adds over calling `set_parameter`
    /// directly is the OSCAL composite-id resolution
    /// (`<lint_id>.<param_id>`, longest-prefix matched) and
    /// all-or-nothing application across a whole override list — both
    /// of which are OSCAL Profile semantics, not general ones.
    #[cfg(feature = "oscal")]
    #[cfg_attr(docsrs, doc(cfg(feature = "oscal")))]
    pub fn apply_parameter_overrides(
        &mut self,
        overrides: &[crate::oscal::profile::ParameterOverride],
    ) -> Result<(), crate::oscal::parse::ParseError> {
        // Phase 1: resolve every override to (lint_index, param_id).
        // Fail fast on any UnknownParameterOverride before touching any
        // lint state. Phase 2 below then provides atomic application
        // on InvalidParameterOverride as well via clone-and-swap.
        let mut resolved: Vec<(usize, &str, &crate::oscal::profile::ParameterOverride)> =
            Vec::with_capacity(overrides.len());
        for over in overrides {
            let (lint_index, param_id) = self
                .lints
                .iter()
                .enumerate()
                .filter_map(|(i, l)| {
                    let lint_id = l.id();
                    over.param_id
                        .strip_prefix(lint_id)
                        .and_then(|rest| rest.strip_prefix('.'))
                        .map(|param_id| (i, lint_id.len(), param_id))
                })
                // Longest-prefix match wins. Stable order across calls
                // because iter().enumerate() walks lints in registration
                // order.
                .max_by_key(|(_, prefix_len, _)| *prefix_len)
                .map(|(i, _, param_id)| (i, param_id))
                .ok_or_else(
                    || crate::oscal::parse::ParseError::UnknownParameterOverride {
                        param_id: over.param_id.clone(),
                    },
                )?;
            resolved.push((lint_index, param_id, over));
        }

        // Phase 2: clone-and-swap atomicity (PKIX-hy2e.6). Clone every
        // lint that any override targets, apply set_parameter on the
        // clones, and only commit on full success. Lints not targeted
        // by any override are left untouched.
        //
        // Memory cost: O(distinct_lint_indices) clones, which is at
        // most O(overrides.len()). For realistic OSCAL Profile sizes
        // this is single-digit megabytes worst-case (lints carry a
        // few hundred bytes of state each); for the typical few-
        // override case it is a handful of small clones.
        use std::collections::BTreeMap;
        let mut clones: BTreeMap<usize, Box<dyn Lint>> = BTreeMap::new();
        for (lint_index, param_id, over) in resolved {
            let clone = clones
                .entry(lint_index)
                .or_insert_with(|| self.lints[lint_index].clone_box());
            clone
                .set_parameter(param_id, &over.value)
                .map_err(
                    |source| crate::oscal::parse::ParseError::InvalidParameterOverride {
                        param_id: over.param_id.clone(),
                        source,
                    },
                )?;
        }

        // All clones accepted every set_parameter call. Commit by
        // swapping each clone into the registered slot.
        for (lint_index, clone) in clones {
            self.lints[lint_index] = clone;
        }
        Ok(())
    }

    /// Evaluate all certificate-scope lints against `cert`.
    ///
    /// `kind` is the position of this certificate in the chain (leaf, intermediate, etc.).
    /// `now_unix` is the evaluation time (seconds since Unix epoch).
    ///
    /// # Evaluation modes
    ///
    /// Pass the **issuance time** (`cert.tbs_certificate().validity().not_before`) for
    /// audit-mode evaluation: "was this cert compliant when it was issued?"
    ///
    /// Pass the **current time** for operational-mode evaluation: "is this cert
    /// compliant under current rules?"
    ///
    /// Use [`LintRunner::run_cert_at_issuance`] as a convenience wrapper for audit mode.
    ///
    /// Both modes are valid and different — lints with effective dates (e.g., SC-081
    /// validity caps) produce different results depending on which mode is used.
    ///
    /// Lints whose `scope()` is not [`Scope::Certificate`] are skipped entirely
    /// (no finding recorded). Lints in scope but whose `applies_to()` does not
    /// match `kind` produce a [`LintResult::NotApplicable`] finding recorded for
    /// audit completeness.
    ///
    /// Evaluation stops early if any lint returns `Fatal`.
    #[must_use]
    pub fn run_cert(
        &self,
        cert: &Certificate,
        kind: SubjectKind,
        cert_index: usize,
        now_unix: u64,
    ) -> Vec<Finding> {
        // Compute the cert hash once per run_cert call, regardless of how
        // many lints fire on it. SHA-256 of the DER re-encoding is the
        // canonical provenance field for evidence packs (PKIX-a86q).
        // `cert_sha256_of` returns `None` if the cert fails to re-encode;
        // in that case the finding records "provenance unavailable" rather
        // than stamping a misleading hash.
        self.run_cert_with_hash(cert, kind, cert_index, now_unix, cert_sha256_of(cert))
    }

    /// [`Self::run_cert`] with the provenance hash supplied.
    ///
    /// Split out so [`Self::run_chain`] can hash each *distinct*
    /// certificate once instead of once per position. A chain that
    /// carries the same certificate twice is unusual but legitimate —
    /// shape tests evaluate one self-signed CA at both `Leaf` and
    /// `AnchorIssued` — and re-encoding plus re-hashing it is pure
    /// waste.
    ///
    /// Private, and deliberately so. Exposing a hash parameter would let
    /// a caller stamp a finding with a hash that is not the
    /// certificate's, which is the one field in a `Finding` that an
    /// evidence pack is expected to be able to trust.
    fn run_cert_with_hash(
        &self,
        cert: &Certificate,
        kind: SubjectKind,
        cert_index: usize,
        now_unix: u64,
        cert_sha256: Option<[u8; 32]>,
    ) -> Vec<Finding> {
        let mut findings = Vec::new();
        for lint in &self.lints {
            if lint.scope() != Scope::Certificate {
                continue;
            }
            let result = if kind.matches(lint.applies_to()) {
                lint.check_cert(cert, kind, now_unix)
            } else {
                LintResult::NotApplicable
            };
            let is_fatal = result.is_fatal();
            findings.push(Finding {
                lint_id: Cow::Borrowed(lint.id()),
                citation: Cow::Borrowed(lint.citation()),
                rule_bundle_version: self.bundle_version.clone(),
                result,
                cert_index: Some(cert_index),
                evaluated_at_unix: now_unix,
                cert_sha256,
            });
            if is_fatal {
                break;
            }
        }
        findings
    }

    /// Evaluate certificate-scope lints as of the certificate's issuance time.
    ///
    /// Convenience wrapper for **audit mode**: extracts `notBefore` from the cert
    /// and passes it as `now_unix` to `run_cert`. This answers: "was this cert
    /// compliant when it was issued?"
    ///
    /// For operational mode ("is it compliant under current rules?"), call `run_cert`
    /// directly with the current time.
    ///
    /// See `run_cert` for full documentation on evaluation modes.
    #[must_use]
    pub fn run_cert_at_issuance(
        &self,
        cert: &Certificate,
        kind: SubjectKind,
        cert_index: usize,
    ) -> Vec<Finding> {
        let issuance_unix = cert
            .tbs_certificate()
            .validity()
            .not_before
            .to_unix_duration()
            .as_secs();
        self.run_cert(cert, kind, cert_index, issuance_unix)
    }

    /// Evaluate all certificate-scope lints against every certificate in `chain`.
    ///
    /// `kinds` maps chain index to [`SubjectKind`] and MUST have the
    /// same length as `chain`. Each `kinds[i]` is the classification
    /// for `chain[i]`.
    ///
    /// Returns a flat `Vec<Finding>` with `cert_index` set for each.
    ///
    /// # Panics
    ///
    /// Panics if `kinds.len() != chain.len()`. Earlier versions
    /// silently defaulted missing entries to
    /// [`SubjectKind::IntermediateCa`], which produced a class of audit
    /// hazards: a leaf-only lint silently returned `NotApplicable` on
    /// what was actually a leaf cert, and the compliance report
    /// looked clean until manual inspection found the misclassification.
    /// The PKIX-7f92.9 review concluded that a truncated kinds slice is
    /// almost certainly a caller bug, never a deliberate API use; the
    /// runner now fails loudly instead.
    ///
    /// # Determining the `AnchorIssued` position
    ///
    /// The `AnchorIssued` certificate is the one directly signed by the trust anchor —
    /// typically the last certificate in the chain before the anchor itself (i.e., the
    /// highest-index intermediate, `chain[chain.len() - 1]`).
    ///
    /// Callers are responsible for identifying this position and passing
    /// [`SubjectKind::AnchorIssued`] in `kinds`. The runner has no access to trust
    /// anchor information and cannot determine this automatically.
    ///
    /// To identify it: the anchor-issued cert is the one whose issuer DN matches a
    /// trust anchor's subject. Check via `pkix_path::names_match(cert.tbs_certificate().issuer(),
    /// anchor.subject)` for each anchor in your trust store.
    ///
    /// # Fatal behavior across certificates
    ///
    /// Note: [`LintResult::Fatal`] stops lint evaluation for the *current certificate
    /// only*. Subsequent certificates in the chain continue to be evaluated.
    #[must_use]
    pub fn run_chain(
        &self,
        chain: &[Certificate],
        kinds: &[SubjectKind],
        now_unix: u64,
    ) -> Vec<Finding> {
        assert_eq!(
            kinds.len(),
            chain.len(),
            "LintRunner::run_chain requires kinds.len() == chain.len() \
             (got kinds={}, chain={}); see PKIX-7f92.9. A shorter `kinds` \
             slice is treated as a caller bug — provide an explicit \
             SubjectKind for every certificate.",
            kinds.len(),
            chain.len(),
        );
        // Hash each distinct certificate once rather than once per
        // position. Keyed on the DER re-encoding, which is what the
        // hash is taken over, so two positions share a hash exactly
        // when they are the same certificate. The DER has to be
        // produced to hash at all, so the key costs nothing extra.
        //
        // This bounds the waste within one call. The cross-call case --
        // a batch where the same trust anchor tops every chain -- is not
        // fixed here and should not be: a cache inside the runner would
        // need interior mutability, would grow without bound, and would
        // make `Clone` ambiguous about whether the copy shares it. That
        // belongs in a caller-side seam, which is PKIX-cr8.10's subject
        // for the revocation side and the same shape here.
        let mut seen: std::collections::HashMap<Vec<u8>, Option<[u8; 32]>> =
            std::collections::HashMap::new();
        let mut all = Vec::new();
        for (i, cert) in chain.iter().enumerate() {
            let hash = match der::Encode::to_der(cert) {
                Ok(der) => *seen
                    .entry(der)
                    .or_insert_with_key(|der| Some(sha256_of_der(der))),
                // Matches `cert_sha256_of`: a certificate that will not
                // re-encode gets no provenance hash rather than a
                // misleading one.
                Err(_) => None,
            };
            all.extend(self.run_cert_with_hash(cert, kinds[i], i, now_unix, hash));
        }
        all
    }

    /// Evaluate all path-scope lints against the full validated path.
    ///
    /// `chain` must be the same slice passed to `pkix_path::validate_path`.
    /// `path` is the [`ValidatedPath`] returned by that call.
    ///
    /// # Panics
    ///
    /// If `chain` is not the slice `path` was validated over, as far as
    /// that can be established: `chain.len()` must equal
    /// `path.depth + 1`, and `path.leaf_subject` must name `chain[0]`'s
    /// subject.
    ///
    /// The precondition is a `MUST`, not a preference. Every path-scope
    /// lint indexes `chain` by position and trusts `path` to describe
    /// it, so a mismatched pair does not produce an error — it produces
    /// findings naming the wrong certificates at the wrong indices,
    /// which look plausible and are wrong. A panic at the call that
    /// paired them is the only outcome a caller can act on.
    ///
    /// Neither check proves full correspondence; only a per-certificate
    /// digest would, and [`ValidatedPath`] carries none. Together they
    /// catch a chain of the wrong length — what a refactor separating
    /// the two into different scopes produces — and a different chain of
    /// the same length.
    ///
    /// Evaluation stops early if any lint returns `Fatal`.
    #[must_use]
    pub fn run_path(
        &self,
        chain: &[Certificate],
        path: &ValidatedPath,
        now_unix: u64,
    ) -> Vec<Finding> {
        // The precondition is that `chain` is the slice `path` was
        // validated over. It is not decoration: every path-scope lint
        // indexes `chain` by position and trusts `path` to describe it,
        // so a mismatched pair does not fail — it produces findings that
        // name the wrong certificates, at the wrong indices, and look
        // entirely plausible. That is the worst failure mode available,
        // so it is checked rather than documented.
        //
        // Two checks, because the cheap one alone is weak. `depth`
        // counts every certificate but the anchor, so a correct pair
        // satisfies `chain.len() == depth + 1`; that catches a chain of
        // the wrong length, which is what a refactor that separates the
        // two into different scopes produces. `leaf_subject` then
        // catches a *different* chain of the same length, which length
        // alone cannot.
        //
        // Neither proves full correspondence — only a per-certificate
        // digest would, and `ValidatedPath` does not carry one. These
        // two turn the most likely silent-wrong-answer bugs into a
        // panic at the call that made the mistake.
        assert_eq!(
            chain.len(),
            path.depth + 1,
            "LintRunner::run_path requires `chain` to be the slice `path` was \
             validated over: a ValidatedPath of depth {} describes {} \
             certificates, but `chain` holds {}. Path-scope lints index \
             `chain` by position, so a mismatched pair yields findings about \
             the wrong certificates rather than an error.",
            path.depth,
            path.depth + 1,
            chain.len(),
        );
        if let Some(leaf) = chain.first() {
            assert!(
                pkix_path::names_match(leaf.tbs_certificate().subject(), &path.leaf_subject),
                "LintRunner::run_path requires `chain` to be the slice `path` was \
                 validated over: `path.leaf_subject` does not name chain[0]'s \
                 subject. The two are the same length, so this is a different \
                 chain rather than a truncated one."
            );
        }

        let mut findings = Vec::new();
        for lint in &self.lints {
            if lint.scope() != Scope::Path {
                continue;
            }
            let result = lint.check_path(chain, path, now_unix);
            let is_fatal = result.is_fatal();
            findings.push(Finding {
                lint_id: Cow::Borrowed(lint.id()),
                citation: Cow::Borrowed(lint.citation()),
                rule_bundle_version: self.bundle_version.clone(),
                result,
                cert_index: None,
                evaluated_at_unix: now_unix,
                // Path-scope findings have no single triggering cert. The
                // chain as a whole is the subject; downstream consumers
                // typically pair this finding with the path's
                // `chain_certs_sha256` summary rather than a single hash.
                cert_sha256: None,
            });
            if is_fatal {
                break;
            }
        }
        findings
    }

    /// Evaluate all CRL-scope lints against one CRL.
    ///
    /// `crl` is a decoded `CertificateList` (RFC 5280 §5.1). Lints whose
    /// `scope()` is not [`Scope::Crl`] are skipped entirely, with no
    /// finding recorded, exactly as [`run_path`][Self::run_path] skips
    /// non-path lints.
    ///
    /// Evaluation stops early if any lint returns `Fatal`.
    ///
    /// # This answers a different question from `pkix-revocation`
    ///
    /// `pkix-revocation` decides whether a CRL can be *used*: it checks
    /// the part of RFC 5280 §5 that §6.3.3 needs in order to reach a
    /// revocation verdict, and refuses a CRL it cannot draw a conclusion
    /// from. This reports the rest of §5 — what a conforming CRL issuer
    /// must emit — and reports it advisorily, like every lint here.
    ///
    /// So a CRL can pass `pkix-revocation` and still collect findings
    /// here, which is the normal case for an issuer-profile violation that
    /// does not obstruct a verdict.
    ///
    /// # Findings carry no certificate provenance
    ///
    /// `cert_index` and `cert_sha256` are `None`. The subject is a CRL,
    /// not a certificate, and stamping a certificate hash on a CRL finding
    /// would make an evidence pack point at the wrong object. `run_path`
    /// leaves both `None` for the same reason.
    #[must_use]
    pub fn run_crl(&self, crl: &x509_cert::crl::CertificateList, now_unix: u64) -> Vec<Finding> {
        let mut findings = Vec::new();
        for lint in &self.lints {
            if lint.scope() != Scope::Crl {
                continue;
            }
            let result = lint.check_crl(crl, now_unix);
            let is_fatal = result.is_fatal();
            findings.push(Finding {
                lint_id: Cow::Borrowed(lint.id()),
                citation: Cow::Borrowed(lint.citation()),
                rule_bundle_version: self.bundle_version.clone(),
                result,
                cert_index: None,
                evaluated_at_unix: now_unix,
                cert_sha256: None,
            });
            if is_fatal {
                break;
            }
        }
        findings
    }
}

// ---------------------------------------------------------------------------
// LintProfile trait
// ---------------------------------------------------------------------------

/// A [`Profile`] that also bundles a set of lints.
///
/// This is the integration point between profile policy and the lint engine.
/// Implement `LintProfile` on a type that already implements [`Profile`] to
/// associate a set of lints with the profile.
///
/// # Why not on `Profile` directly?
///
/// Adding `lints()` to [`pkix_path::Profile`] would create a mandatory dep on
/// `pkix-lint` from `pkix-path`. That would violate `pkix-path`'s `no_std`
/// boundary and force the lint engine into every profile consumer.
/// `LintProfile` is a separate trait in `pkix-lint` that callers opt into.
pub trait LintProfile: Profile {
    /// Return the lints that this profile enforces.
    ///
    /// # Owned, not borrowed
    ///
    /// This used to return `&[Box<dyn Lint>]`, which needed storage
    /// outliving `&self` — so every implementor backed it with a
    /// `OnceLock<Vec<Box<dyn Lint>>>` static. Nine of those existed
    /// across `pkix-profiles` and `pkix-profiles-cabf`, six of them
    /// holding an empty `Vec` for lint modules that do not exist yet,
    /// and they were the reason those crates needed `std` at all.
    ///
    /// Nothing was gained by the borrow. Every caller of this method
    /// immediately cloned the slice — including [`Self::lint_runner`],
    /// which is the path callers actually use — so the allocation was
    /// already being paid, with the global kept alongside it.
    ///
    /// An implementor now builds the `Vec` per call, which is what the
    /// `lint_runner` contract already told callers to expect: assume it
    /// allocates, call it once, keep the runner.
    fn lints(&self) -> Vec<Box<dyn Lint>>;

    /// Convenience: produce a [`LintRunner`] from this profile's lints.
    ///
    /// # Contract
    ///
    /// **A caller must assume this allocates.** The signature returns an
    /// owned [`LintRunner`], so even an implementor that holds one
    /// internally has to clone it — `LintRunner` is [`Clone`], but
    /// cloning it clones every `Box<dyn Lint>` through the
    /// [`LintClone`] supertrait, so "cached" does not mean free.
    ///
    /// Telling the caller to read each implementor's documentation, as
    /// this used to, is not a contract: a caller writing generic code
    /// over `&dyn LintProfile` has no implementor to read. So the
    /// trait-level guarantee is the weaker and portable one — call it
    /// once and keep the runner.
    ///
    /// # What this costs in `check_shape`
    ///
    /// [`check_shape`] calls this on every invocation, by construction:
    /// it takes `&dyn LintProfile` and owns nothing between calls. For a
    /// single certificate that is the intended trade — one allocation
    /// against the convenience of not managing a runner. For a cert
    /// intake loop it is the wrong function: build the runner once and
    /// call [`LintRunner::run_cert`] per certificate.
    ///
    /// # For implementors
    ///
    /// Returning `LintRunner::new(self.lints())` is the obvious
    /// implementation and it builds every lint. If that matters, hold a
    /// prebuilt runner and clone *that* instead: same cost per call, but
    /// the duplicate-id check and any parameter configuration happen
    /// once rather than per call.
    #[must_use]
    fn lint_runner(&self) -> LintRunner;
}

// ---------------------------------------------------------------------------
// check_shape — single-cert convenience over the lint engine
// ---------------------------------------------------------------------------

/// Run the certificate-scope lints of `profile` against `cert` and report
/// pass/fail without walking a chain or verifying signatures.
///
/// This is a fast single-cert convenience over the lint engine. It sits
/// between [`pkix_path::validate_path`] (the path-validation gate) and
/// [`crate::oscal::emit::assessment_results`] (compliance assertion).
///
/// # Layered semantics
///
/// | Layer | Use case | Cost |
/// |-------|----------|------|
/// | `check_shape` (this fn) | Single cert, structural sanity. \"Is this a sanely-shaped X cert?\" | O(number of lints), microseconds |
/// | [`pkix_path::validate_path`] | Full chain, RFC 5280 §6 path validation including signature checks | O(chain length × verifier cost), milliseconds |
/// | [`crate::oscal::emit::assessment_results`] | OSCAL Assessment Results JSON for compliance audit | Per-finding serialisation cost |
///
/// # Contract
///
/// * Returns `Ok(findings)` when no [`LintResult::Error`] or
///   [`LintResult::Fatal`] finding is produced.
/// * Returns `Err(findings)` otherwise.
///
/// **Both arms carry the complete `Vec<Finding>`** from
/// [`LintRunner::run_cert`], including [`LintResult::Warn`],
/// [`LintResult::Pass`] and [`LintResult::NotApplicable`] entries. The
/// `Result` answers one question — did anything fail — and the evidence
/// is the same either way.
///
/// This used to return `Ok(())`, throwing the findings away on the
/// passing path. Three things were wrong with that. A caller wanting to
/// log `Warn` findings for compliance had to call `run_cert` as well,
/// evaluating every lint twice. A caller could not tell "47 lints ran
/// and 47 passed" from "47 ran and 47 were `NotApplicable` because this
/// is not a TLS leaf" — both were `Ok(())`. And the documented
/// workaround was to bypass this function entirely, which is a sign the
/// function was not earning its place.
///
/// So the caller filters, which they were going to do anyway:
///
/// ```ignore
/// let findings = check_shape(cert, kind, now, profile)?;
/// for w in findings.iter().filter(|f| matches!(f.result, LintResult::Warn(_))) {
///     log::warn!("{}: {}", w.lint_id, w.citation);
/// }
/// ```
///
/// # Parameters
///
/// * `cert` — the parsed certificate under scrutiny.
/// * `kind` — the certificate's role ([`SubjectKind::Leaf`] for an end-entity
///   shape check; [`SubjectKind::IntermediateCa`] for an intermediate). Lints
///   whose [`Lint::applies_to`] does not match record
///   [`LintResult::NotApplicable`] (not a failure).
/// * `now_unix` — evaluation time, seconds since the Unix epoch. Lints with
///   effective dates (e.g., phased validity caps) use this; pass the
///   current time for operational-mode evaluation, or the cert's
///   `not_before` for audit-mode evaluation.
/// * `profile` — any [`LintProfile`] implementor.
///
/// # I/O and side effects
///
/// None. No chain walk, no signature verification, no file or network access.
/// Allocates one [`LintRunner`] and one `Vec<Finding>`.
#[must_use = "the returned Result reports whether the cert passed all Error/Fatal lints"]
pub fn check_shape(
    cert: &Certificate,
    kind: SubjectKind,
    now_unix: u64,
    profile: &dyn LintProfile,
) -> Result<Vec<Finding>, Vec<Finding>> {
    let runner = profile.lint_runner();
    let findings = runner.run_cert(cert, kind, 0, now_unix);
    let failed = findings
        .iter()
        .any(|f| matches!(f.result, LintResult::Error(_) | LintResult::Fatal(_)));
    if failed { Err(findings) } else { Ok(findings) }
}

// ---------------------------------------------------------------------------
// Send + Sync compile-time assertions (AGENTS.md non-negotiable #6, PKIX-2l0v.2)
// ---------------------------------------------------------------------------

// Every public type a caller holds — results, errors, config carriers,
// runners, stores — is asserted Send+Sync at compile time. AGENTS.md
// non-negotiable #6 requires these types to admit cross-thread caching
// and batch evaluation. The const block fails the workspace build
// immediately if someone adds Rc<T>, RefCell<T>, or any non-Sync field
// to a covered type.
const _: fn() = || {
    fn _assert_send_sync<T: Send + Sync>() {}

    // Lint-engine surface
    _assert_send_sync::<Finding>();
    _assert_send_sync::<LintRunner>();
    _assert_send_sync::<LintResult>();
    _assert_send_sync::<LintParameter>();
    _assert_send_sync::<ParameterError>();

    // Deviation surface
    _assert_send_sync::<crate::deviation::Deviation>();
    _assert_send_sync::<crate::deviation::DeviationScope>();
    _assert_send_sync::<crate::deviation::DeviationStore>();
    _assert_send_sync::<crate::deviation::DeviationAddError>();
    _assert_send_sync::<crate::deviation::DeviationRunResult>();
    _assert_send_sync::<crate::deviation::DeviationRunner>();
    _assert_send_sync::<crate::deviation::ScopePropValue>();

    // Report surface
    _assert_send_sync::<crate::deviation::DeviatedFinding>();
    _assert_send_sync::<crate::report::EvaluationReport>();

    // OSCAL surface (oscal feature only — types are #[cfg]-gated).
    #[cfg(feature = "oscal")]
    _assert_send_sync::<crate::oscal::parse::ParseError>();
    #[cfg(feature = "oscal")]
    _assert_send_sync::<crate::oscal::profile::ResolvedProfile>();
    #[cfg(feature = "oscal")]
    _assert_send_sync::<crate::oscal::emit::AssessmentResultsOptions>();
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // SubjectKind::matches tests
    //
    // Oracle: the filter/subject matching rules in the SubjectKind doc comment.
    // -----------------------------------------------------------------------

    #[test]
    fn subject_kind_any_matches_all() {
        for &kind in &[
            SubjectKind::Leaf,
            SubjectKind::IntermediateCa,
            SubjectKind::AnchorIssued,
            SubjectKind::Any,
        ] {
            assert!(
                kind.matches(SubjectKind::Any),
                "{kind:?} must match filter Any"
            );
        }
    }

    #[test]
    fn subject_kind_exact_matches_self() {
        assert!(SubjectKind::Leaf.matches(SubjectKind::Leaf));
        assert!(SubjectKind::IntermediateCa.matches(SubjectKind::IntermediateCa));
        assert!(SubjectKind::AnchorIssued.matches(SubjectKind::AnchorIssued));
    }

    #[test]
    fn subject_kind_intermediate_filter_includes_anchor_issued() {
        // AnchorIssued is a sub-kind of IntermediateCa — an anchor-issued cert
        // is still a CA cert and should be checked by IntermediateCa lints.
        assert!(SubjectKind::AnchorIssued.matches(SubjectKind::IntermediateCa));
    }

    #[test]
    fn subject_kind_leaf_does_not_match_intermediate() {
        assert!(!SubjectKind::Leaf.matches(SubjectKind::IntermediateCa));
        assert!(!SubjectKind::Leaf.matches(SubjectKind::AnchorIssued));
    }

    #[test]
    fn subject_kind_intermediate_does_not_match_leaf() {
        assert!(!SubjectKind::IntermediateCa.matches(SubjectKind::Leaf));
    }

    // -----------------------------------------------------------------------
    // truncate_for_detail tests (PKIX-7f92.52)
    // -----------------------------------------------------------------------

    #[test]
    fn truncate_for_detail_passes_short_strings_through() {
        let s = "small string";
        let out = super::truncate_for_detail(s);
        assert_eq!(out, "small string");
        // Borrowed Cow — no allocation for the common case.
        assert!(matches!(out, Cow::Borrowed(_)));
    }

    #[test]
    fn truncate_for_detail_passes_exact_cap_unchanged() {
        let s: String = "a".repeat(super::DETAIL_MAX_BYTES);
        let out = super::truncate_for_detail(&s);
        assert_eq!(out.len(), super::DETAIL_MAX_BYTES);
        assert!(matches!(out, Cow::Borrowed(_)));
    }

    #[test]
    fn truncate_for_detail_truncates_over_cap() {
        let s: String = "a".repeat(super::DETAIL_MAX_BYTES + 100);
        let out = super::truncate_for_detail(&s);
        // Result starts with the prefix, then carries the marker with
        // the full original size.
        assert!(out.starts_with(&"a".repeat(super::DETAIL_MAX_BYTES)));
        assert!(out.contains("... (truncated, "));
        assert!(out.contains(&format!("{} bytes total)", s.len())));
        assert!(matches!(out, Cow::Owned(_)));
    }

    /// Worst-case attacker input: a 100MB string. Must not produce
    /// a 100MB output; the result is bounded by
    /// `DETAIL_MAX_BYTES + len(marker + digits)`.
    #[test]
    fn truncate_for_detail_bounds_worst_case_attacker_input() {
        let mb_100: String = "X".repeat(100 * 1024 * 1024);
        let out = super::truncate_for_detail(&mb_100);
        // Bounded: prefix (256) + suffix marker (~50 chars).
        assert!(
            out.len() < super::DETAIL_MAX_BYTES + 100,
            "truncated output must be bounded near the cap; got len={}",
            out.len()
        );
        assert!(out.contains("(truncated"));
    }

    /// Truncation must cut on a UTF-8 char boundary; otherwise the
    /// returned Cow could contain invalid UTF-8.
    #[test]
    fn truncate_for_detail_respects_utf8_char_boundaries() {
        // 'ü' (U+00FC) is 2 bytes in UTF-8. Build a string where the
        // 256th byte sits inside a multi-byte sequence.
        // Start with 255 ASCII bytes, then 'ü' (2 bytes) so position 256
        // is inside 'ü', then 100 more 'ü'.
        let mut s = String::with_capacity(super::DETAIL_MAX_BYTES * 2);
        s.push_str(&"a".repeat(super::DETAIL_MAX_BYTES - 1));
        s.push('ü'); // 2 bytes at indices DETAIL_MAX_BYTES-1 and DETAIL_MAX_BYTES
        for _ in 0..100 {
            s.push('ü');
        }
        let out = super::truncate_for_detail(&s);
        // The fact that this didn't panic during construction proves
        // the function respects char boundaries.
        assert!(out.len() < s.len(), "must have truncated");
        // The truncated prefix must itself be valid UTF-8 (Cow<str> guarantees this,
        // but assert the leading content is what we expect).
        assert!(out.starts_with(&"a".repeat(super::DETAIL_MAX_BYTES - 1)));
    }

    /// The cut lands on the **largest** char boundary at or below the
    /// cap, never the next one above it.
    ///
    /// `truncate_for_detail_respects_utf8_char_boundaries` above pins
    /// that the output is valid UTF-8 and starts with the ASCII run,
    /// which both the correct cut (255) and a cut at the boundary above
    /// the cap (257, taking the whole `ü`) satisfy — so it could not
    /// tell a backwards search from a forwards one. The direction
    /// matters: searching upward returns a prefix longer than
    /// `DETAIL_MAX_BYTES`, and the point of the cap is that the detail
    /// string carries a bounded amount of attacker-chosen input
    /// (PKIX-7f92.52).
    ///
    /// Oracle: hand-computed. 255 `a` occupy indices 0..=254; the 101
    /// `ü` are 2 bytes each and occupy 255..=456, so index 256 sits
    /// inside the first one and 255 is the boundary below it. Total
    /// length is 255 + 202 = 457 bytes.
    #[test]
    fn truncate_for_detail_cuts_at_the_boundary_below_the_cap() {
        let mut s = String::new();
        s.push_str(&"a".repeat(255));
        for _ in 0..101 {
            s.push('ü');
        }
        assert_eq!(s.len(), 457, "test oracle: input is 457 bytes");
        assert!(
            !s.is_char_boundary(256),
            "test oracle: the cap falls inside a multi-byte char"
        );

        let out = super::truncate_for_detail(&s);
        assert_eq!(
            out,
            format!("{}... (truncated, 457 bytes total)", "a".repeat(255)),
            "the prefix must stop at byte 255, not take the ü that straddles the cap"
        );
    }

    // -----------------------------------------------------------------------
    // Severity rank stability tests
    //
    // Oracle: the rustdoc on `Severity::rank` pins the documented
    // per-variant u8 values (Info=10, Notice=20, Warn=30, Error=40,
    // Fatal=50). These ranks are part of the public API contract — a
    // caller that wrote `finding.severity.rank() >= 30` is encoding
    // "Warn or above" by rank value. Changing any rank would silently
    // break such callers.
    //
    // PKIX-7f92.24 dropped `derive(PartialOrd, Ord)` to avoid the
    // source-position-coupled comparison trap; this test now locks
    // the explicit rank values instead of the deprecated `<`-based
    // ordering check.
    // -----------------------------------------------------------------------

    #[test]
    fn severity_rank_values_are_pinned() {
        assert_eq!(Severity::Info.rank(), 10);
        assert_eq!(Severity::Notice.rank(), 20);
        assert_eq!(Severity::Warn.rank(), 30);
        assert_eq!(Severity::Error.rank(), 40);
        assert_eq!(Severity::Fatal.rank(), 50);
    }

    #[test]
    fn severity_rank_ordering_is_info_notice_warn_error_fatal() {
        // Rank-based ordering must align with the documented semantic
        // hierarchy. This protects against accidental rank renumbering
        // that would invert the conceptual relation.
        assert!(Severity::Info.rank() < Severity::Notice.rank());
        assert!(Severity::Notice.rank() < Severity::Warn.rank());
        assert!(Severity::Warn.rank() < Severity::Error.rank());
        assert!(Severity::Error.rank() < Severity::Fatal.rank());
    }

    // -----------------------------------------------------------------------
    // LintResult helper method tests
    //
    // Oracle: the LintResult variant semantics in the doc comments.
    // -----------------------------------------------------------------------

    #[test]
    fn lint_result_pass_is_pass() {
        assert!(LintResult::Pass.is_pass());
        assert!(!LintResult::Pass.is_finding());
        assert!(!LintResult::Pass.is_fatal());
        assert_eq!(LintResult::Pass.detail(), None);
    }

    #[test]
    fn lint_result_not_applicable_is_not_pass_not_finding() {
        assert!(!LintResult::NotApplicable.is_pass());
        assert!(!LintResult::NotApplicable.is_finding());
        assert_eq!(LintResult::NotApplicable.detail(), None);
    }

    #[test]
    fn lint_result_warn_is_finding() {
        let r = LintResult::warn("test warning");
        assert!(!r.is_pass());
        assert!(r.is_finding());
        assert!(!r.is_fatal());
        assert_eq!(r.detail(), Some("test warning"));
    }

    #[test]
    fn lint_result_error_is_finding() {
        let r = LintResult::error("test error");
        assert!(!r.is_pass());
        assert!(r.is_finding());
        assert!(!r.is_fatal());
        assert_eq!(r.detail(), Some("test error"));
    }

    #[test]
    fn lint_result_fatal_is_fatal_and_finding() {
        let r = LintResult::fatal("fatal error");
        assert!(!r.is_pass());
        assert!(r.is_finding());
        assert!(r.is_fatal());
        assert_eq!(r.detail(), Some("fatal error"));
    }

    // -----------------------------------------------------------------------
    // Display rendering
    //
    // Oracle: the strings written by each `Display` impl, as its own
    // rustdoc and the enum variant docs give them. These renderings are
    // what an operator reads in a CLI report and what a log line carries,
    // so a `Display` that silently writes nothing is a blank column in an
    // audit trail rather than a visible failure — which is exactly how a
    // whole-body mutation of these impls went unnoticed: every variant
    // was constructed and inspected by field, never formatted.
    // -----------------------------------------------------------------------

    /// Each [`Severity`] renders as its lowercase label.
    #[test]
    fn severity_display_renders_lowercase_label() {
        assert_eq!(Severity::Info.to_string(), "info");
        assert_eq!(Severity::Notice.to_string(), "notice");
        assert_eq!(Severity::Warn.to_string(), "warn");
        assert_eq!(Severity::Error.to_string(), "error");
        assert_eq!(Severity::Fatal.to_string(), "fatal");
    }

    /// [`LintResult`] renders the variant name, and for the three
    /// detail-carrying variants appends `": "` and the detail.
    #[test]
    fn lint_result_display_renders_variant_and_detail() {
        assert_eq!(LintResult::Pass.to_string(), "Pass");
        assert_eq!(LintResult::NotApplicable.to_string(), "NotApplicable");
        assert_eq!(LintResult::warn("advisory").to_string(), "Warn: advisory");
        assert_eq!(LintResult::error("broken").to_string(), "Error: broken");
        assert_eq!(LintResult::fatal("stop").to_string(), "Fatal: stop");
    }

    /// [`Finding`] renders as `lint_id [severity]: detail`, and omits the
    /// `": detail"` tail for the two results that carry none.
    ///
    /// The severity label here is the one derived from the *result*, not
    /// from the lint's declared [`Lint::severity`]: a lint declared
    /// `Error` that returns `Warn` renders `[warn]`.
    #[test]
    fn finding_display_renders_id_severity_and_detail() {
        let base = Finding {
            lint_id: Cow::Borrowed("rfc5280.cert.ku.keycertsign_ca_only"),
            citation: Cow::Borrowed("RFC 5280 §4.2.1.9"),
            rule_bundle_version: Cow::Borrowed(""),
            result: LintResult::Pass,
            cert_index: Some(0),
            evaluated_at_unix: 0,
            cert_sha256: None,
        };
        let with = |result| Finding {
            result,
            ..base.clone()
        };

        assert_eq!(
            with(LintResult::Pass).to_string(),
            "rfc5280.cert.ku.keycertsign_ca_only [pass]"
        );
        assert_eq!(
            with(LintResult::NotApplicable).to_string(),
            "rfc5280.cert.ku.keycertsign_ca_only [n/a]"
        );
        assert_eq!(
            with(LintResult::warn("advisory")).to_string(),
            "rfc5280.cert.ku.keycertsign_ca_only [warn]: advisory"
        );
        assert_eq!(
            with(LintResult::error("keyCertSign without cA")).to_string(),
            "rfc5280.cert.ku.keycertsign_ca_only [error]: keyCertSign without cA"
        );
        assert_eq!(
            with(LintResult::fatal("unparseable")).to_string(),
            "rfc5280.cert.ku.keycertsign_ca_only [fatal]: unparseable"
        );
    }

    /// [`ParameterError`] names the offending parameter id in both
    /// variants, and the rejection reason in `InvalidValue`.
    ///
    /// The id is the part an operator acts on: it is what they wrote in
    /// an OSCAL Profile `set-parameters` directive.
    #[test]
    fn parameter_error_display_names_the_parameter() {
        assert_eq!(
            ParameterError::UnknownParameter("max-octets".to_owned()).to_string(),
            "unknown lint parameter 'max-octets'"
        );
        assert_eq!(
            ParameterError::InvalidValue {
                id: "max-octets".to_owned(),
                reason: "expected non-negative integer, got 'twenty'".to_owned(),
            }
            .to_string(),
            "invalid value for lint parameter 'max-octets': \
             expected non-negative integer, got 'twenty'"
        );
    }

    // -----------------------------------------------------------------------
    // Lint trait default method bodies
    //
    // Oracle: the `Default:` line in each method's rustdoc on the `Lint`
    // trait. Every shipped lint overrides most of these, so the defaults
    // are reached only by a third-party impl that declines to — the case
    // no in-crate test exercised until now.
    // -----------------------------------------------------------------------

    /// A `Lint` that implements only the five required methods, so every
    /// optional method resolves to its trait default.
    #[derive(Clone)]
    struct MinimalLint;

    impl Lint for MinimalLint {
        fn id(&self) -> &'static str {
            "test.minimal"
        }
        fn citation(&self) -> &'static str {
            "none"
        }
        fn severity(&self) -> Severity {
            Severity::Info
        }
        fn scope(&self) -> Scope {
            Scope::Certificate
        }
        fn applies_to(&self) -> SubjectKind {
            SubjectKind::Any
        }
    }

    /// `title` defaults to the lint id, so a catalog built from lints
    /// that never set a title still names each control.
    #[test]
    fn lint_title_defaults_to_the_id() {
        assert_eq!(MinimalLint.title(), "test.minimal");
        assert_eq!(MinimalLint.title(), MinimalLint.id());
    }

    /// `description` defaults to `None`, not to an empty string.
    ///
    /// The distinction changes the OSCAL output: `None` omits the
    /// `parts[name=statement]` block entirely, while `Some("")` would
    /// emit a statement part with empty prose — a shape that reads to a
    /// downstream consumer as "this control has a statement and it says
    /// nothing."
    #[test]
    fn lint_description_defaults_to_none() {
        assert_eq!(MinimalLint.description(), None);
    }

    /// `parameters` defaults to the empty slice, so a lint with no knobs
    /// contributes no `control.params[*]` entries to an OSCAL catalog.
    #[test]
    fn lint_parameters_default_is_empty() {
        assert!(MinimalLint.parameters().is_empty());
    }

    /// `set_parameter` defaults to rejecting every id as unknown.
    ///
    /// A lint with no parameters must not silently accept an override:
    /// the operator wrote a `set-parameters` directive expecting it to
    /// change behaviour, and swallowing it would report compliance under
    /// settings that were never applied.
    #[test]
    fn lint_set_parameter_defaults_to_unknown_parameter() {
        let mut lint = MinimalLint;
        assert_eq!(
            lint.set_parameter("max-octets", "20"),
            Err(ParameterError::UnknownParameter("max-octets".to_owned()))
        );
    }

    // -----------------------------------------------------------------------
    // LintRunner tests using a trivial in-test Lint implementation
    //
    // Oracle: the runner contract defined in LintRunner doc comments.
    // The test lints are independent oracles — they do not call other lints or
    // validate against the code under test.
    // -----------------------------------------------------------------------

    /// A lint that always passes, used to verify the runner records Pass findings.
    #[derive(Clone)]
    struct AlwaysPass;
    impl Lint for AlwaysPass {
        fn id(&self) -> &'static str {
            "test.always_pass"
        }
        fn citation(&self) -> &'static str {
            "test"
        }
        fn severity(&self) -> Severity {
            Severity::Info
        }
        fn scope(&self) -> Scope {
            Scope::Certificate
        }
        fn applies_to(&self) -> SubjectKind {
            SubjectKind::Any
        }
        fn check_cert(&self, _cert: &Certificate, _kind: SubjectKind, _now: u64) -> LintResult {
            LintResult::Pass
        }
    }

    /// A lint that always warns, used to verify runner records Warn findings.
    #[derive(Clone)]
    struct AlwaysWarn;
    impl Lint for AlwaysWarn {
        fn id(&self) -> &'static str {
            "test.always_warn"
        }
        fn citation(&self) -> &'static str {
            "test"
        }
        fn severity(&self) -> Severity {
            Severity::Warn
        }
        fn scope(&self) -> Scope {
            Scope::Certificate
        }
        fn applies_to(&self) -> SubjectKind {
            SubjectKind::Any
        }
        fn check_cert(&self, _cert: &Certificate, _kind: SubjectKind, _now: u64) -> LintResult {
            LintResult::warn("always warns")
        }
    }

    /// A lint that always returns Fatal, used to test early-exit behavior.
    #[derive(Clone)]
    struct AlwaysFatal;
    impl Lint for AlwaysFatal {
        fn id(&self) -> &'static str {
            "test.always_fatal"
        }
        fn citation(&self) -> &'static str {
            "test"
        }
        fn severity(&self) -> Severity {
            Severity::Fatal
        }
        fn scope(&self) -> Scope {
            Scope::Certificate
        }
        fn applies_to(&self) -> SubjectKind {
            SubjectKind::Any
        }
        fn check_cert(&self, _cert: &Certificate, _kind: SubjectKind, _now: u64) -> LintResult {
            LintResult::fatal("always fatal")
        }
    }

    /// A lint scoped to leaves only, used to verify kind filtering.
    #[derive(Clone)]
    struct LeafOnlyLint;
    impl Lint for LeafOnlyLint {
        fn id(&self) -> &'static str {
            "test.leaf_only"
        }
        fn citation(&self) -> &'static str {
            "test"
        }
        fn severity(&self) -> Severity {
            Severity::Warn
        }
        fn scope(&self) -> Scope {
            Scope::Certificate
        }
        fn applies_to(&self) -> SubjectKind {
            SubjectKind::Leaf
        }
        fn check_cert(&self, _cert: &Certificate, _kind: SubjectKind, _now: u64) -> LintResult {
            LintResult::warn("leaf lint fires")
        }
    }

    /// A path-scope lint, used to verify `run_path`.
    #[derive(Clone)]
    struct PathDepthLint;
    impl Lint for PathDepthLint {
        fn id(&self) -> &'static str {
            "test.path_depth"
        }
        fn citation(&self) -> &'static str {
            "test"
        }
        fn severity(&self) -> Severity {
            Severity::Warn
        }
        fn scope(&self) -> Scope {
            Scope::Path
        }
        fn applies_to(&self) -> SubjectKind {
            SubjectKind::Any
        }
        fn check_path(
            &self,
            _chain: &[Certificate],
            path: &ValidatedPath,
            _now: u64,
        ) -> LintResult {
            if path.depth > 5 {
                LintResult::warn("chain depth exceeds 5")
            } else {
                LintResult::Pass
            }
        }
    }

    // We need a minimal Certificate to call run_cert. Load from a real fixture.
    fn load_fixture_cert() -> Certificate {
        use der::Decode as _;
        Certificate::from_der(include_bytes!(
            "../../pkix-path/tests/fixtures/policy-checks/webpki-self-signed-365d.der"
        ))
        .expect("fixture is valid DER")
    }

    #[test]
    fn runner_records_pass_finding() {
        let cert = load_fixture_cert();
        let runner = LintRunner::new(vec![Box::new(AlwaysPass)]);
        let findings = runner.run_cert(&cert, SubjectKind::Leaf, 0, 0);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].lint_id, "test.always_pass");
        assert_eq!(findings[0].result, LintResult::Pass);
        assert_eq!(findings[0].cert_index, Some(0));
    }

    #[test]
    fn runner_records_warn_finding() {
        let cert = load_fixture_cert();
        let runner = LintRunner::new(vec![Box::new(AlwaysWarn)]);
        let findings = runner.run_cert(&cert, SubjectKind::Leaf, 0, 0);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].lint_id, "test.always_warn");
        assert!(matches!(findings[0].result, LintResult::Warn(_)));
        assert!(findings[0].is_finding());
    }

    #[test]
    fn runner_stops_after_fatal() {
        // Fatal lint followed by another lint — the second must NOT be evaluated.
        let cert = load_fixture_cert();
        let runner = LintRunner::new(vec![
            Box::new(AlwaysFatal),
            Box::new(AlwaysWarn), // must not appear in findings
        ]);
        let findings = runner.run_cert(&cert, SubjectKind::Leaf, 0, 0);
        // Only one finding: the fatal. The warn is never reached.
        assert_eq!(findings.len(), 1, "runner must stop after Fatal");
        assert_eq!(findings[0].lint_id, "test.always_fatal");
        assert!(findings[0].result.is_fatal());
    }

    #[test]
    fn runner_skips_non_applicable_scope_kind() {
        // LeafOnlyLint declares applies_to = Leaf.
        // Running it against IntermediateCa must return NotApplicable, not Warn.
        let cert = load_fixture_cert();
        let runner = LintRunner::new(vec![Box::new(LeafOnlyLint)]);
        let findings = runner.run_cert(&cert, SubjectKind::IntermediateCa, 1, 0);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].result, LintResult::NotApplicable);
    }

    #[test]
    fn runner_applies_leaf_lint_to_leaf() {
        let cert = load_fixture_cert();
        let runner = LintRunner::new(vec![Box::new(LeafOnlyLint)]);
        let findings = runner.run_cert(&cert, SubjectKind::Leaf, 0, 0);
        assert_eq!(findings.len(), 1);
        assert!(matches!(findings[0].result, LintResult::Warn(_)));
    }

    fn validated_path_for_self_signed() -> (Vec<Certificate>, ValidatedPath) {
        use pkix_path::{EcdsaP256Verifier, TrustAnchor, ValidationPolicy};
        let cert = load_fixture_cert();
        let anchor =
            TrustAnchor::from_cert(cert.clone()).expect("fixture CA is a usable trust anchor");
        // 2026-01-01 = pre-SC-081, so 365-day cert passes the 398-day cap.
        let policy = ValidationPolicy::new(1_767_225_600);
        let path = pkix_path::validate_path(
            std::slice::from_ref(&cert),
            &[anchor],
            &policy,
            &EcdsaP256Verifier,
        )
        .expect("fixture cert must validate");
        (vec![cert], path)
    }

    /// A `ValidatedPath` paired with a chain of the wrong length is a
    /// caller bug of the loud kind: path-scope lints index `chain` by
    /// position, so the quiet outcome is findings about the wrong
    /// certificates at the wrong indices.
    #[test]
    #[should_panic(expected = "requires `chain` to be the slice `path` was validated over")]
    fn runner_run_path_panics_on_a_chain_of_the_wrong_length() {
        let (chain, path) = validated_path_for_self_signed();
        let runner = LintRunner::new(vec![Box::new(AlwaysPass)]);
        // The path describes one certificate; hand it two.
        let doubled = vec![chain[0].clone(), chain[0].clone()];
        let _ = runner.run_path(&doubled, &path, 0);
    }

    /// A different chain of the same length, which the length check
    /// alone cannot catch. This is what comparing `leaf_subject` buys.
    #[test]
    #[should_panic(expected = "does not name chain[0]'s")]
    fn runner_run_path_panics_on_a_different_chain_of_the_same_length() {
        let (chain, path) = validated_path_for_self_signed();
        let other = crate::raw_cert::edit_cert(&chain[0], |c| {
            c.tbs_certificate.subject = x509_cert::name::Name::default();
        });
        let runner = LintRunner::new(vec![Box::new(AlwaysPass)]);
        let _ = runner.run_path(&[other], &path, 0);
    }

    /// The matching pair is accepted. Without this the two panics above
    /// would be satisfied by a `run_path` that rejected everything.
    /// `filter_to_ids` works with no features enabled. This test lives
    /// here rather than in `oscal::catalog`'s module — where the other
    /// `filter_to_ids` tests are — precisely because this module is not
    /// gated, so a regression that re-couples the method to `oscal`
    /// fails to compile here.
    #[test]
    fn filter_to_ids_needs_no_oscal_feature() {
        let runner = LintRunner::new(vec![Box::new(AlwaysPass), Box::new(AlwaysWarn)]);
        let kept = runner
            .filter_to_ids(&[AlwaysWarn.id().to_string()])
            .expect("a registered id");
        let ids: Vec<&str> = kept.lints().iter().map(|l| l.id()).collect();
        assert_eq!(ids, [AlwaysWarn.id()], "the unselected lint is dropped");
    }

    /// And its error is the crate's own type, not the OSCAL parser's.
    #[test]
    fn filter_to_ids_reports_an_unknown_id_without_an_oscal_type() {
        let runner = LintRunner::new(vec![Box::new(AlwaysPass)]);
        let err = runner
            .filter_to_ids(&["no.such.lint".to_string()])
            .expect_err("unknown id");
        assert_eq!(err.id, "no.such.lint");
        // The Display is what a CLI prints, so it is worth pinning.
        assert_eq!(
            err.to_string(),
            "no registered lint has id \"no.such.lint\""
        );
    }

    #[test]
    fn runner_run_path_accepts_the_matching_pair() {
        let (chain, path) = validated_path_for_self_signed();
        let runner = LintRunner::new(vec![Box::new(AlwaysPass)]);
        let findings = runner.run_path(&chain, &path, 0);
        // AlwaysPass is a cert-scope lint, so no path findings — the
        // point is that the call returns at all.
        assert!(findings.is_empty());
    }

    /// A `Scope::Crl` lint for the runner tests, so the dispatch is
    /// exercised independently of any real CRL profile rule.
    #[derive(Clone)]
    struct CrlHasEntriesLint;
    impl Lint for CrlHasEntriesLint {
        fn id(&self) -> &'static str {
            "test.crl_has_entries"
        }
        fn citation(&self) -> &'static str {
            "test"
        }
        fn severity(&self) -> Severity {
            Severity::Warn
        }
        fn scope(&self) -> Scope {
            Scope::Crl
        }
        fn applies_to(&self) -> SubjectKind {
            SubjectKind::Any
        }
        fn check_crl(&self, crl: &x509_cert::crl::CertificateList, _now: u64) -> LintResult {
            if crl.tbs_cert_list.revoked_certificates.is_some() {
                LintResult::warn("CRL lists revoked certificates")
            } else {
                LintResult::Pass
            }
        }
    }

    /// An empty `CertificateList`, enough for the runner tests: dispatch
    /// does not depend on the CRL's contents.
    fn empty_crl() -> x509_cert::crl::CertificateList {
        use x509_cert::crl::{CertificateList, TbsCertList};
        let time = x509_cert::time::Time::UtcTime(
            der::asn1::UtcTime::from_unix_duration(core::time::Duration::from_secs(1_760_000_000))
                .expect("representable UTCTime"),
        );
        let alg = spki::AlgorithmIdentifierOwned {
            oid: der::asn1::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
            parameters: None,
        };
        CertificateList {
            tbs_cert_list: TbsCertList {
                version: x509_cert::Version::V2,
                signature: alg.clone(),
                issuer: x509_cert::name::Name::default(),
                this_update: time,
                next_update: Some(time),
                revoked_certificates: None,
                crl_extensions: None,
            },
            signature_algorithm: alg,
            signature: der::asn1::BitString::from_bytes(&[0x00])
                .expect("placeholder signature encodes"),
        }
    }

    #[test]
    fn runner_invokes_crl_lint_in_run_crl() {
        let runner = LintRunner::new(vec![Box::new(CrlHasEntriesLint)]);
        let findings = runner.run_crl(&empty_crl(), 0);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].lint_id, "test.crl_has_entries");
        assert_eq!(findings[0].result, LintResult::Pass);
        assert_eq!(
            findings[0].cert_index, None,
            "a CRL finding has no cert_index"
        );
        assert_eq!(
            findings[0].cert_sha256, None,
            "a CRL finding must not carry a certificate hash"
        );
    }

    /// The three scopes do not leak into each other. Without this, a
    /// `Scope::Crl` lint whose `check_cert` was left defaulted would still
    /// be *recorded* by `run_cert` as a `NotApplicable` finding, which is
    /// noise in a report rather than an answer.
    #[test]
    fn runner_keeps_the_three_scopes_apart() {
        let runner = LintRunner::new(vec![
            Box::new(AlwaysWarn),
            Box::new(PathDepthLint),
            Box::new(CrlHasEntriesLint),
        ]);

        let cert_findings = runner.run_cert(&load_fixture_cert(), SubjectKind::Leaf, 0, 0);
        assert_eq!(
            cert_findings
                .iter()
                .map(|f| &*f.lint_id)
                .collect::<Vec<_>>(),
            vec!["test.always_warn"],
            "run_cert must reach only Certificate-scope lints"
        );

        let (chain, path) = validated_path_for_self_signed();
        let path_findings = runner.run_path(&chain, &path, 0);
        assert_eq!(
            path_findings
                .iter()
                .map(|f| &*f.lint_id)
                .collect::<Vec<_>>(),
            vec!["test.path_depth"],
            "run_path must reach only Path-scope lints"
        );

        let crl_findings = runner.run_crl(&empty_crl(), 0);
        assert_eq!(
            crl_findings.iter().map(|f| &*f.lint_id).collect::<Vec<_>>(),
            vec!["test.crl_has_entries"],
            "run_crl must reach only Crl-scope lints"
        );
    }

    #[test]
    fn runner_skips_cert_lints_in_run_path() {
        // AlwaysWarn is a Certificate-scope lint; run_path must not invoke it.
        let (chain, path) = validated_path_for_self_signed();
        let runner = LintRunner::new(vec![Box::new(AlwaysWarn)]);
        let findings = runner.run_path(&chain, &path, 0);
        assert!(
            findings.is_empty(),
            "run_path must not invoke Certificate-scope lints"
        );
    }

    #[test]
    fn runner_invokes_path_lint_in_run_path() {
        let (chain, path) = validated_path_for_self_signed();
        let runner = LintRunner::new(vec![Box::new(PathDepthLint)]);
        let findings = runner.run_path(&chain, &path, 0);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].lint_id, "test.path_depth");
        // Self-signed chain: depth=0, not > 5 → Pass.
        assert_eq!(findings[0].result, LintResult::Pass);
        assert_eq!(
            findings[0].cert_index, None,
            "path findings have no cert_index"
        );
    }

    #[test]
    fn runner_run_chain_sets_cert_index() {
        let cert = load_fixture_cert();
        let chain = vec![cert.clone(), cert.clone(), cert];
        let kinds = vec![
            SubjectKind::Leaf,
            SubjectKind::IntermediateCa,
            SubjectKind::AnchorIssued,
        ];
        let runner = LintRunner::new(vec![Box::new(AlwaysPass)]);
        let findings = runner.run_chain(&chain, &kinds, 0);
        // One Pass finding per cert.
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].cert_index, Some(0));
        assert_eq!(findings[1].cert_index, Some(1));
        assert_eq!(findings[2].cert_index, Some(2));
    }

    /// Regression test for PKIX-7f92.9: passing a kinds slice shorter
    /// than the chain must panic with a message naming the lengths.
    /// A `Lint` that overrides neither section-id method reports `None`,
    /// and one that overrides `spec_section_id` reports it.
    ///
    /// Replaces a test for the delegation from a deprecated
    /// `rfc_section_id` alias, removed with the alias: the trait had two
    /// methods for one slot, and their defaults could not be symmetric
    /// (one delegated, the other returned `None`, or neither-overridden
    /// recursed forever). One method has no such asymmetry to test.
    #[test]
    fn spec_section_id_defaults_to_none_and_is_reported_when_overridden() {
        #[derive(Clone)]
        struct SilentLint;
        impl Lint for SilentLint {
            fn id(&self) -> &'static str {
                "test.silent"
            }
            fn citation(&self) -> &'static str {
                "RFC 5280 §X.Y"
            }
            fn severity(&self) -> Severity {
                Severity::Warn
            }
            fn scope(&self) -> Scope {
                Scope::Certificate
            }
            fn applies_to(&self) -> SubjectKind {
                SubjectKind::Any
            }
            fn title(&self) -> &str {
                "silent"
            }
        }

        #[derive(Clone)]
        struct SpeakingLint;
        impl Lint for SpeakingLint {
            fn id(&self) -> &'static str {
                "test.speaking"
            }
            fn citation(&self) -> &'static str {
                "RFC 5280 §X.Y"
            }
            fn severity(&self) -> Severity {
                Severity::Warn
            }
            fn scope(&self) -> Scope {
                Scope::Certificate
            }
            fn applies_to(&self) -> SubjectKind {
                SubjectKind::Any
            }
            fn title(&self) -> &str {
                "speaking"
            }
            fn spec_section_id(&self) -> Option<&str> {
                Some("rfc5280-x.y")
            }
        }

        assert_eq!(SilentLint.spec_section_id(), None);
        assert_eq!(SpeakingLint.spec_section_id(), Some("rfc5280-x.y"));
    }

    /// Pre-fix, this silently defaulted missing positions to
    /// IntermediateCa, producing the silent-misclassification audit
    /// hazard the bead flagged.
    #[test]
    #[should_panic(expected = "LintRunner::run_chain requires kinds.len() == chain.len()")]
    fn runner_run_chain_panics_on_kinds_shorter_than_chain() {
        let cert = load_fixture_cert();
        let chain = vec![cert.clone(), cert.clone(), cert];
        let kinds = vec![SubjectKind::Leaf]; // intentionally short
        let runner = LintRunner::new(vec![Box::new(AlwaysPass)]);
        let _ = runner.run_chain(&chain, &kinds, 0);
    }

    #[test]
    #[should_panic(expected = "LintRunner::run_chain requires kinds.len() == chain.len()")]
    fn runner_run_chain_panics_on_kinds_longer_than_chain() {
        let cert = load_fixture_cert();
        let chain = vec![cert.clone()];
        let kinds = vec![SubjectKind::Leaf, SubjectKind::IntermediateCa];
        let runner = LintRunner::new(vec![Box::new(AlwaysPass)]);
        let _ = runner.run_chain(&chain, &kinds, 0);
    }

    #[test]
    fn run_cert_stamps_cert_sha256_on_findings() {
        // Oracle: sha2 is the canonical SHA-256 implementation. Compute the
        // expected hash directly from the cert DER outside the lint engine,
        // then compare against the value stamped on the finding. This
        // avoids the "test the code with itself" anti-pattern.
        use der::Encode as _;
        use sha2::Digest as _;

        let cert = load_fixture_cert();
        let der = cert.to_der().expect("encode fixture cert");
        let expected: [u8; 32] = sha2::Sha256::digest(&der).into();

        let runner = LintRunner::new(vec![Box::new(AlwaysPass)]);
        let findings = runner.run_cert(&cert, SubjectKind::Leaf, 0, 0);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].cert_sha256,
            Some(expected),
            "run_cert must stamp SHA-256(DER) on every finding"
        );
    }

    /// `run_chain` must stamp the same hash `run_cert` would, including
    /// when one certificate occupies two positions — the case the
    /// per-distinct-certificate hashing exists for.
    ///
    /// Oracle: `run_cert`, called directly at each position. The two
    /// paths now compute the hash by different routes (`run_cert` per
    /// call, `run_chain` once per distinct DER) and must not disagree.
    #[test]
    fn run_chain_and_run_cert_stamp_the_same_hash_for_a_repeated_certificate() {
        let cert = load_fixture_cert();
        let runner = LintRunner::new(vec![Box::new(AlwaysPass)]);
        let kinds = [SubjectKind::Leaf, SubjectKind::AnchorIssued];
        let chain = [cert.clone(), cert.clone()];

        let via_chain = runner.run_chain(&chain, &kinds, 0);
        assert_eq!(via_chain.len(), 2, "one finding per position");

        let expected = cert_sha256_of(&cert);
        assert!(expected.is_some(), "the fixture must re-encode");
        for (i, f) in via_chain.iter().enumerate() {
            assert_eq!(f.cert_sha256, expected, "position {i}");
            assert_eq!(f.cert_index, Some(i));
        }

        // And against `run_cert` itself, position by position.
        for (i, kind) in kinds.iter().enumerate() {
            let direct = runner.run_cert(&cert, *kind, i, 0);
            assert_eq!(direct.len(), 1);
            assert_eq!(direct[0].cert_sha256, via_chain[i].cert_sha256);
        }
    }

    /// Two *different* certificates in one chain must not share a hash.
    /// The dedup is keyed on the DER, so this is what proves the key is
    /// the certificate and not the position.
    #[test]
    fn run_chain_gives_distinct_certificates_distinct_hashes() {
        let a = load_fixture_cert();
        let b = crate::raw_cert::edit_cert(&a, |c| {
            c.tbs_certificate.serial_number =
                x509_cert::serial_number::SerialNumber::new(&[0x7f, 0x7e, 0x7d]).expect("serial");
        });
        let runner = LintRunner::new(vec![Box::new(AlwaysPass)]);
        let findings = runner.run_chain(
            &[a, b],
            &[SubjectKind::Leaf, SubjectKind::IntermediateCa],
            0,
        );
        assert_eq!(findings.len(), 2);
        assert!(
            findings[0].cert_sha256 != findings[1].cert_sha256,
            "two different certificates must not share a provenance hash"
        );
        assert!(findings.iter().all(|f| f.cert_sha256.is_some()));
    }

    #[test]
    fn run_chain_stamps_per_cert_sha256_on_each_finding() {
        // Oracle: three findings, three identical cert_sha256 values
        // (the same fixture cert at every position).
        //
        // The assertion is about the observable field, not about how it
        // is produced: `run_chain` now hashes each distinct DER once and
        // reuses it across positions, where it used to re-hash per
        // position. Both must stamp the same value, which is what this
        // pins.
        let cert = load_fixture_cert();
        let chain = vec![cert.clone(), cert.clone(), cert];
        let kinds = vec![
            SubjectKind::Leaf,
            SubjectKind::IntermediateCa,
            SubjectKind::AnchorIssued,
        ];
        let runner = LintRunner::new(vec![Box::new(AlwaysPass)]);
        let findings = runner.run_chain(&chain, &kinds, 0);
        assert_eq!(findings.len(), 3);
        assert!(
            findings[0].cert_sha256.is_some(),
            "leaf finding must carry cert_sha256"
        );
        assert_eq!(
            findings[0].cert_sha256, findings[1].cert_sha256,
            "same cert at index 0 and 1 must produce the same hash"
        );
        assert_eq!(
            findings[1].cert_sha256, findings[2].cert_sha256,
            "same cert at index 1 and 2 must produce the same hash"
        );
    }

    #[test]
    fn run_path_leaves_cert_sha256_none_on_path_findings() {
        // Oracle: path-scoped findings have no single triggering cert; the
        // cert_sha256 field must be None. (Future evidence-pack consumers
        // would pair these findings with a separate per-chain hash list.)
        let (chain, path) = validated_path_for_self_signed();
        let runner = LintRunner::new(vec![Box::new(PathDepthLint)]);
        let findings = runner.run_path(&chain, &path, 0);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].cert_sha256, None,
            "path-scope findings must have cert_sha256 = None"
        );
    }

    #[test]
    #[cfg(feature = "serde")]
    fn finding_cert_sha256_serde_round_trip_some() {
        // Oracle: serializing then deserializing a Finding preserves the
        // hash exactly. Independently constructed hash via sha2.
        use sha2::Digest as _;
        let bytes: [u8; 32] = sha2::Sha256::digest(b"fixture bytes for sha256").into();
        let f = Finding {
            lint_id: Cow::Borrowed("x"),
            citation: Cow::Borrowed("c"),
            rule_bundle_version: Cow::Borrowed(""),
            result: LintResult::Pass,
            cert_index: Some(0),
            evaluated_at_unix: 0,
            cert_sha256: Some(bytes),
        };
        let json = serde_json::to_string(&f).expect("serialize");
        // The on-wire form must be a lowercase hex string of length 64.
        //
        // Built here with `char::from_digit` rather than
        // `crate::hex::encode`, deliberately: the serializer under test
        // calls that function, so using it to build the expectation
        // would make this test pass for any encoder that is
        // self-consistent, lowercase or not. An independent expression
        // of the same rule is the point. This is the one hex
        // construction in the crate that is not `crate::hex`, and the
        // reason it stays.
        let mut expected_hex = String::with_capacity(64);
        for b in &bytes {
            expected_hex.push(char::from_digit(u32::from(b >> 4), 16).unwrap());
            expected_hex.push(char::from_digit(u32::from(b & 0x0f), 16).unwrap());
        }
        assert!(
            json.contains(&expected_hex),
            "JSON must contain the lowercase hex hash; got: {json}"
        );
        let f2: Finding = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(f2.cert_sha256, Some(bytes));
    }

    #[test]
    #[cfg(feature = "serde")]
    fn finding_cert_sha256_serde_round_trip_none() {
        // Oracle: None serializes as JSON null and round-trips back to None.
        let f = Finding {
            lint_id: Cow::Borrowed("x"),
            citation: Cow::Borrowed("c"),
            rule_bundle_version: Cow::Borrowed(""),
            result: LintResult::Pass,
            cert_index: None,
            evaluated_at_unix: 0,
            cert_sha256: None,
        };
        let json = serde_json::to_string(&f).expect("serialize");
        assert!(
            json.contains("\"cert_sha256\":null"),
            "None must serialize as JSON null; got: {json}"
        );
        let f2: Finding = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(f2.cert_sha256, None);
    }

    /// `cert_sha256` deserialization accepts uppercase and mixed-case hex,
    /// not only the lowercase form the serializer emits.
    ///
    /// The rule is Postel's: `cert_sha256_hex::serialize` emits lowercase
    /// (matching `sha256sum` and OSCAL digest hrefs), and the matching
    /// deserializer accepts any ASCII hex case, so a hash pasted from a
    /// tool that uppercases — `certutil -hashfile`, `openssl dgst` output
    /// re-cased by a spreadsheet, a hand-typed evidence pack — still
    /// identifies the certificate it names. Rejecting uppercase would
    /// turn a cosmetic difference into "provenance unavailable" on a
    /// finding whose hash is otherwise correct.
    ///
    /// Oracle: FIPS 180-4's SHA-256 of the empty message,
    /// `e3b0c442…7852b855`, written out as bytes by hand. Nothing here
    /// computes a digest, so the expected value cannot drift with the
    /// code under test.
    #[test]
    #[cfg(feature = "serde")]
    fn finding_cert_sha256_accepts_uppercase_hex() {
        // SHA-256("") per FIPS 180-4, transcribed as bytes.
        const SHA256_EMPTY: [u8; 32] = [
            0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
            0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
            0x78, 0x52, 0xb8, 0x55,
        ];
        const UPPER: &str = "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855";
        const MIXED: &str = "e3B0c44298Fc1c149aFbF4c8996Fb92427aE41E4649b934Ca495991b7852b855";

        for hex in [UPPER, MIXED] {
            let json = format!(
                r#"{{"lint_id":"x","citation":"c","rule_bundle_version":"","result":"Pass","cert_index":null,"evaluated_at_unix":0,"cert_sha256":"{hex}"}}"#
            );
            let f: Finding = serde_json::from_str(&json)
                .unwrap_or_else(|e| panic!("uppercase/mixed hex must deserialize: {e} ({hex})"));
            assert_eq!(
                f.cert_sha256,
                Some(SHA256_EMPTY),
                "case-folded hex {hex} must decode to the same 32 bytes as the lowercase form"
            );
        }
    }

    #[test]
    #[cfg(feature = "serde")]
    fn finding_cert_sha256_rejects_non_hex_string() {
        // Oracle: a string of 64 chars that is not all hex must fail to
        // deserialize rather than silently truncating or zero-filling.
        let bad = r#"{"lint_id":"x","citation":"c","rule_bundle_version":"","result":"Pass","cert_index":null,"evaluated_at_unix":0,"cert_sha256":"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"}"#;
        let err = serde_json::from_str::<Finding>(bad).expect_err("must reject non-hex chars");
        assert!(
            err.to_string().to_lowercase().contains("hex")
                || err.to_string().to_lowercase().contains("cert_sha256"),
            "error must mention hex / cert_sha256; got: {err}"
        );
    }

    #[test]
    #[cfg(feature = "serde")]
    fn finding_cert_sha256_rejects_non_ascii_multibyte_utf8() {
        // Regression test for PKIX-7f92.1: a 64-BYTE JSON string composed
        // of multi-byte UTF-8 chars passes the `hex.len() == 64` length
        // gate but earlier slicing into the &str at non-char-boundary
        // positions panicked the deserializer. Oracle: 32 copies of the
        // 2-byte UTF-8 sequence for `ü` (U+00FC = 0xC3 0xBC) = 64 bytes,
        // 32 chars. The deserializer must return a serde Error, not
        // panic, on this input.
        let payload: String = "ü".repeat(32);
        assert_eq!(payload.len(), 64, "test oracle: payload is 64 bytes");
        assert_eq!(
            payload.chars().count(),
            32,
            "test oracle: payload has 32 chars"
        );

        let json = format!(
            r#"{{"lint_id":"x","citation":"c","rule_bundle_version":"","result":"Pass","cert_index":null,"evaluated_at_unix":0,"cert_sha256":"{payload}"}}"#
        );
        let err = serde_json::from_str::<Finding>(&json)
            .expect_err("must reject multi-byte UTF-8 hex string");
        assert!(
            err.to_string().to_lowercase().contains("hex")
                || err.to_string().to_lowercase().contains("cert_sha256"),
            "error must mention hex / cert_sha256; got: {err}"
        );
    }

    #[test]
    #[cfg(feature = "serde")]
    fn finding_cert_sha256_rejects_wrong_length() {
        // Oracle: a hex string of length != 64 must fail to deserialize.
        let bad = r#"{"lint_id":"x","citation":"c","rule_bundle_version":"","result":"Pass","cert_index":null,"evaluated_at_unix":0,"cert_sha256":"abc"}"#;
        let err = serde_json::from_str::<Finding>(bad).expect_err("must reject short hex string");
        assert!(
            err.to_string().to_lowercase().contains("length")
                || err.to_string().to_lowercase().contains("64"),
            "error must mention length; got: {err}"
        );
    }

    #[test]
    fn finding_is_finding_reflects_result() {
        let f_pass = Finding {
            lint_id: Cow::Borrowed("x"),
            citation: Cow::Borrowed("test"),
            rule_bundle_version: Cow::Borrowed(""),
            result: LintResult::Pass,
            cert_index: None,
            evaluated_at_unix: 0,
            cert_sha256: None,
        };
        let f_warn = Finding {
            lint_id: Cow::Borrowed("x"),
            citation: Cow::Borrowed("test"),
            rule_bundle_version: Cow::Borrowed(""),
            result: LintResult::warn("w"),
            cert_index: None,
            evaluated_at_unix: 0,
            cert_sha256: None,
        };
        assert!(!f_pass.is_finding());
        assert!(f_warn.is_finding());
    }

    #[test]
    fn finding_citation_is_threaded_from_lint() {
        let cert = load_fixture_cert();
        let runner = LintRunner::new(vec![Box::new(AlwaysPass)]);
        let findings = runner.run_cert(&cert, SubjectKind::Leaf, 0, 12345);
        assert_eq!(findings.len(), 1);
        // Citation must come from the lint's citation() method.
        assert_eq!(
            findings[0].citation, "test",
            "citation must be threaded from Lint::citation()"
        );
        assert_eq!(
            findings[0].evaluated_at_unix, 12345,
            "evaluated_at_unix must be the passed now_unix"
        );
    }

    #[test]
    fn run_cert_at_issuance_uses_not_before() {
        let cert = load_fixture_cert();
        // Get the expected issuance time from the cert's notBefore.
        let expected_unix = cert
            .tbs_certificate()
            .validity()
            .not_before
            .to_unix_duration()
            .as_secs();
        let runner = LintRunner::new(vec![Box::new(AlwaysPass)]);
        let findings = runner.run_cert_at_issuance(&cert, SubjectKind::Leaf, 0);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].evaluated_at_unix, expected_unix,
            "run_cert_at_issuance must use cert notBefore as evaluated_at_unix"
        );
    }

    #[test]
    fn bundle_version_stamped_into_findings() {
        let cert = load_fixture_cert();
        let runner = LintRunner::with_bundle_version(
            vec![Box::new(AlwaysPass)],
            "pkix-lint-cabf/cabf_tls_br v0.2.0",
        );
        let findings = runner.run_cert(&cert, SubjectKind::Leaf, 0, 0);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].rule_bundle_version.as_ref(),
            "pkix-lint-cabf/cabf_tls_br v0.2.0",
            "rule_bundle_version must be stamped from runner into Finding"
        );
    }

    #[test]
    fn bundle_version_empty_by_default() {
        let cert = load_fixture_cert();
        let runner = LintRunner::new(vec![Box::new(AlwaysPass)]);
        let findings = runner.run_cert(&cert, SubjectKind::Leaf, 0, 0);
        assert_eq!(findings[0].rule_bundle_version.as_ref(), "");
    }

    // -----------------------------------------------------------------------
    // check_shape tests
    //
    // Oracle: the per-lint behaviour of AlwaysPass / AlwaysWarn / AlwaysError /
    // AlwaysFatal is fixed by their own check_cert implementations above. The
    // tests assert check_shape's Result projection: Ok when no Error / Fatal
    // findings, Err with the full Vec<Finding> otherwise.
    // -----------------------------------------------------------------------

    /// A lint that always returns Error, used to drive check_shape's Err
    /// branch without triggering the runner's Fatal early-exit (which would
    /// truncate the findings list).
    #[derive(Clone)]
    struct AlwaysError;
    impl Lint for AlwaysError {
        fn id(&self) -> &'static str {
            "test.always_error"
        }
        fn citation(&self) -> &'static str {
            "test"
        }
        fn severity(&self) -> Severity {
            Severity::Error
        }
        fn scope(&self) -> Scope {
            Scope::Certificate
        }
        fn applies_to(&self) -> SubjectKind {
            SubjectKind::Any
        }
        fn check_cert(&self, _cert: &Certificate, _kind: SubjectKind, _now: u64) -> LintResult {
            LintResult::error("always errors")
        }
    }

    /// Test-side [`LintProfile`] that bundles an arbitrary lint set behind a
    /// minimal [`pkix_path::Profile`] facade. The Profile half is a no-op
    /// stub; `check_shape` only touches the lints.
    ///
    /// The `build_runner` field is a fn-pointer factory because
    /// [`LintProfile::lint_runner`] returns a fresh [`LintRunner`] by
    /// value, but [`Box<dyn Lint>`] is not [`Clone`] and the profile must
    /// be able to hand out a runner via an immutable `&self`. The
    /// alternatives (shared `Arc<dyn Lint>`, `OnceLock<LintRunner>`)
    /// add complexity that buys nothing in tests — a fn pointer is
    /// trivially [`Copy`] and lets each test wire a specific runner
    /// builder.
    struct TestLintProfile {
        lints: Vec<Box<dyn Lint>>,
        build_runner: fn() -> LintRunner,
    }

    impl pkix_path::Profile for TestLintProfile {
        fn id(&self) -> &'static str {
            "test.profile"
        }
        fn version(&self) -> &'static str {
            "0.0.0"
        }
        fn policy(&self, now_unix: u64) -> ValidationPolicy {
            ValidationPolicy::new(now_unix)
        }
        fn policy_oids(&self) -> &[der::asn1::ObjectIdentifier] {
            &[]
        }
    }

    impl LintProfile for TestLintProfile {
        fn lints(&self) -> Vec<Box<dyn Lint>> {
            // Clones, as every real implementor now does. The fixture
            // holds its own Vec so a test can assert on the set
            // independently of what `lint_runner` builds.
            self.lints.iter().map(|l| l.clone_box()).collect()
        }
        fn lint_runner(&self) -> LintRunner {
            (self.build_runner)()
        }
    }

    impl TestLintProfile {
        fn new(lints: Vec<Box<dyn Lint>>, build_runner: fn() -> LintRunner) -> Self {
            Self {
                lints,
                build_runner,
            }
        }
    }

    fn build_always_pass_runner() -> LintRunner {
        LintRunner::new(vec![Box::new(AlwaysPass)])
    }

    fn build_always_warn_runner() -> LintRunner {
        LintRunner::new(vec![Box::new(AlwaysWarn)])
    }

    fn build_always_error_runner() -> LintRunner {
        LintRunner::new(vec![Box::new(AlwaysError)])
    }

    fn build_always_fatal_runner() -> LintRunner {
        LintRunner::new(vec![Box::new(AlwaysFatal)])
    }

    fn build_pass_plus_warn_runner() -> LintRunner {
        LintRunner::new(vec![Box::new(AlwaysPass), Box::new(AlwaysWarn)])
    }

    fn build_pass_plus_error_runner() -> LintRunner {
        LintRunner::new(vec![Box::new(AlwaysPass), Box::new(AlwaysError)])
    }

    /// The `Ok` arm carries the findings, which is the whole point of
    /// the contract change: a caller wanting `Warn` findings on a
    /// passing certificate no longer has to run every lint a second
    /// time through `run_cert`.
    #[test]
    fn check_shape_ok_carries_the_findings() {
        fn pass_and_warn() -> LintRunner {
            LintRunner::new(vec![Box::new(AlwaysPass), Box::new(AlwaysWarn)])
        }

        let cert = load_fixture_cert();
        let profile = TestLintProfile::new(
            vec![Box::new(AlwaysPass), Box::new(AlwaysWarn)],
            pass_and_warn,
        );
        let findings = check_shape(&cert, SubjectKind::Leaf, 0, &profile)
            .expect("a Warn-only certificate passes the shape check");
        assert_eq!(
            findings.len(),
            2,
            "the Ok arm must carry every finding, not only the failures"
        );
        assert!(
            findings
                .iter()
                .any(|f| matches!(f.result, LintResult::Warn(_))),
            "including the Warn one, which the old Ok(()) threw away"
        );
    }

    /// And the `Err` arm still carries all of them, unchanged.
    #[test]
    fn check_shape_err_still_carries_every_finding() {
        fn pass_and_error() -> LintRunner {
            LintRunner::new(vec![Box::new(AlwaysPass), Box::new(AlwaysError)])
        }

        let cert = load_fixture_cert();
        let profile = TestLintProfile::new(
            vec![Box::new(AlwaysPass), Box::new(AlwaysError)],
            pass_and_error,
        );
        let findings = check_shape(&cert, SubjectKind::Leaf, 0, &profile)
            .expect_err("an Error finding fails the shape check");
        assert_eq!(findings.len(), 2);
        assert!(
            findings
                .iter()
                .any(|f| matches!(f.result, LintResult::Pass))
        );
    }

    #[test]
    fn check_shape_ok_when_all_lints_pass() {
        let cert = load_fixture_cert();
        let profile = TestLintProfile::new(vec![Box::new(AlwaysPass)], build_always_pass_runner);
        assert!(check_shape(&cert, SubjectKind::Leaf, 0, &profile).is_ok());
    }

    #[test]
    fn check_shape_ok_when_only_warn_findings() {
        let cert = load_fixture_cert();
        let profile = TestLintProfile::new(vec![Box::new(AlwaysWarn)], build_always_warn_runner);
        // Warn-only must produce Ok per the contract: Warn is informational,
        // not a hard rejection. The Warn detail is silently dropped from the
        // Ok variant — callers needing it call run_cert directly.
        assert!(check_shape(&cert, SubjectKind::Leaf, 0, &profile).is_ok());
    }

    #[test]
    fn check_shape_err_on_error_finding() {
        let cert = load_fixture_cert();
        let profile = TestLintProfile::new(vec![Box::new(AlwaysError)], build_always_error_runner);
        let result = check_shape(&cert, SubjectKind::Leaf, 0, &profile);
        let findings = result.expect_err("AlwaysError must produce Err");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].lint_id, "test.always_error");
        assert!(matches!(findings[0].result, LintResult::Error(_)));
    }

    #[test]
    fn check_shape_err_on_fatal_finding() {
        let cert = load_fixture_cert();
        let profile = TestLintProfile::new(vec![Box::new(AlwaysFatal)], build_always_fatal_runner);
        let result = check_shape(&cert, SubjectKind::Leaf, 0, &profile);
        let findings = result.expect_err("AlwaysFatal must produce Err");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].lint_id, "test.always_fatal");
        assert!(findings[0].result.is_fatal());
    }

    #[test]
    fn check_shape_err_carries_all_findings_including_pass() {
        // Two lints: one Pass, one Error. Err variant must carry both
        // findings (not just the failing one) so callers can audit the full
        // evaluation result.
        let cert = load_fixture_cert();
        let profile = TestLintProfile::new(
            vec![Box::new(AlwaysPass), Box::new(AlwaysError)],
            build_pass_plus_error_runner,
        );
        let result = check_shape(&cert, SubjectKind::Leaf, 0, &profile);
        let findings = result.expect_err("any Error must produce Err");
        assert_eq!(findings.len(), 2, "Err carries the full Vec<Finding>");
        assert!(findings.iter().any(|f| f.lint_id == "test.always_pass"));
        assert!(findings.iter().any(|f| f.lint_id == "test.always_error"));
    }

    #[test]
    fn check_shape_ok_when_pass_plus_warn_no_error() {
        // Pass + Warn (no Error / Fatal) → Ok per the contract.
        let cert = load_fixture_cert();
        let profile = TestLintProfile::new(
            vec![Box::new(AlwaysPass), Box::new(AlwaysWarn)],
            build_pass_plus_warn_runner,
        );
        assert!(check_shape(&cert, SubjectKind::Leaf, 0, &profile).is_ok());
    }

    // -----------------------------------------------------------------------
    // Use-case mutual-exclusion regression — operator contract on the Lint
    // trait rustdoc (PKIX-hy2e.1 + PKIX-hy2e.4)
    //
    // The Lint trait rustdoc states that the TLS-server lints and the
    // S/MIME lints describe mutually-exclusive cert shapes — no single
    // leaf certificate satisfies them all simultaneously. This test
    // asserts the claim
    //
    // Three of the four type names this comment used to list are gone.
    // Rfc6125TlsServerSanLint and Rfc8398SmimeSanLint were renamed when
    // PKIX-vmur found RFC 6125 and RFC 8398 obsolete, and
    // Rfc5280EkuServerAuthLint was deleted by the citation audit: RFC
    // 5280 §4.2.1.12 requires no extendedKeyUsage purpose, so the rule
    // was the CA/B Forum's all along. The contract is unchanged, so the
    // current types are named in the test bodies instead of here, where
    // they went stale three times without a compiler to catch it.
    // empirically on a real fixture so the rustdoc cannot drift.
    //
    // Independent oracle: openssl x509 -text on each fixture shows EKU
    // and SAN exactly as expected. webpki-self-signed-365d.der has EKU=
    // TLS Web Server Authentication and SAN=DNS:test.example.com (TLS
    // shape). smime-self-signed-365d.der has EKU=E-mail Protection and
    // SAN=email:test@example.com (S/MIME shape).
    // -----------------------------------------------------------------------

    #[test]
    fn use_case_mutual_exclusion_tls_cert_fails_smime_lints() {
        // TLS-shaped cert: passes TLS lints, fails S/MIME lints.
        use der::Decode as _;
        let cert = Certificate::from_der(include_bytes!(
            "../../pkix-path/tests/fixtures/policy-checks/webpki-self-signed-365d.der"
        ))
        .expect("fixture is valid DER");
        let runner = LintRunner::new(vec![
            // The TLS side is RFC 9525's identity requirement. It used to
            // also carry `Rfc5280EkuServerAuthLint`, which the citation
            // audit deleted: RFC 5280 §4.2.1.12 requires no EKU purpose,
            // and the real rule is CA/B Forum BR §7.1.2.7.10's. The
            // mutual-exclusion contract this test covers does not depend
            // on which TLS lint demonstrates it.
            Box::new(crate::service_identity::Rfc9525IdentifierRequiredLint),
            Box::new(crate::email_identity::Rfc8550SmimeSanLint),
            Box::new(crate::email_identity::Rfc8551EkuEmailProtectionLint),
        ]);
        let findings = runner.run_cert(&cert, SubjectKind::Leaf, 0, 0);
        let errors_by_id: Vec<&str> = findings
            .iter()
            .filter(|f| matches!(f.result, LintResult::Error(_)))
            .map(|f| f.lint_id.as_ref())
            .collect();
        assert!(
            errors_by_id
                .iter()
                .any(|id| id.starts_with("rfc9598.") || id.starts_with("rfc8551.")),
            "TLS cert must produce Error findings from the S/MIME lints: \
             found error ids {errors_by_id:?}"
        );
        assert!(
            !errors_by_id.iter().any(|id| id.starts_with("rfc9525.")),
            "TLS cert must NOT produce Error findings from the TLS lints: \
             found error ids {errors_by_id:?}"
        );
    }

    #[test]
    fn use_case_mutual_exclusion_smime_cert_fails_tls_lints() {
        // S/MIME-shaped cert: passes S/MIME lints, fails TLS lints.
        use der::Decode as _;
        let cert = Certificate::from_der(include_bytes!(
            "../../pkix-path/tests/fixtures/policy-checks/smime-self-signed-365d.der"
        ))
        .expect("fixture is valid DER");
        let runner = LintRunner::new(vec![
            // The TLS side is RFC 9525's identity requirement. It used to
            // also carry `Rfc5280EkuServerAuthLint`, which the citation
            // audit deleted: RFC 5280 §4.2.1.12 requires no EKU purpose,
            // and the real rule is CA/B Forum BR §7.1.2.7.10's. The
            // mutual-exclusion contract this test covers does not depend
            // on which TLS lint demonstrates it.
            Box::new(crate::service_identity::Rfc9525IdentifierRequiredLint),
            Box::new(crate::email_identity::Rfc8550SmimeSanLint),
            Box::new(crate::email_identity::Rfc8551EkuEmailProtectionLint),
        ]);
        let findings = runner.run_cert(&cert, SubjectKind::Leaf, 0, 0);
        let errors_by_id: Vec<&str> = findings
            .iter()
            .filter(|f| matches!(f.result, LintResult::Error(_)))
            .map(|f| f.lint_id.as_ref())
            .collect();
        assert!(
            errors_by_id.iter().any(|id| id.starts_with("rfc9525.")),
            "S/MIME cert must produce Error findings from the TLS lints: \
             found error ids {errors_by_id:?}"
        );
        assert!(
            !errors_by_id
                .iter()
                .any(|id| id.starts_with("rfc9598.") || id.starts_with("rfc8551.")),
            "S/MIME cert must NOT produce Error findings from the S/MIME lints: \
             found error ids {errors_by_id:?}"
        );
    }

    // -----------------------------------------------------------------------
    // PKIX-hy2e.7 regression — duplicate lint IDs must panic at runner
    // construction in BOTH debug and release builds.
    //
    // Previously LintRunner::new used #[cfg(debug_assertions)] to gate the
    // dup-ID check, so release builds (e.g., every cargo install user)
    // silently accepted duplicates and produced ambiguous audit trails
    // when deviations keyed on the duplicated id matched both findings.
    // The check is now unconditional. We exercise it via #[should_panic]
    // on a release-flavoured tests path so the test fails if the gate
    // ever returns.
    //
    // Oracle: AGENTS.md test discipline forbids using the code under test
    // as its own oracle. Here the oracle is the panic mechanism itself
    // and the message constant; the assertion verifies that the panic
    // payload names the duplicated id.
    // -----------------------------------------------------------------------

    #[test]
    #[should_panic(expected = "duplicate lint id")]
    fn lint_runner_new_panics_on_duplicate_lint_ids() {
        // AlwaysPass.id() is "test.always_pass"; registering two copies
        // must panic.
        let lints: Vec<Box<dyn Lint>> = vec![Box::new(AlwaysPass), Box::new(AlwaysPass)];
        let _ = LintRunner::new(lints);
    }

    #[test]
    #[should_panic(expected = "duplicate lint id")]
    fn lint_runner_with_bundle_version_panics_on_duplicate_lint_ids() {
        // The duplicate-ID precondition applies to the bundle-version
        // constructor too.
        let lints: Vec<Box<dyn Lint>> = vec![Box::new(AlwaysPass), Box::new(AlwaysPass)];
        let _ = LintRunner::with_bundle_version(lints, "x");
    }

    /// The duplicate-ID panic names the lint that was registered twice,
    /// not merely the first lint in the set.
    ///
    /// The two tests above both register `[AlwaysPass, AlwaysPass]`,
    /// where the duplicate *is* the first entry — so they cannot tell
    /// "panic on the id already seen" from "panic on the first id
    /// walked", and a mutant that drops the `!` from
    /// `if !seen.insert(id)` passes them both while naming the wrong
    /// lint. Naming the wrong lint is the whole cost of the message: an
    /// operator merging two deviation-bearing lint bundles deduplicates
    /// whatever the panic points at.
    #[test]
    #[should_panic(expected = "duplicate lint id \"test.always_warn\"")]
    fn lint_runner_duplicate_panic_names_the_repeated_id_not_the_first() {
        let lints: Vec<Box<dyn Lint>> = vec![
            Box::new(AlwaysPass),
            Box::new(AlwaysWarn),
            Box::new(AlwaysWarn),
        ];
        let _ = LintRunner::new(lints);
    }

    /// `LintRunner`'s hand-written `Debug` reports the lint count and the
    /// bundle version, and never the lints themselves.
    ///
    /// `Box<dyn Lint>` is not `Debug`, so the impl is written out by
    /// hand; what it chooses to show is what appears in a panic message
    /// or a `tracing` field at the integration layer. A count plus a
    /// version is enough to tell two runners apart in a log.
    #[test]
    fn lint_runner_debug_reports_lint_count_and_bundle_version() {
        let lints: Vec<Box<dyn Lint>> = vec![Box::new(AlwaysPass), Box::new(AlwaysWarn)];
        let runner = LintRunner::with_bundle_version(lints, "bundle-v1");
        assert_eq!(
            format!("{runner:?}"),
            "LintRunner { lint_count: 2, bundle_version: \"bundle-v1\" }"
        );
    }

    #[test]
    fn lint_runner_new_accepts_distinct_ids() {
        // AlwaysPass.id() = "test.always_pass"; AlwaysWarn.id() =
        // "test.always_warn". Distinct ids must not panic.
        let lints: Vec<Box<dyn Lint>> = vec![Box::new(AlwaysPass), Box::new(AlwaysWarn)];
        let _runner = LintRunner::new(lints);
    }
}
