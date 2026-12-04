#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![warn(missing_docs, rust_2018_idioms)]

//! RFC-baseline profile implementations for `pkix-path`.
//!
//! `pkix-profiles` ships RFC-baseline [`Profile`] implementations: the structural
//! constraints that any standards-conforming PKI deployment can rely on, derived
//! directly from IETF RFCs without overlaying any individual industry-forum
//! interpretation.
//!
//! CA/Browser Forum-specific profiles (`WebPkiProfile`, `SmimeMailboxValidated`,
//! `CodeSigningProfile`, with their `web_pki_policy` / `smime_mailbox_policy` /
//! `code_signing_policy` aliases) and the SC-081 phased validity helper
//! `sc081_validity_cap` live in the sibling [`pkix-profiles-cabf`] crate;
//! they moved there in `pkix-profiles 0.3.0`. Deprecated aliases kept them
//! importable from here for two releases and have now been removed, so
//! import them from `pkix-profiles-cabf` directly.
//!
//! Third-party crates (`pkix-fpki`, `pkix-etsi`, etc.) implement
//! [`pkix_path::Profile`] directly against `pkix-path` and do not need to
//! depend on this crate. The [`Profile`] trait itself lives in `pkix-path`
//! so that external profile crates can depend on it without pulling in
//! these bundled implementations.
//!
//! # Profiles
//!
//! | Struct | Free-function alias | Document | Key constraints |
//! |--------|--------------------|---------| ----------------|
//! | [`Rfc5280Profile`] | [`rfc5280_policy`] | RFC 5280 only | No overlay |
//! | [`BasicTlsProfile`] | [`basic_tls_policy`] | RFC 5280 + RFC 6125 | id-kp-serverAuth EKU + non-empty SAN |
//! | [`BasicTlsClientProfile`] | [`basic_tls_client_policy`] | RFC 5280 §4.2.1.12 | id-kp-clientAuth EKU |
//! | [`BasicSmimeProfile`] | [`basic_smime_policy`] | RFC 8551 §3 | id-kp-emailProtection EKU + rfc822Name SAN |
//! | [`BasicCodeSigningProfile`] | [`basic_code_signing_policy`] | RFC 5280 §4.2.1.12 | id-kp-codeSigning EKU |
//! | [`BasicTimeStampingProfile`] | [`basic_time_stamping_policy`] | RFC 3161 §2.3 | id-kp-timeStamping EKU |
//! | [`BasicOcspResponderProfile`] | [`basic_ocsp_responder_policy`] | RFC 6960 §4.2.2.2 | id-kp-OCSPSigning EKU |
//!
//! # Usage
//!
//! ```rust,no_run
//! use pkix_profiles::{BasicTlsProfile, Profile};
//!
//! let now_unix = 1_700_000_000_u64;
//!
//! // Via the Profile trait (for generic code or registries):
//! let profile = BasicTlsProfile;
//! let policy = profile.policy(now_unix);
//! # let _ = policy;
//!
//! // Via free-function alias (for quick one-liners):
//! let policy = pkix_profiles::basic_tls_policy(now_unix);
//! # let _ = policy;
//! ```
//!
//! # `std` requirement
//!
//! This crate requires `std` because [`pkix_lint`] does. That is the
//! binding constraint and the only one.
//!
//! Two earlier explanations were wrong, and both are worth naming so
//! they are not reinstated. It was not [`ValidationPolicy`] "holding
//! owned `Vec` fields that require the standard allocator":
//! `ValidationPolicy` lives in [`pkix_path`], which is `no_std` +
//! `alloc`, and `Vec` comes from `alloc`. And it was not
//! `std::sync::OnceLock`: the [`pkix_lint::LintProfile`] impls used to
//! back their lint lists with lazily initialised statics because
//! `LintProfile::lints` returned a borrowed slice, which needed storage
//! outliving `&self`. That method now returns an owned `Vec` and the
//! statics are gone — nine of them across this crate and
//! `pkix-profiles-cabf`, six holding an empty `Vec` for lint modules
//! that do not exist yet.
//!
//! So a `no_std` conversion is a `pkix-lint` question rather than one
//! for this crate, and no release is promised for it. A `no_std`
//! consumer that wants these profiles today can construct
//! [`ValidationPolicy`] directly, which is what the policy accessors
//! return anyway.
//!
//! # Limitations
//!
//! - **RFC-baseline only.** This crate ships profiles derived from IETF
//!   RFC text only (RFC 5280 §4.2.1.12 EKU rules, RFC 6125 §6.4 SAN
//!   shape, RFC 8551 §3 S/MIME shape, RFC 3161 §2.3 TSA EKU, RFC 6960
//!   §4.2.2.2 OCSP-responder EKU). Industry-forum policy (CA/B Forum
//!   Baseline Requirements, Mozilla / Apple / Microsoft root-program
//!   rules, ETSI, FedRAMP, DoD) is **not** shipped here;
//!   predicate-comprehensive industry-forum coverage is the job of policy-adapter crates
//!   (`pkix-policy-zlint`, `pkix-policy-pkilint`).
//! - **EKU shape, not chain semantics.** The bundled profiles enforce the
//!   end-entity EKU / SAN / `BasicConstraints` shape required by the RFC.
//!   They do not enforce chain-wide policy machinery (RFC 5280 §6.1.4
//!   `PolicyMappings`, `PolicyConstraints`, `InhibitAnyPolicy`) beyond
//!   what `pkix-path` already does — these profiles add caller-friendly
//!   structural overlays on top of that core algorithm.
//! - **No site-local extension.** Site-local policy is the caller's
//!   responsibility; either implement [`pkix_path::Profile`] directly or
//!   wrap a bundled profile and overlay site-specific rules.
//!
//! # Spec references
//!
//! - RFC 5280 — Internet X.509 PKI Certificate and CRL Profile
//! - RFC 6125 — Representation and Verification of Domain-Based Application
//!   Service Identity within Internet PKIX Using X.509 Certificates
//! - RFC 8551 — S/MIME 4.0 Message Specification
//!
//! [`pkix-profiles-cabf`]: https://docs.rs/pkix-profiles-cabf
//!
//! # The `now_unix` parameter
//!
//! Every profile and every `*_policy` alias in this crate takes
//! `now_unix` and passes it to [`pkix_path::ValidationPolicy::new`],
//! whose rustdoc is the canonical statement of what it means. In short:
//! it is **the moment validity periods are evaluated at**, and it does
//! **not** select which version of any rule set is in force. The rules
//! applied are the ones this crate encodes today, whatever `now_unix`
//! you pass.
//!
//! No profile here keys any rule on `now_unix`. Each one passes it
//! through and sets its other fields unconditionally, so a past
//! `now_unix` asks "were these certificates within their validity
//! periods then", not "were they conforming by the rules of then".
//!
//! Rules that change on a date are a third thing again, and their dates
//! are the rule's rather than the caller's clock's: CA/B Forum SC-081's
//! validity cap steps down on fixed dates and is selected by the
//! certificate's `notBefore`, because SC-081 fixes the cap at issuance
//! for the certificate's whole life. Passing a relying party's clock
//! there would reject certificates issued legitimately under an earlier
//! cap.
//!
//! For a version-pinned historical judgement, use `pkix-policy-zlint`
//! with a pinned lint set. This workspace evaluates against the current
//! regime only, by design (PKIX-e3nl).

pub use pkix_path::{Profile, ValidationPolicy};

pub use der::asn1::ObjectIdentifier;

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
pub use x509_cert::Certificate;

// EKU OIDs (RFC 5280 §4.2.1.12).  Re-stated here rather than re-exported
// from pkix-profiles-cabf because these are standards-body identifiers that
// the RFC-baseline profiles depend on; coupling them to a CA/B Forum crate
// would invert the dependency direction.
const ID_KP_CLIENT_AUTH: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2");
const ID_KP_CODE_SIGNING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3");
const ID_KP_EMAIL_PROTECTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.4");
const ID_KP_TIME_STAMPING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8");
const ID_KP_OCSP_SIGNING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.9");

// ---------------------------------------------------------------------------
// RFC-baseline profiles
// ---------------------------------------------------------------------------

/// The RFC 5280 lints that apply to any certificate, whatever it is for.
///
/// Every profile in this crate bundles these; the use-case-specific
/// profiles add to them. Factored out because the alternative was eight
/// hand-maintained lists with a twelve-line common prefix, and a lint
/// added to the baseline reaching seven of the eight is the failure
/// mode that invites.
///
/// # What is in, and what is deliberately not
///
/// In: the extension decoders and criticality rules, the CRL profile
/// rules, `noRevAvail`, `explicitText` encoding, the empty-subject SAN
/// requirement, signature-algorithm agreement and the serial-number
/// cap. Each of those is a rule RFC 5280 states about certificates in
/// general.
///
/// Out: anything that assumes what the certificate is for.
/// `rfc9525.cert.san.identifier_required` asks a TLS service-identity
/// question; `rfc8551.cert.eku.email_protection` an S/MIME one. A leaf
/// cannot satisfy both — they describe different certificates — which is
/// why `Lint`'s own rustdoc warns against a single
/// "all rfc-conformance lints" bundle.
///
/// # Why the empty-subject SAN requirement took two passes to land here
///
/// `rfc5280.cert.san.required_when_subject_empty` is a plain §4.2.1.6
/// MUST — "If the subject field contains an empty sequence, then the
/// issuing CA MUST include a subjectAltName extension that is marked as
/// critical" — and says nothing about what the certificate is for, so
/// the baseline is where it belongs.
///
/// It was not here when this function was factored out, and the reason
/// is worth keeping because it is a good example of a measurement
/// reading as a judgement. It and `rfc5280.cert.bc.leaf_not_ca` were
/// both in `BasicTlsProfile` and neither was in `BasicSmimeProfile`,
/// and adding the *pair* to the baseline failed
/// `check_basic_smime_shape_ok_on_smime_leaf`. So the refactor shipped
/// the measured intersection and left the pair out, which preserved
/// every existing verdict — what a refactor owes — while making it look
/// as though an S/MIME certificate had some reason not to be asked
/// about its empty subject.
///
/// It did not. Only `bc.leaf_not_ca` fired, because
/// `smime-self-signed-365d.der` is self-signed and asserts `cA=TRUE`.
/// The SAN lint could not have fired on that fixture at all: its
/// subject is not empty, so the lint returns `Pass`. The two were
/// excluded together because they failed together, and one of them was
/// innocent.
///
/// The citation audit then removed the guilty one from this crate
/// entirely, and adding the SAN lint to the baseline now breaks
/// nothing — measured, not reasoned, the same way the exclusion was.
/// `the_baseline_carries_the_empty_subject_san_rule` in
/// `tests/lint_profile_coverage.rs` pins it, so a future refactor
/// cannot quietly drop it back out. (`PKIX-h765`)
///
/// Also out: CA/B Forum overlay rules. The SHA-1 prohibition, the RSA
/// minimum key size and the SC-081 validity caps live on
/// `pkix_profiles_cabf::WebPkiProfile` and `SmimeMailboxValidated`. Two more
/// joined them in the citation audit, having been in this set under RFC
/// 5280 ids: `rfc5280.cert.bc.leaf_not_ca` became
/// `cabf.br.tls.bc.subscriber_ca_flag`, and
/// `rfc5280.cert.eku.server_auth` was deleted outright because
/// `cabf.br.tls.eku.server_auth` already carried the rule. §4.2.1.9
/// states no prohibition on a leaf asserting `cA` and §4.2.1.12
/// requires no `extendedKeyUsage` purpose, so neither is excluded by
/// taste: neither is an RFC rule. The baseline
/// profiles here are RFC-only by intent, and a lint added to this
/// function must respect that split.
#[must_use]
pub fn rfc5280_baseline_lints() -> Vec<Box<dyn pkix_lint::Lint>> {
    vec![
        // PKIX-64rb: the syntax lint owns every extension decode, so the
        // reading lints may return NotApplicable on an extension they
        // cannot parse. Leaving it out of a set that holds any of them
        // turns a malformed extension into a silent pass.
        Box::new(pkix_lint::x509_profile::Rfc5280ExtensionSyntaxLint),
        Box::new(pkix_lint::x509_profile::Rfc5280ExtensionCriticalityLint),
        Box::new(pkix_lint::x509_profile::Rfc5280ExtensionCriticalityPreferenceLint),
        Box::new(pkix_lint::x509_profile::Rfc5280CrlExtensionCriticalityLint),
        Box::new(pkix_lint::x509_profile::Rfc5280CrlSignatureAlgorithmMatchLint),
        Box::new(pkix_lint::x509_profile::Rfc5280ExplicitTextEncodingLint),
        Box::new(pkix_lint::x509_profile::Rfc9608NoRevAvailEncodingLint),
        Box::new(pkix_lint::x509_profile::Rfc9608NoRevAvailExclusiveLint),
        Box::new(pkix_lint::x509_profile::Rfc5280SignatureAlgorithmMatchLint),
        Box::new(pkix_lint::x509_profile::Rfc5280SanRequiredWhenSubjectEmptyLint),
        // RFC 5280 §4.1.2.2's own cap; the lint has no Default.
        Box::new(pkix_lint::x509_profile::Rfc5280MaxSerialLengthLint::with_max_octets(20)),
    ]
}

/// Plain RFC 5280 profile with no additions.
///
/// Useful as a starting point for custom profiles or as a baseline in testing.
/// The free-function alias [`rfc5280_policy`] is equivalent to
/// `Rfc5280Profile.policy(now_unix)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc5280Profile;

impl Profile for Rfc5280Profile {
    fn id(&self) -> &'static str {
        "ietf.rfc5280"
    }

    fn version(&self) -> &'static str {
        "RFC 5280"
    }

    /// `now_unix` carries the meaning stated on
    /// [`pkix_path::ValidationPolicy::new`]: the moment validity periods
    /// are evaluated at, not a selector for which rules apply. This impl
    /// passes it through and sets every other field unconditionally.
    fn policy(&self, now_unix: u64) -> ValidationPolicy {
        // No constraints beyond RFC 5280 defaults.
        ValidationPolicy::new(now_unix)
    }

    // Every profile in this crate names no certificate policy, and
    // returns `&[]` to say so. A mutation sweep reports
    // `Vec::leak(Vec::new())` as surviving here and in each of the seven
    // below: both are empty slices, so the two forms are
    // indistinguishable to any caller. Equivalent, not untested -- what
    // is testable is that the slice is empty, which
    // `tests/profile_identity.rs` asserts for all eight.
    fn policy_oids(&self) -> &[ObjectIdentifier] {
        &[]
    }
}

/// The baseline and nothing else, which is what this profile is.
///
/// `Rfc5280Profile` makes no claim about what a certificate is for, so
/// it bundles exactly the rules that hold for any certificate. It is the
/// intersection of every other profile here, by construction rather
/// than by coincidence: they all start from
/// [`rfc5280_baseline_lints`] and add.
///
/// This is the profile to reach for when the question is "is this a
/// sanely-shaped X.509 certificate" and not "is this a usable TLS
/// server certificate".
impl pkix_lint::LintProfile for Rfc5280Profile {
    fn lints(&self) -> Vec<Box<dyn pkix_lint::Lint>> {
        rfc5280_baseline_lints()
    }

    fn lint_runner(&self) -> pkix_lint::LintRunner {
        pkix_lint::LintRunner::new(self.lints())
    }
}

/// Basic TLS server-certificate profile (RFC 5280 + RFC 9525).
///
/// The constraints an IETF document states for a TLS server certificate:
/// RFC 5280 path validation and RFC 9525 SAN-based identity verification.
///
/// **Not** a CA/B Forum profile: no validity caps, no key-size floors, no
/// signature-algorithm whitelist. Those constraints are CA/B Forum overlay —
/// see [`pkix-profiles-cabf::WebPkiProfile`][cabf-tls] for the BR overlay.
///
/// # What this profile does *not* check, and why
///
/// Two checks an operator might expect here are CA/B Forum rules rather
/// than RFC ones, and the citation audit moved both to `pkix-lint-cabf`:
///
/// - **`id-kp-serverAuth` in the Extended Key Usage.** This profile used
///   to describe that purpose as "universally required". It is not
///   required by any RFC. RFC 5280 §4.2.1.12 makes the extension
///   optional and governs only the processing of one already present;
///   RFC 8446 defines how a certificate's EKU *matches a request*, not
///   that a server certificate must carry a purpose; RFC 5246 does not
///   mention the extension. The requirement is CA/B Forum BR
///   §7.1.2.7.10's, and `cabf.br.tls.eku.server_auth` carries it.
/// - **A leaf not asserting `BasicConstraints.cA=TRUE`.** RFC 5280
///   §4.2.1.9 states the two consequences of *not* asserting `cA`, not a
///   prohibition on a leaf asserting it. CA/B Forum BR §7.1.2.7.8 is
///   where `cA` "MUST be FALSE" for a Subscriber certificate, and
///   `cabf.br.tls.bc.subscriber_ca_flag` carries that.
///
/// A caller who wants either check has two options: use
/// [`pkix-profiles-cabf::WebPkiProfile`][cabf-tls], which registers both,
/// or extend this profile's [`lints`](pkix_lint::LintProfile::lints) — it returns an
/// owned `Vec`, so a caller can push the forum lints onto it without
/// taking the rest of the BR overlay.
///
/// What remains here still catches the dangerous half of the
/// `BasicConstraints` question: `rfc5280.cert.ku.keycertsign_ca_only` is
/// §4.2.1.9's actual rule, and RFC 5280 §6.1 path validation already
/// refuses an intermediate that does not assert `cA`.
///
/// The free-function alias [`basic_tls_policy`] is equivalent to
/// `BasicTlsProfile.policy(now_unix)`.
///
/// [cabf-tls]: https://docs.rs/pkix-profiles-cabf/latest/pkix_profiles_cabf/struct.WebPkiProfile.html
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BasicTlsProfile;

impl Profile for BasicTlsProfile {
    fn id(&self) -> &'static str {
        // Reverse-domain style: standards body + spec scope.
        "ietf.tls-basic"
    }

    fn version(&self) -> &'static str {
        // RFC 5280 path validation + RFC 6125 identity.
        "RFC 5280 + RFC 6125"
    }

    /// `now_unix` carries the meaning stated on
    /// [`pkix_path::ValidationPolicy::new`]: the moment validity periods
    /// are evaluated at, not a selector for which rules apply. This impl
    /// passes it through and sets every other field unconditionally.
    fn policy(&self, now_unix: u64) -> ValidationPolicy {
        let mut p = ValidationPolicy::new(now_unix);
        // RFC 9525 §4.1 rule 1: "The certificate MUST include at least
        // one identifier". Requiring a non-empty SAN is that rule at the
        // policy layer. (RFC 6125, which this comment used to cite, was
        // obsoleted by RFC 9525.)
        p.require_subject_alt_name = true;
        // No `required_leaf_eku`. This used to set `id-kp-serverAuth`
        // and cite "RFC 5280 §4.2.1.12: the universally-required EKU",
        // which is false twice over: §4.2.1.12 makes the extension
        // optional and governs only the processing of one already
        // present, and no IETF document requires any purpose of a TLS
        // server certificate. The citation audit removed the matching
        // lint and this crate's prose, and missed this -- so the false
        // claim went on being *enforced* here after it stopped being
        // documented. The rule is CA/B Forum BR §7.1.2.7.10's; see
        // `pkix_profiles_cabf::WebPkiProfile`. (PKIX-s519)
        p
    }

    fn policy_oids(&self) -> &[ObjectIdentifier] {
        &[]
    }
}

impl pkix_lint::LintProfile for BasicTlsProfile {
    /// Return the canonical RFC-conformance lint set for a basic TLS server cert.
    ///
    /// Bundles RFC 5280 + RFC 6125 baseline checks: SAN with at least one dNSName
    /// or iPAddress (RFC 6125), id-kp-serverAuth EKU presence (RFC 5280 + RFC 6125),
    /// subscriber-cert basicConstraints non-CA (RFC 5280 §4.2.1.9), SAN required
    /// when Subject DN is empty (RFC 5280 §4.2.1.6), outer/inner signatureAlgorithm
    /// match (RFC 5280 §4.1), and serial-number length cap (RFC 5280 §4.1.2.2).    ///
    /// `rfc5280.cert.extensions.syntax` is in the bundle because the rest
    /// of it needs it (PKIX-64rb). Every lint here that reads an
    /// extension's contents returns `NotApplicable` when the extension
    /// does not decode, leaving the decode to that one lint; a bundle
    /// holding the readers and not the reporter would pass a certificate
    /// whose extension no parser accepts.
    ///
    /// Built per call; see [`pkix_lint::LintProfile::lints`] on why this
    /// is owned rather than a borrowed slice backed by a static.
    /// CA/B Forum TLS BR overlay lints (SHA-1 prohibition, RSA min-key-size,
    /// SC-081 validity caps, etc.) are NOT included here — those live on
    /// `pkix_profiles_cabf::WebPkiProfile`'s `LintProfile` impl.
    fn lints(&self) -> Vec<Box<dyn pkix_lint::Lint>> {
        let mut lints = rfc5280_baseline_lints();
        lints.extend([
            // What makes this profile a TLS profile rather than the
            // baseline: RFC 9525's service-identity rules. Everything
            // structural is in `rfc5280_baseline_lints`, including
            // `rfc5280.cert.san.required_when_subject_empty`, which
            // used to be registered here -- see PKIX-h765 on why it
            // moved.
            Box::new(pkix_lint::service_identity::Rfc9525IdentifierRequiredLint)
                as Box<dyn pkix_lint::Lint>,
            Box::new(pkix_lint::service_identity::Rfc9525DnsIdBaselineLint),
        ]);
        lints
    }

    fn lint_runner(&self) -> pkix_lint::LintRunner {
        pkix_lint::LintRunner::new(self.lints())
    }
}

/// MTA-to-MTA SMTP server-certificate profile for DANE (RFC 7672).
///
/// Plain RFC 5280 path validation and nothing else: **no SAN requirement and
/// no EKU requirement**. Both omissions are deliberate, and using
/// [`BasicTlsProfile`] here instead silently rejects the deployments RFC 7672
/// exists to serve.
///
/// Intended for `pkix_chain::verify_smtp_server_dane`, where it governs
/// DANE-TA(2) path validation. DANE-EE(3) validates no path, so no profile
/// applies to it — RFC 7671 §5.1 bases "peer identity matching and validity
/// period enforcement" solely on the TLSA RRset.
///
/// # Why no SAN requirement
///
/// RFC 7672 §3.2.3 matches DNS-IDs when the certificate presents any and
/// consults the Subject DN `commonName` when it presents none, because
/// MTA-to-MTA certificates frequently carry their name only there. A profile
/// requiring a SAN rejects such a certificate during **path validation**,
/// before any name check runs, reporting `MissingSan` — which gives a
/// debugger no reason to suspect the profile.
///
/// # Why no EKU requirement
///
/// RFC 7672 imposes none. More concretely, `required_leaf_eku` is not
/// satisfied by an *absent* EKU extension — a certificate with no EKU at all
/// fails it — and self-managed MTA certificates commonly have none. RFC 5280
/// §4.2.1.12 treats an absent EKU as unrestricted, so requiring
/// `id-kp-serverAuth` here would be stricter than RFC 5280 itself while
/// rejecting exactly the self-managed certificates DANE makes usable.
///
/// A deployment that knows its peers all publish `serverAuth` can add the
/// requirement to the returned policy. It is not the default because the
/// default has to work for the general case.
///
/// # What is *not* relaxed
///
/// Validity dates and name checks both apply for DANE-TA(2). RFC 7671 §5.2
/// grants no relaxation — it states that "the server certificates will need
/// to have names that match one of the client's reference identifiers", and
/// §5.2.3 expects a chain that "has not expired... provided the rest of the
/// chain passes validation, including leaf certificate name checks". Only
/// DANE-EE(3) relaxes those, and it does so by skipping path validation
/// rather than by loosening a policy.
///
/// # Scope
///
/// MTA-to-MTA SMTP, normally port 25. RFC 7672 §3.1.3 puts MUA-to-MSA
/// submission on ports 587 and 465 out of scope, and this profile makes no
/// claim about them.
///
/// **Not** a CA/B Forum profile: no validity caps, no key-size floors, no
/// signature-algorithm whitelist.
///
/// The free-function alias [`basic_smtp_mta_policy`] is equivalent to
/// `BasicSmtpMtaProfile.policy(now_unix)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BasicSmtpMtaProfile;

impl Profile for BasicSmtpMtaProfile {
    fn id(&self) -> &'static str {
        // Reverse-domain style: standards body + spec scope, as elsewhere here.
        "ietf.smtp-mta-dane"
    }

    fn version(&self) -> &'static str {
        // RFC 5280 path validation, with RFC 7672 / RFC 7671 governing what is
        // deliberately not constrained.
        "RFC 5280 + RFC 7672 + RFC 7671"
    }

    /// `now_unix` carries the meaning stated on
    /// [`pkix_path::ValidationPolicy::new`]: the moment validity periods
    /// are evaluated at, not a selector for which rules apply. This impl
    /// passes it through and sets every other field unconditionally.
    fn policy(&self, now_unix: u64) -> ValidationPolicy {
        // Deliberately bare. require_subject_alt_name and required_leaf_eku
        // both default to off, and the reasons they stay off are in this
        // type's documentation rather than restated here.
        ValidationPolicy::new(now_unix)
    }

    fn policy_oids(&self) -> &[ObjectIdentifier] {
        &[]
    }
}

/// The baseline only, for now.
///
/// RFC 7672 §3 constrains how an SMTP client matches an MTA
/// certificate's identity, which [`pkix_identity`] implements and
/// `verify_smtp_mta` applies — those are matching rules against a
/// caller-supplied reference identity, not shape rules a lint can check
/// with the certificate alone.
///
/// The RFC 8461 / 8689 shapes PKIX-rm8.66 names would be lints, and are
/// not written. Bundling the baseline now means `check_shape` works for
/// this profile instead of not compiling; adding to it later is not a
/// breaking change.
///
/// [`pkix_identity`]: https://docs.rs/pkix-identity
impl pkix_lint::LintProfile for BasicSmtpMtaProfile {
    fn lints(&self) -> Vec<Box<dyn pkix_lint::Lint>> {
        rfc5280_baseline_lints()
    }

    fn lint_runner(&self) -> pkix_lint::LintRunner {
        pkix_lint::LintRunner::new(self.lints())
    }
}

/// Basic TLS client-certificate profile (RFC 5280 + clientAuth EKU).
///
/// The minimum structural constraint that any TLS client-authentication
/// certificate must satisfy: the `id-kp-clientAuth` Extended Key Usage
/// (1.3.6.1.5.5.7.3.2). Unlike [`BasicTlsProfile`], this profile does NOT
/// set `require_subject_alt_name` — client-auth deployments commonly read
/// the identity from the Subject DN rather than the SAN. Callers that
/// want SAN-bound identity binding should pass an explicit `ServerName`
/// or `MailboxName` to `pkix_chain::verify_tls_client_dns` /
/// `verify_tls_client_mailbox`; those wrappers run the SAN check
/// separately from the profile's path-validation constraints.
///
/// **Not** a CA/B Forum profile: no validity caps, no key-size floors,
/// no signature-algorithm whitelist.
///
/// The free-function alias [`basic_tls_client_policy`] is equivalent to
/// `BasicTlsClientProfile.policy(now_unix)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BasicTlsClientProfile;

impl Profile for BasicTlsClientProfile {
    fn id(&self) -> &'static str {
        "ietf.tls-client-basic"
    }

    fn version(&self) -> &'static str {
        // RFC 5280 EKU registry; id-kp-clientAuth is RFC 5280 §4.2.1.12.
        "RFC 5280 §4.2.1.12"
    }

    /// `now_unix` carries the meaning stated on
    /// [`pkix_path::ValidationPolicy::new`]: the moment validity periods
    /// are evaluated at, not a selector for which rules apply. This impl
    /// passes it through and sets every other field unconditionally.
    fn policy(&self, now_unix: u64) -> ValidationPolicy {
        let mut p = ValidationPolicy::new(now_unix);
        // RFC 5280 §4.2.1.12: id-kp-clientAuth is the EKU value for TLS
        // client-authentication certificates.
        p.required_leaf_eku = Some(vec![ID_KP_CLIENT_AUTH]);
        p
    }

    fn policy_oids(&self) -> &[ObjectIdentifier] {
        &[]
    }
}

/// The baseline only, and the reason the obvious addition is absent.
///
/// A TLS *client* certificate's distinguishing shape rule would be "it
/// asserts `id-kp-clientAuth`". There is no RFC that says so. RFC 5280
/// §4.2.1.12 defines the OID and governs how an `extendedKeyUsage` that
/// is present is processed; it requires no certificate to carry any
/// particular purpose, and `id-kp-clientAuth` appears in it only as an
/// ASN.1 definition.
///
/// `rfc5280.cert.eku.server_auth` was written as if such a rule existed
/// — PKIX-s519 — and writing three more siblings in that shape would
/// have been three more lints citing a document that does not support
/// them. That lint no longer exists: the citation audit deleted it, and
/// the requirement it enforced is carried correctly by
/// `cabf.br.tls.eku.server_auth` against CA/B Forum BR §7.1.2.7.10.
///
/// So this profile carries the baseline and no EKU rule. A TLS client
/// profile's EKU requirement would have to come from a document that
/// states one; if that document is the forum's, the lint belongs in
/// `pkix-lint-cabf` beside its sibling rather than here.
impl pkix_lint::LintProfile for BasicTlsClientProfile {
    fn lints(&self) -> Vec<Box<dyn pkix_lint::Lint>> {
        rfc5280_baseline_lints()
    }

    fn lint_runner(&self) -> pkix_lint::LintRunner {
        pkix_lint::LintRunner::new(self.lints())
    }
}

/// Basic S/MIME profile (RFC 8551 §3 baseline).
///
/// The minimum structural constraints that any S/MIME end-entity certificate
/// must satisfy: `id-kp-emailProtection` Extended Key Usage and at least one
/// `rfc822Name` entry in the Subject Alternative Name extension.
///
/// **Not** a CA/B Forum profile: no validity caps, no key-size floors, no
/// signature-algorithm whitelist, no identity-tier policy OIDs. Those
/// constraints are CA/B Forum S/MIME BR overlay — see
/// [`pkix-profiles-cabf::SmimeMailboxValidated`][cabf-smime] for the BR overlay.
///
/// The free-function alias [`basic_smime_policy`] is equivalent to
/// `BasicSmimeProfile.policy(now_unix)`.
///
/// [cabf-smime]: https://docs.rs/pkix-profiles-cabf/latest/pkix_profiles_cabf/struct.SmimeMailboxValidated.html
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BasicSmimeProfile;

impl Profile for BasicSmimeProfile {
    fn id(&self) -> &'static str {
        "ietf.smime-basic"
    }

    fn version(&self) -> &'static str {
        "RFC 8551"
    }

    /// `now_unix` carries the meaning stated on
    /// [`pkix_path::ValidationPolicy::new`]: the moment validity periods
    /// are evaluated at, not a selector for which rules apply. This impl
    /// passes it through and sets every other field unconditionally.
    fn policy(&self, now_unix: u64) -> ValidationPolicy {
        let mut p = ValidationPolicy::new(now_unix);
        // RFC 8551 §3: id-kp-emailProtection is the EKU value for S/MIME.
        p.required_leaf_eku = Some(vec![ID_KP_EMAIL_PROTECTION]);
        // RFC 8551 §3: rfc822Name SAN is the standard identity binding for S/MIME.
        p.require_subject_alt_name = true;
        p.require_rfc822_san = true;
        p
    }

    fn policy_oids(&self) -> &[ObjectIdentifier] {
        &[]
    }
}

impl pkix_lint::LintProfile for BasicSmimeProfile {
    /// Return the canonical RFC-conformance lint set for a basic S/MIME cert.
    ///
    /// Bundles RFC 8551 + RFC 8398 + RFC 5280 baseline checks: SAN with at
    /// least one rfc822Name or SmtpUTF8Mailbox otherName (RFC 8398),
    /// id-kp-emailProtection EKU presence (RFC 8551 §3.3), rfc822Name /
    /// SmtpUTF8Mailbox equivalence when both are present (RFC 8398 §3),
    /// outer/inner signatureAlgorithm match (RFC 5280 §4.1), and
    /// serial-number length cap (RFC 5280 §4.1.2.2).    ///
    /// `rfc5280.cert.extensions.syntax` is in the bundle because the rest
    /// of it needs it (PKIX-64rb). Every lint here that reads an
    /// extension's contents returns `NotApplicable` when the extension
    /// does not decode, leaving the decode to that one lint; a bundle
    /// holding the readers and not the reporter would pass a certificate
    /// whose extension no parser accepts.
    ///
    /// Built per call; see [`pkix_lint::LintProfile::lints`] on why this
    /// is owned rather than a borrowed slice backed by a static.
    /// CA/B Forum S/MIME BR overlay lints are NOT included here — those would
    /// live on `pkix_profiles_cabf::SmimeMailboxValidated`'s `LintProfile` impl once
    /// a S/MIME BR lint module ships in `pkix-lint-cabf`.
    fn lints(&self) -> Vec<Box<dyn pkix_lint::Lint>> {
        let mut lints = rfc5280_baseline_lints();
        lints.extend([
            Box::new(pkix_lint::email_identity::Rfc8550SmimeSanLint) as Box<dyn pkix_lint::Lint>,
            Box::new(pkix_lint::email_identity::Rfc8551EkuEmailProtectionLint),
            Box::new(pkix_lint::email_identity::Rfc9598SmtpUtf8LocalPartLint),
            Box::new(pkix_lint::email_identity::Rfc9598SmtpUtf8DomainALabelLint),
        ]);
        lints
    }

    fn lint_runner(&self) -> pkix_lint::LintRunner {
        pkix_lint::LintRunner::new(self.lints())
    }
}

/// Basic code-signing end-entity profile (RFC 5280 + id-kp-codeSigning EKU).
///
/// The minimum structural constraint that any code-signing end-entity
/// certificate must satisfy: the `id-kp-codeSigning` Extended Key Usage
/// (1.3.6.1.5.5.7.3.3). Code-signing certificates do not carry a
/// caller-supplied identity target (no hostname, no mailbox), so there is
/// no SAN requirement.
///
/// **Not** a CA/B Forum profile: no validity caps, no key-size floors, no
/// timestamp-counter-signature requirement, no signature-algorithm
/// whitelist. Those constraints are CA/B Forum Code Signing BR overlay —
/// see [`pkix-profiles-cabf::CodeSigningProfile`][cabf-cs] for the BR overlay.
///
/// The free-function alias [`basic_code_signing_policy`] is equivalent to
/// `BasicCodeSigningProfile.policy(now_unix)`.
///
/// [cabf-cs]: https://docs.rs/pkix-profiles-cabf/latest/pkix_profiles_cabf/struct.CodeSigningProfile.html
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BasicCodeSigningProfile;

impl Profile for BasicCodeSigningProfile {
    fn id(&self) -> &'static str {
        "ietf.code-signing-basic"
    }

    fn version(&self) -> &'static str {
        // RFC 5280 EKU registry; id-kp-codeSigning has no separate spec doc.
        "RFC 5280 §4.2.1.12"
    }

    /// `now_unix` carries the meaning stated on
    /// [`pkix_path::ValidationPolicy::new`]: the moment validity periods
    /// are evaluated at, not a selector for which rules apply. This impl
    /// passes it through and sets every other field unconditionally.
    fn policy(&self, now_unix: u64) -> ValidationPolicy {
        let mut p = ValidationPolicy::new(now_unix);
        // RFC 5280 §4.2.1.12 + IANA registry: id-kp-codeSigning is the
        // EKU value for code-signing certificates.
        p.required_leaf_eku = Some(vec![ID_KP_CODE_SIGNING]);
        p
    }

    fn policy_oids(&self) -> &[ObjectIdentifier] {
        &[]
    }
}

/// The baseline only. See [`BasicTlsClientProfile`]'s note: the
/// `id-kp-codeSigning` requirement has no RFC behind it either, and
/// PKIX-s519 holds what to do about the sibling that pretends
/// otherwise.
///
/// Code-signing EKU rules do exist in CA/B Forum's Code Signing
/// Baseline Requirements, and those belong in a `pkix-profiles-cabf`
/// overlay rather than here — this crate's profiles are RFC-only by
/// intent.
impl pkix_lint::LintProfile for BasicCodeSigningProfile {
    fn lints(&self) -> Vec<Box<dyn pkix_lint::Lint>> {
        rfc5280_baseline_lints()
    }

    fn lint_runner(&self) -> pkix_lint::LintRunner {
        pkix_lint::LintRunner::new(self.lints())
    }
}

/// Basic Time Stamping Authority (TSA) end-entity profile
/// (RFC 3161 + `id-kp-timeStamping` EKU).
///
/// The minimum structural constraint that any TSA end-entity certificate
/// must satisfy is the `id-kp-timeStamping` Extended Key Usage
/// (1.3.6.1.5.5.7.3.8). This profile sets `required_leaf_eku` to enforce
/// presence; RFC 3161 §2.3 additionally requires that the EKU extension
/// be **critical** and contain **only** `id-kp-timeStamping`, which
/// `pkix_chain::verify_time_stamper` enforces post-validation (the
/// presence check is sufficient for the profile-level requirement).
///
/// The free-function alias [`basic_time_stamping_policy`] is equivalent
/// to `BasicTimeStampingProfile.policy(now_unix)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BasicTimeStampingProfile;

impl Profile for BasicTimeStampingProfile {
    fn id(&self) -> &'static str {
        "ietf.time-stamping-basic"
    }

    fn version(&self) -> &'static str {
        "RFC 3161 §2.3"
    }

    /// `now_unix` carries the meaning stated on
    /// [`pkix_path::ValidationPolicy::new`]: the moment validity periods
    /// are evaluated at, not a selector for which rules apply. This impl
    /// passes it through and sets every other field unconditionally.
    fn policy(&self, now_unix: u64) -> ValidationPolicy {
        let mut p = ValidationPolicy::new(now_unix);
        // RFC 3161 §2.3: id-kp-timeStamping is the EKU value for TSA
        // certificates. The critical-and-sole rule is enforced at the
        // wrapper layer (verify_time_stamper) because ValidationPolicy
        // does not currently express EKU criticality or singularity.
        p.required_leaf_eku = Some(vec![ID_KP_TIME_STAMPING]);
        p
    }

    fn policy_oids(&self) -> &[ObjectIdentifier] {
        &[]
    }
}

/// The baseline only, with a real citation available for more.
///
/// Unlike the EKU rules for TLS client and code signing, this one has a
/// document: RFC 3161 §2.3 requires a TSA certificate to carry the
/// `extendedKeyUsage` extension with `id-kp-timeStamping` as its **sole**
/// purpose, and marked critical.
///
/// That rule is already enforced, by
/// `pkix_chain::verify_time_stamper`, which refuses a certificate
/// failing it. A lint for it would be worth having — it would catch the
/// fault at issuance rather than at use — but it must cite RFC 3161 and
/// agree exactly with the verifier, since two layers disagreeing about
/// a sole-purpose rule is worse than one layer checking it. Filed
/// rather than guessed at.
impl pkix_lint::LintProfile for BasicTimeStampingProfile {
    fn lints(&self) -> Vec<Box<dyn pkix_lint::Lint>> {
        rfc5280_baseline_lints()
    }

    fn lint_runner(&self) -> pkix_lint::LintRunner {
        pkix_lint::LintRunner::new(self.lints())
    }
}

/// Basic OCSP responder end-entity profile
/// (RFC 6960 §4.2.2.2 + `id-kp-OCSPSigning` EKU).
///
/// The minimum structural constraint that any delegated OCSP responder
/// end-entity certificate must satisfy is the `id-kp-OCSPSigning`
/// Extended Key Usage (1.3.6.1.5.5.7.3.9). RFC 6960 §4.2.2.2
/// additionally requires that the responder cert be signed by the same
/// CA whose certs the responder asserts revocation status on; that
/// **delegation** check is enforced at the wrapper layer
/// (`pkix_chain::verify_ocsp_responder`) — the profile alone guarantees
/// only EKU presence.
///
/// This profile targets the **delegated** responder case. The
/// CA-direct case (the issuing CA signs OCSP responses with its own
/// CA key, no separate responder cert) is not an OCSP-responder
/// validation problem at the API surface — callers in that case
/// validate the CA cert itself with `pkix_chain::verify_chain`. See
/// `pkix_chain::verify_ocsp_responder` rustdoc for a worked example.
///
/// No SAN requirement: an OCSP responder cert has no caller-supplied
/// identity target.
///
/// The free-function alias [`basic_ocsp_responder_policy`] is
/// equivalent to `BasicOcspResponderProfile.policy(now_unix)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BasicOcspResponderProfile;

impl Profile for BasicOcspResponderProfile {
    fn id(&self) -> &'static str {
        "ietf.ocsp-responder-basic"
    }

    fn version(&self) -> &'static str {
        "RFC 6960 §4.2.2.2"
    }

    /// `now_unix` carries the meaning stated on
    /// [`pkix_path::ValidationPolicy::new`]: the moment validity periods
    /// are evaluated at, not a selector for which rules apply. This impl
    /// passes it through and sets every other field unconditionally.
    fn policy(&self, now_unix: u64) -> ValidationPolicy {
        let mut p = ValidationPolicy::new(now_unix);
        // RFC 6960 §4.2.2.2: id-kp-OCSPSigning is the EKU value for
        // delegated OCSP responder certificates. The delegation check
        // (responder cert signed by the same issuer whose status it
        // asserts) is enforced at the wrapper layer because it
        // requires a caller-supplied `issuer` argument that
        // ValidationPolicy cannot carry.
        p.required_leaf_eku = Some(vec![ID_KP_OCSP_SIGNING]);
        p
    }

    fn policy_oids(&self) -> &[ObjectIdentifier] {
        &[]
    }
}

/// The baseline only, with a real citation available for more.
///
/// RFC 6960 §4.2.2.2 requires a delegated OCSP responder's certificate
/// to carry `id-kp-OCSPSigning` in its `extendedKeyUsage` — so unlike
/// the TLS-client and code-signing cases, this EKU rule does have a
/// document behind it, and a lint for it should cite RFC 6960 rather
/// than RFC 5280.
///
/// `pkix_chain::verify_ocsp_responder_chain` already applies the rule
/// at use. The same caution as [`BasicTimeStampingProfile`] applies: a
/// lint and a verifier that disagree about a delegation rule are worse
/// than one place checking it, so the lint wants writing deliberately.
impl pkix_lint::LintProfile for BasicOcspResponderProfile {
    fn lints(&self) -> Vec<Box<dyn pkix_lint::Lint>> {
        rfc5280_baseline_lints()
    }

    fn lint_runner(&self) -> pkix_lint::LintRunner {
        pkix_lint::LintRunner::new(self.lints())
    }
}

// ---------------------------------------------------------------------------
// Free-function convenience aliases
// ---------------------------------------------------------------------------

/// Return a plain RFC 5280 [`ValidationPolicy`] with no additions.
///
/// This is a convenience alias for `Rfc5280Profile.policy(now_unix)`.
///
/// `now_unix` is the moment validity periods are evaluated at, not a
/// selector for which version of the rules applies; see the crate-level
/// note and [`pkix_path::ValidationPolicy::new`].
#[must_use]
pub fn rfc5280_policy(now_unix: u64) -> ValidationPolicy {
    Rfc5280Profile.policy(now_unix)
}

/// Return a [`ValidationPolicy`] for basic TLS server-certificate validation
/// (RFC 5280 + RFC 6125 + `id-kp-serverAuth` EKU).
///
/// Convenience alias for `BasicTlsProfile.policy(now_unix)`.
///
/// # Constraints enforced
///
/// | Field | Value | Normative reference |
/// |-------|-------|---------------------|
/// | `require_subject_alt_name` | true | RFC 6125 §6 |
/// | `required_leaf_eku` | `id-kp-serverAuth` (1.3.6.1.5.5.7.3.1) | RFC 5280 §4.2.1.12 |
///
/// No CA/B Forum-specific constraints (validity caps, key-size floors,
/// signature-algorithm whitelist, path-length caps). Use
/// `pkix-profiles-cabf::web_pki_policy` for the BR overlay.
///
/// `now_unix` is the moment validity periods are evaluated at, not a
/// selector for which version of the rules applies; see the crate-level
/// note and [`pkix_path::ValidationPolicy::new`].
#[must_use]
pub fn basic_tls_policy(now_unix: u64) -> ValidationPolicy {
    BasicTlsProfile.policy(now_unix)
}

/// [`ValidationPolicy`] for MTA-to-MTA SMTP DANE, equivalent to
/// `BasicSmtpMtaProfile.policy(now_unix)`.
///
/// Plain RFC 5280: no SAN requirement, no EKU requirement. See
/// [`BasicSmtpMtaProfile`] for why both are omitted.
///
/// `now_unix` is the moment validity periods are evaluated at, not a
/// selector for which version of the rules applies; see the crate-level
/// note and [`pkix_path::ValidationPolicy::new`].
#[must_use]
pub fn basic_smtp_mta_policy(now_unix: u64) -> ValidationPolicy {
    BasicSmtpMtaProfile.policy(now_unix)
}

/// Return a [`ValidationPolicy`] for basic TLS client-certificate validation
/// (RFC 5280 + `id-kp-clientAuth` EKU).
///
/// Convenience alias for `BasicTlsClientProfile.policy(now_unix)`.
///
/// # Constraints enforced
///
/// | Field | Value | Normative reference |
/// |-------|-------|---------------------|
/// | `required_leaf_eku` | `id-kp-clientAuth` (1.3.6.1.5.5.7.3.2) | RFC 5280 §4.2.1.12 |
///
/// Unlike [`basic_tls_policy`], this does NOT set
/// `require_subject_alt_name`. Client-auth deployments commonly read
/// the identity from the Subject DN rather than the SAN; callers that
/// want SAN-bound identity binding pass an explicit `ServerName` or
/// `MailboxName` to `pkix_chain::verify_tls_client_dns` /
/// `verify_tls_client_mailbox`.
///
/// `now_unix` is the moment validity periods are evaluated at, not a
/// selector for which version of the rules applies; see the crate-level
/// note and [`pkix_path::ValidationPolicy::new`].
#[must_use]
pub fn basic_tls_client_policy(now_unix: u64) -> ValidationPolicy {
    BasicTlsClientProfile.policy(now_unix)
}

/// Return a [`ValidationPolicy`] for basic S/MIME end-entity validation
/// (RFC 8551 §3 baseline).
///
/// Convenience alias for `BasicSmimeProfile.policy(now_unix)`.
///
/// # Constraints enforced
///
/// | Field | Value | Normative reference |
/// |-------|-------|---------------------|
/// | `required_leaf_eku` | `id-kp-emailProtection` (1.3.6.1.5.5.7.3.4) | RFC 8551 §3 |
/// | `require_subject_alt_name` | true | RFC 8551 §3 |
/// | `require_rfc822_san` | true | RFC 8551 §3 |
///
/// No CA/B Forum S/MIME BR-specific constraints. Use
/// `pkix-profiles-cabf::smime_mailbox_policy` for the BR overlay (which adds validity
/// cap, key-size floor, signature-algorithm whitelist, and path-length cap).
///
/// `now_unix` is the moment validity periods are evaluated at, not a
/// selector for which version of the rules applies; see the crate-level
/// note and [`pkix_path::ValidationPolicy::new`].
#[must_use]
pub fn basic_smime_policy(now_unix: u64) -> ValidationPolicy {
    BasicSmimeProfile.policy(now_unix)
}

/// Return a [`ValidationPolicy`] for basic code-signing end-entity validation
/// (RFC 5280 + `id-kp-codeSigning` EKU).
///
/// Convenience alias for `BasicCodeSigningProfile.policy(now_unix)`.
///
/// # Constraints enforced
///
/// | Field | Value | Normative reference |
/// |-------|-------|---------------------|
/// | `required_leaf_eku` | `id-kp-codeSigning` (1.3.6.1.5.5.7.3.3) | RFC 5280 §4.2.1.12 |
///
/// No CA/B Forum Code Signing BR-specific constraints. Use
/// `pkix-profiles-cabf::code_signing_policy` for the BR overlay.
///
/// `now_unix` is the moment validity periods are evaluated at, not a
/// selector for which version of the rules applies; see the crate-level
/// note and [`pkix_path::ValidationPolicy::new`].
#[must_use]
pub fn basic_code_signing_policy(now_unix: u64) -> ValidationPolicy {
    BasicCodeSigningProfile.policy(now_unix)
}

/// Return a [`ValidationPolicy`] for basic Time Stamping Authority validation
/// (RFC 3161 + `id-kp-timeStamping` EKU).
///
/// Convenience alias for `BasicTimeStampingProfile.policy(now_unix)`.
///
/// # Constraints enforced
///
/// | Field | Value | Normative reference |
/// |-------|-------|---------------------|
/// | `required_leaf_eku` | `id-kp-timeStamping` (1.3.6.1.5.5.7.3.8) | RFC 3161 §2.3 |
///
/// RFC 3161 §2.3's additional constraint that the EKU extension be
/// critical and contain only `id-kp-timeStamping` is enforced at the
/// wrapper layer (`pkix_chain::verify_time_stamper`); the profile alone
/// guarantees only EKU presence.
///
/// `now_unix` is the moment validity periods are evaluated at, not a
/// selector for which version of the rules applies; see the crate-level
/// note and [`pkix_path::ValidationPolicy::new`].
#[must_use]
pub fn basic_time_stamping_policy(now_unix: u64) -> ValidationPolicy {
    BasicTimeStampingProfile.policy(now_unix)
}

/// Return a [`ValidationPolicy`] for basic OCSP-responder validation
/// (RFC 6960 §4.2.2.2 + `id-kp-OCSPSigning` EKU).
///
/// Convenience alias for `BasicOcspResponderProfile.policy(now_unix)`.
///
/// # Constraints enforced
///
/// | Field | Value | Normative reference |
/// |-------|-------|---------------------|
/// | `required_leaf_eku` | `id-kp-OCSPSigning` (1.3.6.1.5.5.7.3.9) | RFC 6960 §4.2.2.2 |
///
/// RFC 6960 §4.2.2.2's delegation requirement (responder cert signed
/// by the same issuer whose status it asserts) and §4.2.2.2.1
/// `id-pkix-ocsp-nocheck` handling are enforced at the wrapper layer
/// (`pkix_chain::verify_ocsp_responder`); the profile alone guarantees
/// only EKU presence.
///
/// `now_unix` is the moment validity periods are evaluated at, not a
/// selector for which version of the rules applies; see the crate-level
/// note and [`pkix_path::ValidationPolicy::new`].
#[must_use]
pub fn basic_ocsp_responder_policy(now_unix: u64) -> ValidationPolicy {
    BasicOcspResponderProfile.policy(now_unix)
}

// ---------------------------------------------------------------------------
// Shape-check convenience aliases (PKIX-9vnx.9.2)
//
// One-line wrappers over `pkix_lint::check_shape(cert, SubjectKind::Leaf,
// now_unix, &<Profile>)` for each Basic*Profile that ships a LintProfile
// impl. Sister aliases for the CA/B Forum BR overlays live in
// `pkix-profiles-cabf` (`check_web_pki_shape`, `check_smime_mailbox_shape`,
// `check_code_signing_shape`).
// ---------------------------------------------------------------------------

/// Run the [`BasicTlsProfile`] lint set against a single TLS server
/// certificate as a fast structural shape check.
///
/// Returns `Ok(())` when no `Error`/`Fatal` findings are produced; returns
/// `Err(findings)` with the complete `Vec<Finding>` from
/// [`pkix_lint::LintRunner::run_cert`] otherwise. The returned list may
/// include `Warn` findings alongside the failing ones — callers can filter
/// as they need.
///
/// Convenience alias for
/// `pkix_lint::check_shape(cert, pkix_lint::SubjectKind::Leaf, now_unix, &BasicTlsProfile)`.
///
/// # Constraints checked
///
/// See [`BasicTlsProfile`]'s `LintProfile` impl. The bundle covers
/// RFC 5280 plus RFC 6125 baseline checks: SAN presence,
/// id-kp-serverAuth EKU, subscriber-cert non-CA basicConstraints,
/// SAN-when-empty-Subject, signatureAlgorithm match, and serial-number
/// length cap.
///
/// CA/B Forum TLS BR overlay constraints (SHA-1 prohibition, RSA
/// min-key-size, SC-081 phased validity caps, etc.) are NOT checked here.
/// For BR-overlay shape checks use
/// `pkix_profiles_cabf::check_web_pki_shape`.
///
/// # Layered semantics
///
/// This is a single-cert, no-chain, no-signature-verification structural
/// check. Use [`pkix_path::validate_path`] for full RFC 5280 §6 path
/// validation including signature checks.
///
/// # Errors
///
/// Both arms carry the complete lint runner output — `Err` when any
/// cert-scope lint records an `Error` or `Fatal` finding, `Ok`
/// otherwise — including `Warn`, `Pass` and `NotApplicable` entries. See
/// [`pkix_lint::check_shape`] for why the passing arm carries them too.
pub fn check_basic_tls_shape(
    cert: &x509_cert::Certificate,
    now_unix: u64,
) -> Result<Vec<pkix_lint::Finding>, Vec<pkix_lint::Finding>> {
    pkix_lint::check_shape(
        cert,
        pkix_lint::SubjectKind::Leaf,
        now_unix,
        &BasicTlsProfile,
    )
}

/// Run the [`BasicSmimeProfile`] lint set against a single S/MIME end-entity
/// certificate as a fast structural shape check.
///
/// Returns `Ok(())` when no `Error`/`Fatal` findings are produced; returns
/// `Err(findings)` with the complete `Vec<Finding>` from
/// [`pkix_lint::LintRunner::run_cert`] otherwise.
///
/// Convenience alias for
/// `pkix_lint::check_shape(cert, pkix_lint::SubjectKind::Leaf, now_unix, &BasicSmimeProfile)`.
///
/// # Constraints checked
///
/// See [`BasicSmimeProfile`]'s `LintProfile` impl. The bundle covers
/// RFC 8551 plus RFC 8398 plus RFC 5280 baseline checks:
/// rfc822Name / SmtpUTF8Mailbox SAN presence (RFC 8398),
/// id-kp-emailProtection EKU (RFC 8551 §3.3),
/// rfc822Name / SmtpUTF8Mailbox equivalence (RFC 8398 §3),
/// signatureAlgorithm match, and serial-number length cap.
///
/// No CA/B Forum S/MIME BR overlay checks (no S/MIME BR lint module ships
/// in `pkix-lint-cabf` yet).
///
/// # Layered semantics
///
/// This is a single-cert, no-chain, no-signature-verification structural
/// check. Use [`pkix_path::validate_path`] for full path validation.
///
/// # Errors
///
/// Both arms carry the complete lint runner output — `Err` when any
/// cert-scope lint records an `Error` or `Fatal` finding, `Ok`
/// otherwise. See [`pkix_lint::check_shape`].
pub fn check_basic_smime_shape(
    cert: &x509_cert::Certificate,
    now_unix: u64,
) -> Result<Vec<pkix_lint::Finding>, Vec<pkix_lint::Finding>> {
    pkix_lint::check_shape(
        cert,
        pkix_lint::SubjectKind::Leaf,
        now_unix,
        &BasicSmimeProfile,
    )
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use pkix_path::{EcdsaP256Verifier, TrustAnchor};
    use x509_cert::Certificate;

    // Reuse the policy-checks fixtures from pkix-path's fixture directory.
    // Test time: 2026-06-01T00:00:00Z = 1_780_272_000 unix seconds.
    // All fixtures have NOT_BEFORE=2026-01-01 and are valid at this time.
    const NOW: u64 = 1_780_272_000;

    fn load(bytes: &[u8]) -> Certificate {
        Certificate::from_der(bytes).expect("valid DER fixture")
    }

    // -----------------------------------------------------------------------
    // Profile trait identity tests
    // -----------------------------------------------------------------------

    #[test]
    fn profile_ids_are_stable() {
        assert_eq!(Rfc5280Profile.id(), "ietf.rfc5280");
        assert_eq!(BasicTlsProfile.id(), "ietf.tls-basic");
        assert_eq!(BasicTlsClientProfile.id(), "ietf.tls-client-basic");
        assert_eq!(BasicSmimeProfile.id(), "ietf.smime-basic");
        assert_eq!(BasicCodeSigningProfile.id(), "ietf.code-signing-basic");
        assert_eq!(BasicTimeStampingProfile.id(), "ietf.time-stamping-basic");
        assert_eq!(BasicOcspResponderProfile.id(), "ietf.ocsp-responder-basic");
        assert_eq!(BasicSmtpMtaProfile.id(), "ietf.smtp-mta-dane");
    }

    #[test]
    fn profile_policy_sets_correct_timestamp() {
        assert_eq!(Rfc5280Profile.policy(NOW).current_time_unix, NOW);
        assert_eq!(BasicTlsProfile.policy(NOW).current_time_unix, NOW);
        assert_eq!(BasicTlsClientProfile.policy(NOW).current_time_unix, NOW);
        assert_eq!(BasicSmimeProfile.policy(NOW).current_time_unix, NOW);
        assert_eq!(BasicCodeSigningProfile.policy(NOW).current_time_unix, NOW);
        assert_eq!(BasicTimeStampingProfile.policy(NOW).current_time_unix, NOW);
        assert_eq!(BasicOcspResponderProfile.policy(NOW).current_time_unix, NOW);
    }

    #[test]
    fn basic_tls_client_policy_requires_client_auth_eku() {
        let p = BasicTlsClientProfile.policy(NOW);
        let eku = p.required_leaf_eku.expect("EKU must be required");
        assert_eq!(eku.len(), 1, "exactly one EKU expected");
        assert_eq!(eku[0], ID_KP_CLIENT_AUTH);
        // No SAN requirement: client-auth deployments commonly carry the
        // identity in the Subject DN rather than a SAN. The wrapper layer
        // (verify_tls_client_dns / verify_tls_client_mailbox) handles
        // caller-supplied SAN binding independently.
        assert!(
            !p.require_subject_alt_name,
            "BasicTlsClientProfile must not require SAN (unlike BasicTlsProfile)"
        );
        assert!(!p.require_rfc822_san);
    }

    /// OID pin: `id-kp-clientAuth` is `1.3.6.1.5.5.7.3.2` per RFC 5280
    /// §4.2.1.12. Locks the OID against accidental drift.
    #[test]
    fn id_kp_client_auth_oid_pinned() {
        assert_eq!(
            ID_KP_CLIENT_AUTH.to_string(),
            "1.3.6.1.5.5.7.3.2",
            "id-kp-clientAuth OID must match RFC 5280 §4.2.1.12"
        );
    }

    #[test]
    fn basic_code_signing_policy_requires_code_signing_eku() {
        let p = BasicCodeSigningProfile.policy(NOW);
        let eku = p.required_leaf_eku.expect("EKU must be required");
        assert_eq!(eku.len(), 1, "exactly one EKU expected");
        assert_eq!(eku[0], ID_KP_CODE_SIGNING);
        // No SAN requirement (code signing has no caller-supplied identity).
        assert!(!p.require_subject_alt_name);
        assert!(!p.require_rfc822_san);
    }

    #[test]
    fn basic_time_stamping_policy_requires_time_stamping_eku() {
        let p = BasicTimeStampingProfile.policy(NOW);
        let eku = p.required_leaf_eku.expect("EKU must be required");
        assert_eq!(eku.len(), 1, "exactly one EKU expected");
        assert_eq!(eku[0], ID_KP_TIME_STAMPING);
        // No SAN requirement (TSA cert has no caller-supplied identity).
        assert!(!p.require_subject_alt_name);
        assert!(!p.require_rfc822_san);
    }

    #[test]
    fn basic_ocsp_responder_policy_requires_ocsp_signing_eku() {
        let p = BasicOcspResponderProfile.policy(NOW);
        let eku = p.required_leaf_eku.expect("EKU must be required");
        assert_eq!(eku.len(), 1, "exactly one EKU expected");
        assert_eq!(eku[0], ID_KP_OCSP_SIGNING);
        // No SAN requirement (OCSP responder cert has no caller-supplied
        // identity target).
        assert!(!p.require_subject_alt_name);
        assert!(!p.require_rfc822_san);
    }

    /// OID pin: `id-kp-OCSPSigning` is `1.3.6.1.5.5.7.3.9` per RFC 6960
    /// §4.2.2.2. Locks the OID against accidental drift.
    #[test]
    fn id_kp_ocsp_signing_oid_pinned() {
        assert_eq!(
            ID_KP_OCSP_SIGNING.to_string(),
            "1.3.6.1.5.5.7.3.9",
            "id-kp-OCSPSigning OID must match RFC 6960 §4.2.2.2"
        );
    }

    #[test]
    fn profile_policy_matches_free_function() {
        let via_trait = Rfc5280Profile.policy(NOW);
        let via_fn = rfc5280_policy(NOW);
        assert_eq!(
            via_trait, via_fn,
            "Rfc5280Profile.policy and rfc5280_policy must agree"
        );

        let via_trait = BasicTlsProfile.policy(NOW);
        let via_fn = basic_tls_policy(NOW);
        assert_eq!(
            via_trait, via_fn,
            "BasicTlsProfile.policy and basic_tls_policy must agree"
        );

        let via_trait = BasicTlsClientProfile.policy(NOW);
        let via_fn = basic_tls_client_policy(NOW);
        assert_eq!(
            via_trait, via_fn,
            "BasicTlsClientProfile.policy and basic_tls_client_policy must agree"
        );

        let via_trait = BasicSmimeProfile.policy(NOW);
        let via_fn = basic_smime_policy(NOW);
        assert_eq!(
            via_trait, via_fn,
            "BasicSmimeProfile.policy and basic_smime_policy must agree"
        );

        let via_trait = BasicCodeSigningProfile.policy(NOW);
        let via_fn = basic_code_signing_policy(NOW);
        assert_eq!(
            via_trait, via_fn,
            "BasicCodeSigningProfile.policy and basic_code_signing_policy must agree"
        );

        let via_trait = BasicTimeStampingProfile.policy(NOW);
        let via_fn = basic_time_stamping_policy(NOW);
        assert_eq!(
            via_trait, via_fn,
            "BasicTimeStampingProfile.policy and basic_time_stamping_policy must agree"
        );

        let via_trait = BasicOcspResponderProfile.policy(NOW);
        let via_fn = basic_ocsp_responder_policy(NOW);
        assert_eq!(
            via_trait, via_fn,
            "BasicOcspResponderProfile.policy and basic_ocsp_responder_policy must agree"
        );
    }

    // -----------------------------------------------------------------------
    // Rfc5280Profile basic sanity
    // -----------------------------------------------------------------------

    #[test]
    fn rfc5280_policy_has_no_constraints() {
        let p = rfc5280_policy(NOW);
        assert!(
            p.max_validity_secs.is_none(),
            "rfc5280_policy must not set max_validity_secs"
        );
        assert!(
            p.allowed_signature_algs.is_none(),
            "rfc5280_policy must not set allowed_signature_algs"
        );
        assert!(
            p.min_rsa_key_bits.is_none(),
            "rfc5280_policy must not set min_rsa_key_bits"
        );
        assert!(
            !p.require_subject_alt_name,
            "rfc5280_policy must not require SAN"
        );
        assert!(
            p.required_leaf_eku.is_none(),
            "rfc5280_policy must not set required_leaf_eku"
        );
    }

    // -----------------------------------------------------------------------
    // BasicTlsProfile field-value checks
    //
    // Oracle: RFC 5280 §4.2.1.12 + RFC 6125 §6 specify these requirements.
    // Asserting the returned struct matches the standards-body text.
    // -----------------------------------------------------------------------

    #[test]
    fn basic_tls_policy_requires_san() {
        let p = basic_tls_policy(NOW);
        assert!(
            p.require_subject_alt_name,
            "basic_tls_policy: require_subject_alt_name must be true (RFC 9525 §4.1 rule 1)"
        );
    }

    /// `basic_tls_policy` requires no EKU, and the absence is the point.
    ///
    /// This asserted the opposite until the citation audit. No IETF
    /// document requires a TLS server certificate to carry any
    /// `extendedKeyUsage` purpose: RFC 5280 §4.2.1.12 makes the
    /// extension optional and governs only the processing of one
    /// already present, RFC 8446 defines EKU *matching* against a
    /// request rather than a carriage requirement, and RFC 5246 does
    /// not mention it. The rule belongs to CA/B Forum BR §7.1.2.7.10
    /// and so to `pkix_profiles_cabf::WebPkiProfile`.
    ///
    /// The audit caught the lint and this crate's prose and missed the
    /// policy, so the claim went on being enforced after it stopped
    /// being documented -- which is why this test now pins the absence
    /// rather than leaving it unasserted. (PKIX-s519)
    #[test]
    fn basic_tls_policy_requires_no_eku() {
        let p = basic_tls_policy(NOW);
        assert!(
            p.required_leaf_eku.is_none(),
            "basic_tls_policy must require no EKU: no RFC states one, and \
             the forum's rule belongs to WebPkiProfile; got {:?}",
            p.required_leaf_eku
        );
    }

    #[test]
    fn basic_tls_policy_has_no_cabf_constraints() {
        // The whole point of BasicTlsProfile: no CA/B Forum overlay.
        let p = basic_tls_policy(NOW);
        assert!(
            p.max_validity_secs.is_none(),
            "basic_tls_policy must not set max_validity_secs (CA/B Forum overlay)"
        );
        assert!(
            p.allowed_signature_algs.is_none(),
            "basic_tls_policy must not set allowed_signature_algs (CA/B Forum overlay)"
        );
        assert!(
            p.min_rsa_key_bits.is_none(),
            "basic_tls_policy must not set min_rsa_key_bits (CA/B Forum overlay)"
        );
    }

    /// Oracle: webpki-self-signed-365d.der — 365 days, self-signed, SAN, serverAuth EKU.
    /// Without CA/B Forum overlay, any validity period is accepted.
    #[test]
    fn basic_tls_conforming_cert_passes() {
        let cert = load(include_bytes!(
            "../../pkix-path/tests/fixtures/policy-checks/webpki-self-signed-365d.der"
        ));
        let anchors =
            [TrustAnchor::from_cert(cert.clone()).expect("fixture CA is a usable trust anchor")];
        pkix_path::validate_path(
            &[cert],
            &anchors,
            &basic_tls_policy(NOW),
            &EcdsaP256Verifier,
        )
        .expect("self-signed cert with SAN and serverAuth EKU must pass basic_tls_policy");
    }

    /// A cert with `emailProtection` (not `serverAuth`) must be rejected.
    #[test]
    fn basic_tls_wrong_eku_rejected() {
        let cert = load(include_bytes!(
            "../../pkix-path/tests/fixtures/policy-checks/webpki-self-signed-365d.der"
        ));
        let anchors =
            [TrustAnchor::from_cert(cert.clone()).expect("fixture CA is a usable trust anchor")];
        let mut policy = basic_tls_policy(NOW);
        policy.required_leaf_eku = Some(vec![ID_KP_EMAIL_PROTECTION]);
        assert!(
            matches!(
                pkix_path::validate_path(&[cert], &anchors, &policy, &EcdsaP256Verifier),
                Err(pkix_path::Error::MissingEku)
            ),
            "cert with serverAuth (not emailProtection) EKU must be rejected"
        );
    }

    // -----------------------------------------------------------------------
    // BasicSmimeProfile field-value checks
    //
    // Oracle: RFC 8551 §3 specifies these requirements.
    // -----------------------------------------------------------------------

    #[test]
    fn basic_smime_policy_requires_email_protection_eku() {
        let p = basic_smime_policy(NOW);
        let ekus = p.required_leaf_eku.as_deref().unwrap_or(&[]);
        assert!(
            ekus.contains(&ID_KP_EMAIL_PROTECTION),
            "basic_smime_policy: required_leaf_eku must contain id-kp-emailProtection"
        );
    }

    #[test]
    fn basic_smime_policy_requires_rfc822_san() {
        let p = basic_smime_policy(NOW);
        assert!(
            p.require_subject_alt_name,
            "basic_smime_policy: require_subject_alt_name must be true"
        );
        assert!(
            p.require_rfc822_san,
            "basic_smime_policy: require_rfc822_san must be true (RFC 8551 §3)"
        );
    }

    #[test]
    fn basic_smime_policy_has_no_cabf_constraints() {
        let p = basic_smime_policy(NOW);
        assert!(
            p.max_validity_secs.is_none(),
            "basic_smime_policy must not set max_validity_secs (CA/B Forum overlay)"
        );
        assert!(
            p.allowed_signature_algs.is_none(),
            "basic_smime_policy must not set allowed_signature_algs (CA/B Forum overlay)"
        );
        assert!(
            p.min_rsa_key_bits.is_none(),
            "basic_smime_policy must not set min_rsa_key_bits (CA/B Forum overlay)"
        );
    }

    /// Oracle: smime-self-signed-365d.der has SAN=rfc822Name:test@example.com
    /// and emailProtection EKU.
    #[test]
    fn basic_smime_conforming_cert_passes() {
        let cert = load(include_bytes!(
            "../../pkix-path/tests/fixtures/policy-checks/smime-self-signed-365d.der"
        ));
        let anchors =
            [TrustAnchor::from_cert(cert.clone()).expect("fixture CA is a usable trust anchor")];
        pkix_path::validate_path(
            &[cert],
            &anchors,
            &basic_smime_policy(NOW),
            &EcdsaP256Verifier,
        )
        .expect("cert with rfc822Name SAN and emailProtection EKU must pass basic_smime_policy");
    }

    /// Cert with dNSName-only SAN must fail with MissingRfc822San.
    #[test]
    fn basic_smime_dnsname_only_san_fails() {
        let cert = load(include_bytes!(
            "../../pkix-path/tests/fixtures/policy-checks/webpki-self-signed-365d.der"
        ));
        let anchors =
            [TrustAnchor::from_cert(cert.clone()).expect("fixture CA is a usable trust anchor")];
        let mut policy = basic_smime_policy(NOW);
        // webpki-self-signed-365d has serverAuth EKU; override required EKU to serverAuth
        // so the EKU check passes and the rfc822Name SAN type check fires.
        // Declared here rather than at module scope: no profile in this
        // crate requires an EKU any more, so a module-level constant
        // would be dead code. This test overrides the policy to make a
        // different check fire, which is the only remaining use.
        const ID_KP_SERVER_AUTH: ObjectIdentifier =
            ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");
        policy.required_leaf_eku = Some(vec![ID_KP_SERVER_AUTH]);
        assert!(
            matches!(
                pkix_path::validate_path(&[cert], &anchors, &policy, &EcdsaP256Verifier),
                Err(pkix_path::Error::MissingRfc822San)
            ),
            "cert with dNSName-only SAN must fail basic_smime_policy with MissingRfc822San"
        );
    }

    // -----------------------------------------------------------------------
    // BasicSmtpMtaProfile (RFC 7672 SMTP DANE)
    // -----------------------------------------------------------------------

    /// The two constraints that distinguish this profile are both *absences*,
    /// so they are asserted directly: a later edit adding either would break
    /// SMTP DANE in a way no other test here would catch.
    #[test]
    fn basic_smtp_mta_policy_requires_neither_san_nor_eku() {
        let p = basic_smtp_mta_policy(NOW);
        assert!(
            !p.require_subject_alt_name,
            "RFC 7672 §3.2.3 consults the commonName when no DNS-ID is present, \
             so requiring a SAN rejects certificates the RFC accepts"
        );
        assert!(
            p.required_leaf_eku.is_none(),
            "an absent EKU does not satisfy required_leaf_eku, and self-managed \
             MTA certificates commonly have none"
        );
        assert_eq!(p.current_time_unix, NOW);
    }

    #[test]
    fn basic_smtp_mta_policy_matches_the_profile_impl() {
        assert_eq!(basic_smtp_mta_policy(NOW), BasicSmtpMtaProfile.policy(NOW));
    }

    /// The behavioural difference, not just the policy fields: a leaf with no
    /// SAN validates under this profile and is rejected by `BasicTlsProfile`.
    ///
    /// This is the case RFC 7672 §3.2.3 exists for, and the one that made
    /// `verify_smtp_server_dane` report `PathValidationFailed(MissingSan)` for
    /// a perfectly acceptable MTA certificate.
    #[test]
    fn a_leaf_without_a_san_passes_here_and_fails_the_tls_profile() {
        let leaf = load(include_bytes!(
            "../../pkix-path/tests/fixtures/policy-checks/leaf-p256-365d-no-san.der"
        ));
        let int = load(include_bytes!(
            "../../pkix-path/tests/fixtures/policy-checks/int-p256.der"
        ));
        let root = load(include_bytes!(
            "../../pkix-path/tests/fixtures/policy-checks/root-p256.der"
        ));
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        let chain = [leaf, int];

        pkix_path::validate_path(
            &chain,
            &anchors,
            &basic_smtp_mta_policy(NOW),
            &EcdsaP256Verifier,
        )
        .expect("a CN-only MTA certificate must validate under the SMTP profile");

        assert!(
            matches!(
                pkix_path::validate_path(
                    &chain,
                    &anchors,
                    &basic_tls_policy(NOW),
                    &EcdsaP256Verifier
                ),
                Err(pkix_path::Error::MissingSan)
            ),
            "BasicTlsProfile must still require a SAN — the contrast is the point"
        );
    }

    /// An EKU-less leaf validates under BOTH RFC profiles now, and the
    /// contrast this test was built on is gone.
    ///
    /// It used to assert that `basic_smtp_mta_policy` accepted such a
    /// leaf while `basic_tls_policy` refused it with `MissingEku`. That
    /// refusal came from `required_leaf_eku = [id-kp-serverAuth]`,
    /// citing "RFC 5280 §4.2.1.12: the universally-required EKU" --
    /// which that section does not say. It makes the extension optional
    /// and governs only the processing of one already present, and no
    /// IETF document requires a purpose of a TLS server certificate.
    /// `WebPkiProfile` carries the real rule, CA/B Forum BR
    /// §7.1.2.7.10.
    ///
    /// So the test keeps its subject by changing what it asserts: an
    /// EKU-less leaf is not a defect under either RFC-only profile, and
    /// the profile that refuses it is the forum one. (PKIX-s519)
    #[test]
    fn a_leaf_without_an_eku_passes_both_rfc_profiles() {
        let leaf = load(include_bytes!(
            "../../pkix-path/tests/fixtures/policy-checks/leaf-p256-365d-no-eku.der"
        ));
        let int = load(include_bytes!(
            "../../pkix-path/tests/fixtures/policy-checks/int-p256.der"
        ));
        let root = load(include_bytes!(
            "../../pkix-path/tests/fixtures/policy-checks/root-p256.der"
        ));
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        let chain = [leaf, int];

        pkix_path::validate_path(
            &chain,
            &anchors,
            &basic_smtp_mta_policy(NOW),
            &EcdsaP256Verifier,
        )
        .expect("an EKU-less MTA certificate must validate under the SMTP profile");

        pkix_path::validate_path(&chain, &anchors, &basic_tls_policy(NOW), &EcdsaP256Verifier)
            .expect(
                "and under the TLS profile too: no RFC requires an EKU, so an \
                 EKU-less leaf is not an RFC defect",
            );
    }

    /// Dates are **not** relaxed. RFC 7671 §5.2 grants DANE-TA(2) no
    /// relaxation — §5.2.3 expects a chain that "has not expired" — and only
    /// DANE-EE(3) skips validity enforcement, which it does by validating no
    /// path at all rather than by loosening a policy.
    #[test]
    fn validity_dates_are_still_enforced() {
        let leaf = load(include_bytes!(
            "../../pkix-path/tests/fixtures/policy-checks/leaf-p256-365d-no-san.der"
        ));
        let int = load(include_bytes!(
            "../../pkix-path/tests/fixtures/policy-checks/int-p256.der"
        ));
        let root = load(include_bytes!(
            "../../pkix-path/tests/fixtures/policy-checks/root-p256.der"
        ));
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        let chain = [leaf, int];

        // 2040-01-01, long after every fixture's notAfter.
        let far_future = 2_208_988_800_u64;
        assert!(
            pkix_path::validate_path(
                &chain,
                &anchors,
                &basic_smtp_mta_policy(far_future),
                &EcdsaP256Verifier
            )
            .is_err(),
            "an expired chain must not validate: RFC 7671 §5.2 relaxes nothing \
             about dates for DANE-TA(2)"
        );
    }
}
