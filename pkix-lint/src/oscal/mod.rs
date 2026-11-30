//! NIST OSCAL bridge for pkix-lint outputs.
//!
//! This module provides an OSCAL Assessment Results JSON projection of a
//! pkix-lint run. OSCAL is one supported output format, not the source of
//! truth: pkix-lint's internal Rust types ([`crate::Finding`],
//! [`crate::report::EvaluationReport`], …) remain the authoritative
//! in-process representation, and this module bridges between them and
//! OSCAL JSON at serialization time. Other output formats (custom JSON
//! shapes, plain-text reports, machine-consumable Rust enums) are
//! perfectly reasonable alternatives; choosing OSCAL is a deployment
//! decision, not a workspace mandate. See the project stance memory
//! `pkix-oscal-demoted-2026-05-11` for the framing change that demoted
//! OSCAL from "canonical" to "available, not privileged."
//!
//! [`emit::assessment_results`] projects an
//! [`crate::report::EvaluationReport`] into an OSCAL Assessment Results
//! `serde_json::Value`.
//!
//! [`parse::deviation_store_from_risks`] is the inverse of
//! [`emit::risks_from_store`]: it reconstructs a
//! [`crate::deviation::DeviationStore`] from an OSCAL Risk array. The two
//! halves form a closed round-trip loop for deviation-policy persistence
//! (`(parse . emit)` over a non-empty store yields an `Eq`-equal store).
//! All [`crate::deviation::Deviation`] fields — including the optional
//! `priority` resolution-ordering hint — round-trip through the OSCAL
//! Risk array. The priority field is encoded as the optional
//! `pkix-lint.deviation-priority` prop, emitted only when non-zero so
//! pre-priority OSCAL files (which lack the prop) round-trip
//! byte-identically.
//!
//! # Feature
//!
//! This module is gated behind the `oscal` cargo feature, which pulls in
//! `serde_json` as a real dependency. The core lint engine stays
//! dep-light when consumers do not need OSCAL output.
//!
//! # The `serde_json` version pin
//!
//! The functions here take and return [`serde_json::Value`], which pins
//! `serde_json`'s major version into this module's public API. A
//! `serde_json 2.0` would be a breaking change for `oscal`-feature
//! consumers.
//!
//! That is deliberate rather than incidental. This module's job is to
//! produce and consume OSCAL *JSON documents*; a JSON DOM at that
//! boundary is the format, not an implementation detail leaking out. The
//! alternative — modelling OSCAL Assessment Results, Catalog and Profile
//! as Rust types that implement `Serialize` — would remove the pin, and
//! would also mean carrying a hand-written partial transcription of three
//! NIST schemas that can drift from them. For a module the crate docs
//! above describe as "available, not privileged", and which is behind a
//! non-default feature, that is the wrong trade today.
//!
//! What is worth avoiding is the version *mismatch* this would otherwise
//! cause: a caller naming `serde_json::Value` from their own dependency
//! can end up with a type that does not unify with ours. Use
//! [`Value`], re-exported here, and the types are
//! the same by construction.

/// `serde_json`'s JSON DOM, re-exported so callers of this module cannot
/// end up with a `Value` from a different `serde_json` than the one
/// `pkix-lint` was built against.
///
/// See the module docs on the version pin for why the boundary is a DOM
/// at all.
pub use serde_json::Value;

pub mod catalog;
pub mod emit;
pub mod parse;
pub mod profile;

/// OSCAL schema version this module targets. Encoded as
/// `metadata.oscal-version` by every emitter and validated against the
/// same string by every parser that consumes a full OSCAL document.
///
/// Tied to NIST OSCAL v1.1.2 — the latest stable release at the time
/// of this module's introduction. Bumping requires re-checking
/// field-shape changes in the Assessment Results, Catalog, and Profile
/// schemas.
pub(crate) const OSCAL_VERSION: &str = "1.1.2";

/// Set of OSCAL schema versions the parsers in this module accept on
/// `metadata.oscal-version`. Currently a singleton `[OSCAL_VERSION]`;
/// expanding the set requires verifying field-shape compatibility for
/// each additional version.
///
/// See [`parse::check_oscal_version`] for the entry-point validator
/// used by [`parse::lint_ids_from_catalog`] and
/// [`profile::resolve_profile`]. The bare-Risk-array parser
/// [`parse::deviation_store_from_risks`] does not consume metadata —
/// callers wrapping it in a full OSCAL document are responsible for
/// validating the enclosing document's version separately.
pub(crate) const SUPPORTED_OSCAL_VERSIONS: &[&str] = &[OSCAL_VERSION];

// ---------------------------------------------------------------------------
// UUIDv8 derivation namespaces
// ---------------------------------------------------------------------------

/// The namespace strings that separate one derived UUID from another.
///
/// Every UUID this module emits is `uuid_v8(namespace, seed)`, so two
/// object kinds that shared a namespace *and* a seed would derive the
/// same UUID -- and the seeds do overlap by design: a Finding and the
/// Observation it cites are both derived from the report seed plus the
/// same evidence key.
///
/// They live here, in one block, rather than in the two modules that
/// use them, because the property that matters is that all eight are
/// distinct and that is not a property either module can check alone.
/// `namespaces_are_all_distinct` below checks it.
///
/// The strings are part of the derivation, so changing one changes every
/// UUID under it. They are stable by intent, not by accident.
pub(crate) const NS_CATALOG: &str = "pkix-lint.oscal.catalog";
pub(crate) const NS_CONTROL: &str = "pkix-lint.oscal.catalog.control";
pub(crate) const NS_PARAM: &str = "pkix-lint.oscal.catalog.param";
pub(crate) const NS_REPORT: &str = "pkix-lint.oscal.report";
pub(crate) const NS_RESULT: &str = "pkix-lint.oscal.result";
pub(crate) const NS_OBSERVATION: &str = "pkix-lint.oscal.observation";
pub(crate) const NS_FINDING: &str = "pkix-lint.oscal.finding";
pub(crate) const NS_RISK: &str = "pkix-lint.oscal.risk";

/// Every namespace used anywhere in this module, for the distinctness
/// check.
///
/// Test-only: the production code names each constant directly, and a
/// list of them is useful precisely because something has to be able to
/// see all eight at once.
#[cfg(test)]
const ALL_NAMESPACES: &[&str] = &[
    NS_CATALOG,
    NS_CONTROL,
    NS_PARAM,
    NS_REPORT,
    NS_RESULT,
    NS_OBSERVATION,
    NS_FINDING,
    NS_RISK,
];

#[cfg(test)]
mod namespace_tests {
    use super::ALL_NAMESPACES;

    /// All eight namespaces are distinct.
    ///
    /// This is the one invariant the whole derivation scheme rests on,
    /// and before these constants were collected here nothing checked
    /// it: `catalog.rs` defined three and `emit.rs` five, so a
    /// copy-paste that reused a string would have silently made two
    /// object kinds derive one UUID from the same seed.
    #[test]
    fn namespaces_are_all_distinct() {
        let mut seen = std::collections::HashSet::new();
        for ns in ALL_NAMESPACES {
            assert!(seen.insert(*ns), "namespace {ns:?} is used twice");
        }
        assert_eq!(seen.len(), 8, "the set must cover every namespace");
    }

    /// And all of them are under one prefix, so a stray namespace from
    /// somewhere else is visible as such.
    #[test]
    fn namespaces_share_the_crate_prefix() {
        for ns in ALL_NAMESPACES {
            assert!(
                ns.starts_with("pkix-lint.oscal."),
                "namespace {ns:?} is outside the crate's prefix"
            );
        }
    }
}
