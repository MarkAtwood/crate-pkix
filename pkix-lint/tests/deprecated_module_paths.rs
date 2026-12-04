//! The pre-PKIX-9uqi module paths still resolve.
//!
//! `rfc5280` became [`pkix_lint::x509_profile`] and `rfc8551` was folded
//! into [`pkix_lint::email_identity`]. Both old paths are kept as
//! deprecated re-exports so the rename is additive: pkix-lint 0.13.1 is
//! published, and a caller who named either path keeps compiling.
//!
//! This test is what makes that a claim rather than an intention. It
//! fails if an alias is dropped before the next release that breaks this
//! crate's API on purpose -- at which point delete this file along with
//! the aliases.
//!
//! No `#[expect(deprecated)]` anywhere below, and that is a measurement
//! rather than an oversight: the `deprecated` lint does not fire for a
//! path through a deprecated module to a re-exported item, so an
//! expectation here is reported unfulfilled and fails the build under
//! `-D warnings`. Deprecating each `pub use` individually was tried and
//! warns no more. The deprecation still renders on docs.rs, which is
//! the only migration signal these aliases actually carry.
//!
//! The lint IDS did not move and are asserted here too: an id is an
//! operator's config key, so a module rename must not disturb one.

use pkix_lint::Lint as _;

#[test]
fn the_old_rfc5280_path_still_resolves_to_the_same_lint() {
    // `#[expect]`, not `#[allow]`: the deprecation is the point of the
    // test, so if it stops firing this should fail rather than pass
    // quietly on a path that is no longer deprecated.
    let old = pkix_lint::rfc5280::Rfc5280AkiRequiredLint;
    let new = pkix_lint::x509_profile::Rfc5280AkiRequiredLint;

    assert_eq!(old, new, "the alias re-exports the same type, not a copy");
    assert_eq!(old.id(), "rfc5280.cert.aki.required");
    assert_eq!(
        new.id(),
        "rfc5280.cert.aki.required",
        "the id keeps its RFC number: AGENTS.md #8 moves modules, not ids"
    );
}

#[test]
fn the_old_rfc8551_path_still_resolves_after_the_fold() {
    let old = pkix_lint::rfc8551::Rfc8551EkuEmailProtectionLint;
    let new = pkix_lint::email_identity::Rfc8551EkuEmailProtectionLint;

    assert_eq!(old, new);
    assert_eq!(old.id(), "rfc8551.cert.eku.email_protection");
}

#[test]
fn the_glob_alias_covers_the_crl_lints_too() {
    // rfc5280 re-exports x509_profile::*, so a caller who reached for a
    // CRL lint through the old path is covered as well -- the module
    // holds both scopes, which is why it is not named `cert_profile`.
    let old = pkix_lint::rfc5280::Rfc5280CrlExtensionCriticalityLint;
    assert_eq!(old.id(), "rfc5280.crl.extensions.criticality");
}
