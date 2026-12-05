//! The generator driven by proptest rather than by hand (PKIX-mg8u).
//!
//! `tests/chaingen.rs` is the dimension-by-dimension half: one spec per
//! dimension, written out, asserting that the field reaches a verifier
//! as the thing it claims to be. This is the other half — the unbounded
//! supply, and the shrinker that makes a failure from it reportable.
//!
//! # The two properties, and why they are not one
//!
//! [`single_departure`] carries ground truth. RFC 5280 says what one
//! stated departure from a conforming chain does, so the property is
//! `pkix-path` agreeing with the specification, and a failure is a
//! defect in `pkix-path` or in the model — never a question. It needs
//! no external oracle and would still hold if every oracle here were
//! wrong together, which is the hazard `PKIX-hbzo.3` names.
//!
//! [`comparable_departures`] carries none. Several departures compose in
//! ways nobody has written down, so the only available signal is two
//! implementations answering differently. **Agreement is not scored as
//! a pass**: the property is that they do not disagree, and when they
//! agree the test has learned nothing except that neither noticed
//! anything. The bead is explicit that a strategy-driven runner must
//! record agreement it cannot explain rather than count it, which is why
//! the second property's name says `do_not_disagree` and not
//! `agree`.
//!
//! # Two divergences are excluded, and the second was found here
//!
//! A disagreement reaching the differential property should be new, so
//! the strategies do not produce the ones already recorded.
//!
//! The first is OpenSSL rejecting the final instant of a validity
//! period, pinned by
//! `openssl_treats_the_final_instant_of_validity_as_expired` in
//! `tests/chaingen.rs`. [`Expired`] sets `notAfter` one second *before*
//! the validation instant rather than equal to it, so the strategies
//! never reach it.
//!
//! The second was not known when this file was written. A
//! `permittedSubtrees` present and empty is refused by `pkix-path` at
//! every chain position and accepted by OpenSSL at every one, and the
//! differential property's first run found it in sixteen seconds. The
//! divergence was created by the fix for this bead's own finding 3 —
//! before it, both accepted the chain — and nothing recorded it,
//! because the test written beside the fix asked only `pkix-path`.
//! `an_empty_permitted_subtree_set_is_refused` now asserts both sides,
//! and
//! [`diverges_from_openssl`](pkix_difftest::chaingen::strategy::Perturbation::diverges_from_openssl)
//! keeps the strategy off it.
//!
//! Two is not a trend, but it is not zero either: the honest reading is
//! that a property comparing two implementations finds divergences, and
//! each one has to be disposed of as a fix or as a two-sided test
//! before the property is green again.
//!
//! # Requirements
//!
//! The `openssl` binary on `$PATH`, like the rest of this crate's
//! oracle tests. `PROPTEST_CASES=100000` turns the default run into the
//! long one.
//!
//! [`single_departure`]: pkix_difftest::chaingen::strategy::single_departure
//! [`comparable_departures`]: pkix_difftest::chaingen::strategy::comparable_departures
//! [`Expired`]: pkix_difftest::chaingen::strategy::Perturbation::Expired

use std::sync::LazyLock;

use proptest::prelude::*;
use proptest::test_runner::FileFailurePersistence;

use pkix_difftest::chaingen::strategy::{comparable_departures, single_departure};
use pkix_difftest::chaingen::{build, keys::KeyPool};
use pkix_difftest::{Chain, Verdict, oracles};

/// The key pool, derived once.
///
/// `KeyPool::new()` does eight scalar multiplications. Per case that
/// would be most of the run, and the pool is immutable and identical
/// every time, so there is nothing to isolate between cases.
static KEYS: LazyLock<KeyPool> = LazyLock::new(KeyPool::new);

/// The shared config, which exists only to say where a counterexample
/// is written.
///
/// proptest's default is `FileFailurePersistence::SourceParallel`: put
/// a `proptest-regressions` directory next to the source file that
/// holds the failing property. That works for a property inside `src/`
/// and silently does not for one in `tests/`, because the search walks
/// up looking for a `lib.rs` or `main.rs` and an integration test has
/// neither above it. The first long run printed
///
/// ```text
/// proptest: FileFailurePersistence::SourceParallel set, but failed to
/// find lib.rs or main.rs
/// ```
///
/// on stderr -- which `cargo test` swallows on a passing run, so the
/// seed file would simply never have appeared and nobody would have
/// looked for it. `Direct` names the path instead. It is relative to
/// the crate root, which is the working directory of a test binary.
///
/// No such file is committed today, and that is deliberate rather than
/// an omission. proptest replays a seed, not a value: change a strategy
/// and the same seed produces something else, so a committed seed stops
/// reproducing the case its own comment describes the moment the
/// strategy moves. Both findings this property has produced so far were
/// disposed of as ordinary tests instead, which state the expected
/// behaviour rather than one input that violated it.
///
/// When a future failure writes the file, commit it then: a seed is
/// worth one replay per run until the strategy next changes, which is
/// more than nothing. It is not worth keeping afterwards, when it reads
/// as coverage and is not.
fn config() -> ProptestConfig {
    ProptestConfig {
        failure_persistence: Some(Box::new(FileFailurePersistence::Direct(
            "proptest-regressions/chaingen_properties.txt",
        ))),
        ..ProptestConfig::default()
    }
}

fn pkix_path(chain: &Chain) -> Verdict {
    oracles::pkix_path::verify(chain).expect("the pkix-path oracle is in-process and cannot fail")
}

fn openssl(chain: &Chain) -> Verdict {
    match oracles::openssl::verify(chain) {
        Ok(v) => v,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => panic!(
            "openssl binary not on $PATH; install OpenSSL >= 1.1 or set \
             PKIX_DIFFTEST_OPENSSL_BIN. Original: {e}"
        ),
        Err(e) => panic!("openssl oracle harness error: {e}"),
    }
}

proptest! {
    // In-process and allocation-bound, so the budget can be spent on
    // cases. The strategy's whole space is a few hundred values -- four
    // depths times a dozen-odd perturbations times their indices -- so
    // 512 covers most of it and re-covers the rest.
    #![proptest_config(ProptestConfig { cases: 512, ..config() })]

    /// Every single stated departure lands the verdict RFC 5280 implies.
    ///
    /// The strategy supplies the expected result alongside the spec, so
    /// this is `pkix-path` against the specification rather than against
    /// a vote. A counterexample prints the depth, the perturbation and
    /// both verdicts, and shrinks to the shallowest chain that still
    /// shows it.
    #[test]
    fn a_single_departure_lands_the_verdict_the_specification_implies(
        (spec, perturbation, expected_pass) in single_departure()
    ) {
        let chain = build(&spec, &KEYS)
            .map_err(|e| TestCaseError::fail(format!("{}: build failed: {e}", spec.label)))?;
        let verdict = pkix_path(&chain);
        prop_assert_eq!(
            verdict.is_pass(),
            expected_pass,
            "{:?} on a chain of {} certificates: RFC 5280 says {}, pkix-path said {}",
            perturbation,
            spec.certs.len(),
            if expected_pass { "Pass" } else { "Fail" },
            verdict
        );
    }
}

proptest! {
    // Each case spawns `openssl verify` against temporary files, so a
    // case here costs far more than one above. 256 is stated rather
    // than left to the default so that raising the other property's
    // count is not mistaken for raising this one.
    #![proptest_config(ProptestConfig { cases: 256, ..config() })]

    /// `pkix-path` and OpenSSL do not disagree on a chain carrying up to
    /// three departures.
    ///
    /// No expected verdict exists for a composition, so this compares
    /// the two implementations and nothing more. A failure is a question
    /// — which of them is right has to be worked out from RFC 5280, and
    /// the answer belongs in a test of its own either way: a defect
    /// fixed, or a divergence pinned the way the `notAfter` boundary is.
    #[test]
    fn pkix_path_and_openssl_do_not_disagree_on_a_perturbed_chain(
        (spec, perturbations) in comparable_departures()
    ) {
        let chain = build(&spec, &KEYS)
            .map_err(|e| TestCaseError::fail(format!("{}: build failed: {e}", spec.label)))?;
        let ours = pkix_path(&chain);
        let theirs = openssl(&chain);
        prop_assert_eq!(
            ours.is_pass(),
            theirs.is_pass(),
            "a new disagreement, not a known one: {:?} on a chain of {} \
             certificates. pkix-path said {}, openssl said {}. Work out \
             which is right from RFC 5280 and pin the answer -- as a fix \
             if ours is wrong, or as a test asserting both sides if the \
             divergence is real, the way \
             openssl_treats_the_final_instant_of_validity_as_expired does.",
            perturbations,
            spec.certs.len(),
            ours,
            theirs
        );
    }
}

/// The control, as a plain test rather than a property: a conforming
/// chain at every depth the strategies reach has to pass, or every
/// departure from it is confounded.
///
/// `tests/chaingen.rs` asserts this too. It is repeated here because
/// this file's properties are meaningless without it and a reader
/// running one file should not have to know that.
#[test]
fn the_conforming_control_passes_at_every_depth_the_strategies_reach() {
    for depth in 1..=pkix_difftest::chaingen::strategy::MAX_DEPTH {
        let spec = pkix_difftest::chaingen::spec::ChainSpec::conforming(depth);
        let chain = build(&spec, &KEYS).expect("the conforming chain builds");
        let verdict = pkix_path(&chain);
        assert!(
            verdict.is_pass(),
            "depth {depth} conforming chain must pass; got {verdict}"
        );
    }
}
