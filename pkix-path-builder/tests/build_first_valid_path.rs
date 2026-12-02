//! Integration tests for [`pkix_path_builder::build_first_valid_path`].
//!
//! Covers the three return paths of the helper:
//!
//! 1. **Positive: first DFS candidate fails, a later candidate validates.**
//!    Uses the BetterTLS `tc60` fixture (cross-signed depth-6 pool with one
//!    intermediate signed under `ecdsa-with-SHA1`, which
//!    [`pkix_path::DefaultVerifier`] does not dispatch). [`build_path`]
//!    returns a chain whose intermediate at index 3 is the SHA-1 cert and
//!    [`pkix_path::validate_path`] rejects it; `build_first_valid_path`
//!    iterates past that candidate to a SHA-256-only chain that validates.
//!
//! 2. **NoValidPath: every candidate is rejected.** PKITS §4.1.1 chain
//!    paired with a custom [`pkix_path::SignatureVerifier`] that
//!    unconditionally rejects every signature. The helper must surface
//!    [`pkix_path_builder::Error::NoValidPath`] with `tried >= 1`.
//!
//! 3. **NoPathFound passthrough: empty pool.** No candidates are ever
//!    yielded. The helper must surface [`pkix_path_builder::Error::NoPathFound`]
//!    just like [`build_path`].
//!
//! Filed under PKIX-lwr9.4.2 ("pkix-path-builder: add build_first_valid_path
//! helper").

use std::path::PathBuf;

use der::Decode as _;
use pkix_path::{DefaultVerifier, TrustAnchor, ValidationPolicy};
use pkix_path_builder::{
    CertPool, Error, PathBuilderConfig, build_first_valid_path, build_first_valid_path_with_config,
    build_path, build_path_candidates,
};
use x509_cert::Certificate;

/// PKITS validity window midpoint (2020-01-26 00:00:00 UTC).
const PKITS_NOW: u64 = 1_580_000_000;

/// BetterTLS tc60 fixture's pinned validation_time (2026-01-19T17:25:55Z).
const TC60_NOW: u64 = 1_768_843_555;

/// Does this build verify SHA-1 signatures?
///
/// Asked of `DefaultVerifier` rather than of a feature flag: the flag is
/// `pkix-path`'s and reaches this crate only through feature unification,
/// so there is no local `cfg` to test. Probing with
/// `sha1WithRSAEncryption` and an unusable key separates the two cases —
/// without the feature the OID is unknown and the answer is
/// `UnsupportedAlgorithm`; with it the OID dispatches and the key is
/// rejected instead.
fn sha1_verification_compiled_in() -> bool {
    use pkix_path::{SignatureVerifier as _, VerificationErrorKind};
    use spki::der::referenced::OwnedToRef as _;

    let alg = spki::AlgorithmIdentifierOwned {
        oid: "1.2.840.113549.1.1.5".parse().expect("static oid"),
        parameters: None,
    };
    let spki = spki::SubjectPublicKeyInfoOwned {
        algorithm: spki::AlgorithmIdentifierOwned {
            oid: "1.2.840.113549.1.1.1".parse().expect("static oid"),
            parameters: None,
        },
        subject_public_key: spki::der::asn1::BitString::new(0, vec![0u8; 8])
            .expect("static bitstring"),
    };
    match DefaultVerifier.verify_signature(alg.owned_to_ref(), spki.owned_to_ref(), b"x", b"y") {
        Err(e) => e.kind() != VerificationErrorKind::UnsupportedAlgorithm,
        Ok(()) => true,
    }
}

fn pkits_cert(name: &str) -> Certificate {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../pkix-path/tests/pkits/certs")
        .join(format!("{name}.crt"));
    let der_bytes = std::fs::read(&path)
        .unwrap_or_else(|e| panic!("fixture not found at {}: {}", path.display(), e));
    Certificate::from_der(&der_bytes).unwrap_or_else(|e| panic!("parse {name}: {e}"))
}

fn load_pem_chain(name: &str) -> Vec<Certificate> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/bettertls/tc60")
        .join(name);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    Certificate::load_pem_chain(&bytes).unwrap_or_else(|e| panic!("parse PEM at {name}: {e}"))
}

/// A [`pkix_path::SignatureVerifier`] that rejects every signature
/// regardless of input.
///
/// Used by the `NoValidPath` test to force every candidate chain into
/// validation failure. Independent of the algorithms in the actual chain
/// — works for RSA, ECDSA, future algorithms alike.
struct AlwaysRejectVerifier;

impl pkix_path::SignatureVerifier for AlwaysRejectVerifier {
    fn verify_signature(
        &self,
        _algorithm: spki::AlgorithmIdentifierRef<'_>,
        _issuer_spki: spki::SubjectPublicKeyInfoRef<'_>,
        _message: &[u8],
        _signature: &[u8],
    ) -> Result<(), pkix_path::VerificationError> {
        Err(pkix_path::VerificationError::invalid_signature())
    }
}

/// Positive: tc60. [`build_path`] alone yields a SHA-1 intermediate that
/// `validate_path` rejects; `build_first_valid_path` iterates past it and
/// returns a SHA-256-only chain that validates.
///
/// The fixture's premise is that the SHA-1 intermediate is *unverifiable*,
/// so this demonstrates nothing in a build with `pkix-path/rsa-sha1` or
/// `ecdsa-sha1` enabled: `build_path`'s first candidate validates on its
/// own and there is no rejection to iterate past. The test says so and
/// returns, rather than asserting an invariant the configuration has
/// removed.
///
/// Worth noting because the assertion below used to blame DFS ordering
/// for exactly this failure, which would have sent a reader looking in
/// the wrong place.
#[test]
fn tc60_build_first_valid_path_succeeds_where_build_path_fails() {
    let mut peer_certs = load_pem_chain("peer.pem");
    assert_eq!(peer_certs.len(), 1, "tc60 peer.pem should hold one cert");
    let peer = peer_certs.remove(0);

    let intermediates = load_pem_chain("intermediates.pem");
    assert_eq!(
        intermediates.len(),
        6,
        "tc60 should ship 6 intermediates per testcase.json"
    );
    let anchors_certs = load_pem_chain("anchors.pem");
    let anchors: Vec<TrustAnchor> = anchors_certs
        .iter()
        .map(|c| TrustAnchor::from_cert_ref(c).expect("fixture CA is a usable trust anchor"))
        .collect();

    let pool: CertPool = intermediates.into_iter().collect();

    let policy = ValidationPolicy::new(TC60_NOW);
    let verifier = DefaultVerifier;

    if sha1_verification_compiled_in() {
        // The rejected candidate this fixture relies on is a SHA-1 chain,
        // and this build verifies those. Assert the consequence rather
        // than skipping silently: build_path's first candidate now
        // validates, so there is nothing to iterate past.
        let bp_chain = build_path(&peer, &pool, &anchors).expect("tc60: build_path yields a chain");
        pkix_path::validate_path(&bp_chain, &anchors, &policy, &verifier).expect(
            "with legacy SHA-1 enabled, tc60's first DFS candidate is expected to validate; \
             if it does not, the fixture or the DFS ordering has changed",
        );
        return;
    }

    // (1) Confirm the baseline: build_path picks a candidate that
    //     validate_path rejects (this matches bettertls.rs's baseline-pkix-path.json
    //     entry `"tc60": {"phase":"validation_failed","reason":"SignatureInvalid { index: 3 }"}`).
    let bp_chain = build_path(&peer, &pool, &anchors).expect("tc60: build_path yields a chain");
    let bp_validation = pkix_path::validate_path(&bp_chain, &anchors, &policy, &verifier);
    assert!(
        bp_validation.is_err(),
        "tc60 invariant: build_path's first DFS candidate should fail validate_path \
         (if this assertion fires, the underlying DFS ordering changed and tc60 \
         is no longer the right fixture for this test)"
    );

    // (2) The point of the test: build_first_valid_path iterates past the
    //     rejected candidate and finds a chain that validates.
    let (valid_chain, validated) = build_first_valid_path(
        &peer, &pool, &anchors, &policy, &verifier,
    )
    .expect("tc60: build_first_valid_path should find a valid chain in the cross-signed pool");

    // The returned chain must validate end-to-end. Asserted against the
    // ValidatedPath the builder handed back rather than by calling
    // validate_path again: re-running it here would test this test's
    // own second call, not the builder's promise.
    assert_eq!(
        validated.leaf_subject,
        peer.tbs_certificate().subject().clone(),
        "tc60: the returned ValidatedPath must describe the chain's own leaf"
    );
    pkix_path::validate_path(&valid_chain, &anchors, &policy, &verifier)
        .expect("tc60: build_first_valid_path returned a chain that does not validate");

    // The returned chain must differ from build_path's first yield (else
    // we would not have demonstrated the iteration).
    assert_ne!(
        valid_chain, bp_chain,
        "tc60: build_first_valid_path returned the same chain as build_path; \
         either build_path now picks a valid candidate first or both paths agree \
         — either way this test is no longer demonstrating the iteration"
    );
}

/// NoValidPath: every yielded candidate is rejected by the verifier.
///
/// Uses PKITS §4.1.1 (one valid 2-cert chain through `GoodCACert` to
/// `TrustAnchorRootCertificate`) and the `AlwaysRejectVerifier`. The
/// pool yields exactly one candidate; the verifier rejects it; the
/// helper must surface `NoValidPath { tried: 1, .. }`.
#[test]
fn pkits_no_valid_path_when_verifier_rejects_everything() {
    let ee = pkits_cert("ValidCertificatePathTest1EE");
    let intermediate = pkits_cert("GoodCACert");
    let anchor_cert = pkits_cert("TrustAnchorRootCertificate");
    let anchor =
        TrustAnchor::from_cert_ref(&anchor_cert).expect("fixture CA is a usable trust anchor");

    let mut pool = CertPool::new();
    pool.add(intermediate);

    let policy = ValidationPolicy::new(PKITS_NOW);
    let verifier = AlwaysRejectVerifier;

    // Sanity check: the underlying iterator does yield candidates. If this
    // ever stops being true the test is testing the wrong thing.
    let candidates_yielded: usize =
        build_path_candidates(&ee, &pool, std::slice::from_ref(&anchor))
            .filter_map(Result::ok)
            .count();
    assert!(
        candidates_yielded >= 1,
        "PKITS §4.1.1 pool should yield at least one topological candidate"
    );

    let err = build_first_valid_path(
        &ee,
        &pool,
        std::slice::from_ref(&anchor),
        &policy,
        &verifier,
    )
    .expect_err("AlwaysRejectVerifier must cause NoValidPath, not Ok");

    match err {
        Error::NoValidPath {
            tried, last_error, ..
        } => {
            assert!(
                tried >= 1,
                "NoValidPath.tried must be >= 1 (got {tried}); zero-yield exhaustion \
                 should surface as NoPathFound instead"
            );
            // The field used to be a String and this could only assert it
            // was non-empty, which any message would satisfy. Now that it
            // carries the error, the test can say what went wrong: the
            // verifier rejects every signature, so the failure must be a
            // signature failure and not, say, an expiry or a name mismatch.
            assert!(
                matches!(last_error, pkix_path::Error::SignatureInvalid { .. }),
                "AlwaysRejectVerifier must surface as SignatureInvalid, got {last_error:?}"
            );
        }
        other => panic!("expected NoValidPath, got {other:?}"),
    }
}

/// NoPathFound passthrough: empty pool yields zero candidates.
///
/// Mirrors [`build_path`]'s contract: zero-yield exhaustion surfaces as
/// `NoPathFound`, not as `NoValidPath { tried: 0 }`.
#[test]
fn empty_pool_returns_no_path_found() {
    let ee = pkits_cert("ValidCertificatePathTest1EE");
    let anchor_cert = pkits_cert("TrustAnchorRootCertificate");
    let anchor =
        TrustAnchor::from_cert_ref(&anchor_cert).expect("fixture CA is a usable trust anchor");

    let pool = CertPool::new();
    let policy = ValidationPolicy::new(PKITS_NOW);
    let verifier = DefaultVerifier;

    let err = build_first_valid_path(
        &ee,
        &pool,
        std::slice::from_ref(&anchor),
        &policy,
        &verifier,
    )
    .expect_err("empty pool must error");

    assert!(
        matches!(err, Error::NoPathFound),
        "empty pool should surface NoPathFound, got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// Budget propagation
// ---------------------------------------------------------------------------

/// A search budget exhausted mid-iteration must surface as `BudgetExceeded`,
/// not as `NoValidPath`.
///
/// `build_first_valid_path_with_config` propagates an iterator error verbatim
/// (`Some(Err(e)) => return Err(e)`) precisely so this distinction survives:
/// `NoValidPath` asserts something far stronger than what was learned, namely
/// that every candidate was built and rejected. Under an exhausted budget most
/// candidates were never constructed, so the search is *inconclusive* — a path
/// may well exist beyond the cut-off. A caller that retries with a larger
/// budget, or reports "could not decide" rather than "untrusted", needs those
/// apart, and collapsing them into `NoValidPath` would turn "I stopped
/// looking" into "there is nothing to find".
///
/// Driven through the `_with_config` entry point because that is where the
/// propagation lives; `build_first_valid_path` is the same loop with the
/// default budget.
#[test]
fn an_exhausted_budget_propagates_verbatim_and_is_not_reported_as_no_valid_path() {
    let ee = pkits_cert("ValidCertificatePathTest1EE");
    let anchor = TrustAnchor::from_cert_ref(&pkits_cert("TrustAnchorRootCertificate"))
        .expect("fixture CA is a usable trust anchor");
    let policy = ValidationPolicy::new(PKITS_NOW);

    let mut pool = CertPool::new();
    pool.add(pkits_cert("GoodCACert"));

    // Control: with the default budget this very chain validates. Without
    // this the test could pass on a pool that was never solvable, which
    // would prove nothing about the budget.
    build_first_valid_path(
        &ee,
        &pool,
        std::slice::from_ref(&anchor),
        &policy,
        &DefaultVerifier,
    )
    .expect("PKITS 4.1.1 chain must validate when the budget is not the constraint");

    // One unit buys one DFS frame or one candidate examined, so the search
    // cannot finish.
    let mut config = PathBuilderConfig::new();
    config.dfs_budget = 1;

    let err = build_first_valid_path_with_config(
        &ee,
        &pool,
        std::slice::from_ref(&anchor),
        &policy,
        &DefaultVerifier,
        &config,
    )
    .expect_err("a one-unit budget cannot complete the search");

    assert!(
        matches!(err, Error::BudgetExceeded { .. }),
        "expected BudgetExceeded to propagate verbatim, got {err:?}"
    );
    // Stated separately: this is the specific misreporting the propagation
    // exists to prevent, and the assertion above would also pass if the
    // variant were renamed rather than kept distinct.
    assert!(
        !matches!(err, Error::NoValidPath { .. }),
        "an exhausted budget must not be reported as NoValidPath: \
         the candidates were never built, so nothing was ruled out"
    );
}

/// The two budget-exhaustion situations must not report identically.
///
/// This is what PKIX-wnnn.6 was about: before the variant carried state,
/// a search that assessed 47 candidates and then ran out of budget
/// produced the same error as one that ran out on its first frame. Those
/// mean different things — the first says the pool is full of near-misses,
/// the second says the pool is too large to search at all — and a
/// post-mortem could not tell them apart.
///
/// Constructed directly rather than provoked, because provoking the
/// `tried >= 1` case needs a pool tuned so that candidates are validated
/// and rejected before the budget runs out, which makes a brittle fixture
/// out of a budget constant. What matters here is that the two shapes are
/// distinguishable and that `Display` says which is which; that the driver
/// supplies the values is covered by it compiling against the
/// accumulators it already maintained.
#[test]
fn the_two_budget_exhaustion_cases_report_differently() {
    let before_any = Error::budget_exceeded(0, None);
    let after_some =
        Error::budget_exceeded(47, Some(pkix_path::Error::SignatureInvalid { index: 2 }));

    assert_ne!(before_any, after_some);

    let before_text = before_any.to_string();
    let after_text = after_some.to_string();
    assert_ne!(
        before_text, after_text,
        "the two cases must be distinguishable in a log line"
    );
    assert!(
        before_text.contains("before any candidate"),
        "got {before_text}"
    );
    assert!(
        after_text.contains("47"),
        "the tried count is the whole point; got {after_text}"
    );

    // The cause is reachable for the case that has one, and absent for
    // the case that does not. Gated: the `std::error::Error` impl that
    // provides `source` is behind this crate's `std` feature, which is
    // not on by default — and this assertion was written in a run that
    // had it, so the default build never saw it.
    #[cfg(feature = "std")]
    {
        use std::error::Error as _;
        assert!(after_some.source().is_some());
        assert!(before_any.source().is_none());
    }
}
