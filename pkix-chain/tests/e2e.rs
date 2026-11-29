//! End-to-end tests for `pkix_chain::verify_chain_default` and `verify_chain`.
//!
//! Uses PKITS §4.1.1 certificates as the test vector:
//!   - TrustAnchorRootCertificate.crt (trust anchor, RSA-2048/SHA-256)
//!   - GoodCACert.crt                 (intermediate, notBefore=2010-01-01, notAfter=2030-12-31)
//!   - ValidCertificatePathTest1EE.crt (end-entity, same validity window)
//!
//! Oracle: NIST PKITS §4.1.1 specifies this path MUST validate.
//! Unix timestamps: PKITS certs valid 2010-01-01 08:30 to 2030-12-31 08:30 UTC.
//!   `PKITS_NOW`  = 2020-01-01 00:00:00 UTC = 1 577 836 800
//!   `PKITS_PAST` = 1970-01-01 00:00:00 UTC = 0  (before notBefore)

use pkix_chain::{
    verify_chain, verify_chain_default, DefaultVerifier, NoAiaFetcher, NoRevocation,
    RevocationChecker, Verifier,
};
use pkix_path::{TrustAnchor, ValidationPolicy};
use x509_cert::Certificate;

// PKITS cert validity: notBefore=2010-01-01 08:30 UTC, notAfter=2030-12-31 08:30 UTC.
// PKITS_NOW is 2020-01-01 00:00:00 UTC, comfortably within the validity window.
// Must match pkix-path/tests/pkits_helper.rs::PKITS_NOW.
const PKITS_NOW: u64 = 1_577_836_800;

// Cert bytes are compiled in; tests run fully offline.
const TRUST_ANCHOR_DER: &[u8] =
    include_bytes!("../../pkix-path/tests/pkits/certs/TrustAnchorRootCertificate.crt");
const GOOD_CA_DER: &[u8] = include_bytes!("../../pkix-path/tests/pkits/certs/GoodCACert.crt");
const VALID_EE_DER: &[u8] =
    include_bytes!("../../pkix-path/tests/pkits/certs/ValidCertificatePathTest1EE.crt");
// PKITS §4.2.6. notAfter = 2011-01-01, while `GoodCACert` and the anchor
// both run to 2030, so at `PKITS_NOW` the leaf is the only thing out of
// its validity window. A clock before every notBefore would not isolate
// the leaf: the anchor would be out of its window too, and an anchor
// outside its own window is refused before any chain walk happens.
const EXPIRED_EE_DER: &[u8] =
    include_bytes!("../../pkix-path/tests/pkits/certs/InvalidEEnotAfterDateTest6EE.crt");

fn load(der: &[u8]) -> Certificate {
    use x509_cert::der::Decode as _;
    Certificate::from_der(der).expect("parse cert")
}

/// PKITS §4.1.1 — `verify_chain_default` happy path.
///
/// Chain: [`ValidCertificatePathTest1EE`, `GoodCACert`]
/// Anchor: `TrustAnchorRootCertificate`
/// Oracle: PKITS §4.1.1 MUST validate; depth = 1 (one intermediate: `GoodCACert`).
#[test]
fn e2e_verify_chain_default_pkits_4_1_1() {
    let chain = [load(VALID_EE_DER), load(GOOD_CA_DER)];
    let anchors = [TrustAnchor::from_cert(load(TRUST_ANCHOR_DER))
        .expect("fixture CA is a usable trust anchor")];
    let policy = ValidationPolicy::new(PKITS_NOW);

    let result = verify_chain_default(&chain, &anchors, &policy, &NoRevocation);
    let vp = result.expect("PKITS §4.1.1 must validate via verify_chain_default");
    assert_eq!(vp.anchor_index, 0, "trust anchor must be at index 0");
    assert_eq!(vp.depth, 1, "one intermediate (GoodCACert)");
}

/// PKITS §4.2.6 — an expired leaf surfaces through `verify_chain_default`
/// as `Err(Error::Path(ValidityPeriod))`.
///
/// Oracle: PKITS §4.2.6 requires this path to be INVALID.
/// `InvalidEEnotAfterDateTest6EE` expired in 2011; its issuer and the
/// anchor are valid at `PKITS_NOW`, so the leaf's own dates are the one
/// thing wrong with the path.
#[test]
fn e2e_verify_chain_default_expired_returns_validity_error() {
    let chain = [load(EXPIRED_EE_DER), load(GOOD_CA_DER)];
    let anchors = [TrustAnchor::from_cert(load(TRUST_ANCHOR_DER))
        .expect("fixture CA is a usable trust anchor")];
    let policy = ValidationPolicy::new(PKITS_NOW);

    let result = verify_chain_default(&chain, &anchors, &policy, &NoRevocation);
    assert!(
        matches!(
            result,
            Err(pkix_chain::Error::Path(
                pkix_path::Error::ValidityPeriod { .. }
            ))
        ),
        "before notBefore must return ValidityPeriod, got: {result:?}"
    );
}

/// Regression (PKIX-pr6): `check_revocation_against_anchor` is called for the
/// last cert in the chain (the one directly issued by the trust anchor).
///
/// Before the fix, the last cert was silently skipped. This test uses a spy
/// `RevocationChecker` that records whether the anchor-check method was called.
#[test]
fn e2e_anchor_issued_cert_revocation_check_is_called() {
    use std::cell::Cell;

    struct SpyChecker {
        anchor_check_called: Cell<bool>,
    }
    impl RevocationChecker for SpyChecker {
        fn check_revocation(
            &self,
            _cert: &Certificate,
            _issuer: &Certificate,
        ) -> pkix_revocation::Result<()> {
            Ok(())
        }
        fn check_revocation_against_anchor(
            &self,
            _cert: &Certificate,
            _anchor: &TrustAnchor,
        ) -> pkix_revocation::Result<()> {
            self.anchor_check_called.set(true);
            Ok(())
        }
    }

    let chain = [load(VALID_EE_DER), load(GOOD_CA_DER)];
    let anchors = [TrustAnchor::from_cert(load(TRUST_ANCHOR_DER))
        .expect("fixture CA is a usable trust anchor")];
    let policy = ValidationPolicy::new(PKITS_NOW);
    let spy = SpyChecker {
        anchor_check_called: Cell::new(false),
    };

    verify_chain(
        &chain,
        &anchors,
        &policy,
        &DefaultVerifier,
        &spy,
        &NoAiaFetcher,
    )
    .expect("chain must validate");
    assert!(
        spy.anchor_check_called.get(),
        "check_revocation_against_anchor must be called for the anchor-issued cert"
    );
}

/// Same chain as §4.1.1 but using `verify_chain` with explicit `DefaultVerifier`.
///
/// Confirms the generic `verify_chain` API works end-to-end.
/// Oracle: same as §4.1.1.
#[test]
fn e2e_verify_chain_explicit_verifier() {
    let chain = [load(VALID_EE_DER), load(GOOD_CA_DER)];
    let anchors = [TrustAnchor::from_cert(load(TRUST_ANCHOR_DER))
        .expect("fixture CA is a usable trust anchor")];
    let policy = ValidationPolicy::new(PKITS_NOW);

    let result = verify_chain(
        &chain,
        &anchors,
        &policy,
        &DefaultVerifier,
        &NoRevocation,
        &NoAiaFetcher,
    );
    let vp = result.expect("PKITS §4.1.1 must validate via verify_chain with DefaultVerifier");
    assert_eq!(vp.anchor_index, 0);
    assert_eq!(vp.depth, 1);
}

/// `Verifier::verify_one` produces the same `ValidatedPath` as the free
/// function `verify_chain` for identical inputs.
///
/// Oracle: `verify_chain` itself, which is independently tested above
/// against the PKITS §4.1.1 oracle. `Verifier::verify_one` is the body
/// `verify_chain` now delegates to; this test pins the equivalence so a
/// future refactor that diverges them fails immediately. (PKIX-gsd9.)
#[test]
fn e2e_verifier_verify_one_matches_verify_chain() {
    let chain = [load(VALID_EE_DER), load(GOOD_CA_DER)];
    let anchors = [TrustAnchor::from_cert(load(TRUST_ANCHOR_DER))
        .expect("fixture CA is a usable trust anchor")];
    let policy = ValidationPolicy::new(PKITS_NOW);

    let from_free = verify_chain(
        &chain,
        &anchors,
        &policy,
        &DefaultVerifier,
        &NoRevocation,
        &NoAiaFetcher,
    )
    .expect("free");
    let verifier = Verifier::new(
        &anchors,
        &DefaultVerifier,
        &NoRevocation,
        &policy,
        &NoAiaFetcher,
    );
    let from_struct = verifier.verify_one(&chain).expect("struct");

    assert_eq!(from_free.anchor_index, from_struct.anchor_index);
    assert_eq!(from_free.depth, from_struct.depth);
    assert_eq!(from_free.leaf_subject, from_struct.leaf_subject);
    assert_eq!(from_free.leaf_issuer, from_struct.leaf_issuer);
    assert_eq!(from_free.leaf_serial, from_struct.leaf_serial);
    assert_eq!(from_free.leaf_spki, from_struct.leaf_spki);
}

/// `Verifier::verify_batch` returns one result per input chain in the
/// same order, and a failure in one chain does not poison the others.
///
/// Oracle: one batch holding the PKITS §4.1.1 good chain and the PKITS
/// §4.2.6 expired-leaf chain, under one policy. Both outcomes are known
/// in isolation from `e2e_verify_chain_default_pkits_4_1_1` and
/// `e2e_verify_chain_default_expired_returns_validity_error`, so what is
/// under test here is only that a batch keeps them apart and in order.
/// Two separate batches, each uniform, would not show that. (PKIX-gsd9.)
#[test]
fn e2e_verifier_verify_batch_returns_per_chain_results() {
    let good_chain = [load(VALID_EE_DER), load(GOOD_CA_DER)];
    let expired_chain = [load(EXPIRED_EE_DER), load(GOOD_CA_DER)];
    let anchors = [TrustAnchor::from_cert(load(TRUST_ANCHOR_DER))
        .expect("fixture CA is a usable trust anchor")];

    let policy = ValidationPolicy::new(PKITS_NOW);
    let verifier = Verifier::new(
        &anchors,
        &DefaultVerifier,
        &NoRevocation,
        &policy,
        &NoAiaFetcher,
    );

    // Good, bad, good: a failure between two successes would show up
    // either as a lost result or as a shifted one.
    let chains: [&[Certificate]; 3] = [&good_chain, &expired_chain, &good_chain];
    let results = verifier.verify_batch(&chains);

    assert_eq!(results.len(), 3, "one result per input chain");
    assert!(results[0].is_ok(), "chain 0 (good): {:?}", results[0]);
    assert!(
        matches!(
            results[1],
            Err(pkix_chain::Error::Path(
                pkix_path::Error::ValidityPeriod { .. }
            ))
        ),
        "chain 1 (expired leaf): {:?}",
        results[1]
    );
    assert!(results[2].is_ok(), "chain 2 (good): {:?}", results[2]);
}

/// `Verifier::verify_batch` on an empty slice returns an empty
/// `Vec` (zero results in, zero results out).
#[test]
fn e2e_verifier_verify_batch_empty_input_returns_empty() {
    let anchors = [TrustAnchor::from_cert(load(TRUST_ANCHOR_DER))
        .expect("fixture CA is a usable trust anchor")];
    let policy = ValidationPolicy::new(PKITS_NOW);
    let verifier = Verifier::new(
        &anchors,
        &DefaultVerifier,
        &NoRevocation,
        &policy,
        &NoAiaFetcher,
    );

    // An empty slice literal cannot say what a path element is, so the
    // element type is named.
    let results = verifier.verify_batch::<Certificate>(&[]);
    assert!(results.is_empty());
}
