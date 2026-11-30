//! PKITS smoke tests — verify the test helper infrastructure and a baseline
//! happy-path / rejection path from PKITS §4.1.
//!
//! Oracle: NIST PKITS (SP 800-89) §4.1.1 specifies that
//! `ValidCertificatePathTest1EE` with `GoodCACert` and the trust anchor MUST pass.

#![cfg(any(feature = "p256", feature = "p384", feature = "rsa"))]

#[path = "pkits_helper.rs"]
mod pkits_helper;

use pkits_helper::{PKITS_NOW, pkits_validate};

/// PKITS §4.1.1 — Valid Certificate Path Test 1.
///
/// Chain: [`ValidCertificatePathTest1EE`, `GoodCACert`], anchor: `TrustAnchorRootCertificate`.
/// Oracle: PKITS §4.1.1 requires this path to be VALID.
#[test]
fn pkits_4_1_1_valid_cert_path() {
    let result = pkits_validate(&["ValidCertificatePathTest1EE", "GoodCACert"], PKITS_NOW);
    let vp = result.expect("PKITS §4.1.1 must validate");
    assert_eq!(vp.anchor_index, 0);
    assert_eq!(vp.depth, 1, "one intermediate (GoodCACert)");
}

/// Negative: same §4.1.1 chain but `now_unix=0` (before notBefore=2010-01-01).
///
/// Oracle: all PKITS certs have notBefore=2010-01-01, the trust anchor
/// among them, so at Unix time 0 nothing in the path is yet valid.
///
/// The anchor is the first thing out of its window, and an anchor outside
/// its own window is skipped before any chain walk, so this reports the
/// anchor rather than the leaf. The chain-level cases, where the anchor is
/// valid and a CA or end-entity certificate is not, are PKITS §4.2 and
/// live in `pkits_4_1_4_2.rs`.
#[test]
fn pkits_4_1_1_at_epoch_the_anchor_is_not_yet_valid() {
    use pkix_path::{AnchorDefect, Error};
    let result = pkits_validate(&["ValidCertificatePathTest1EE", "GoodCACert"], 0);
    assert!(
        matches!(
            result,
            Err(Error::TrustAnchorRejected {
                defect: AnchorDefect::NotYetValid
            })
        ),
        "before the anchor's notBefore must name the anchor, got: {result:?}"
    );
}

/// PKITS §4.1.2 — No Certificates in Path (leaf only, leaf IS the trust anchor).
///
/// Chain: [`TrustAnchorRootCertificate`], anchor: `TrustAnchorRootCertificate` (same cert).
/// Oracle: PKITS §4.1.2 specifies self-signed end-entity path — VALID.
#[test]
fn pkits_4_1_2_trust_anchor_root_only() {
    use der::Decode as _;
    use pkix_path::{TrustAnchor, ValidationPolicy};
    use x509_cert::Certificate;

    let root_der = std::fs::read(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/pkits/certs/TrustAnchorRootCertificate.crt"),
    )
    .expect("read TrustAnchorRootCertificate.crt");
    let root = Certificate::from_der(&root_der).expect("parse");
    let anchors =
        [TrustAnchor::from_cert(root.clone()).expect("fixture CA is a usable trust anchor")];
    let policy = ValidationPolicy::new(PKITS_NOW);
    let result = pkix_path::validate_path(&[root], &anchors, &policy, &pkix_path::DefaultVerifier);
    let vp = result.expect("PKITS §4.1.2 must validate");
    assert_eq!(vp.anchor_index, 0);
    assert_eq!(vp.depth, 0);
}
