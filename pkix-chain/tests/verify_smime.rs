//! Integration tests for `pkix_chain::verify_smime_signer` and
//! `pkix_chain::verify_smime_recipient`.
//!
//! Fixtures: see `tests/fixtures/README.md`.
//!
//! Oracle: pyca/cryptography produced the DER fixtures; the Rust verifier
//! under test never participates in fixture creation.

use pkix_chain::{
    DefaultVerifier, Error, IdentityError, MailboxName, NoAiaFetcher, NoRevocation, TrustAnchor,
    verify_smime_recipient, verify_smime_signer,
};
use pkix_profiles::Rfc5280Profile;

mod common;
use common::{BEFORE, NOW, load_fixture};

// ---------------------------------------------------------------------------
// verify_smime_signer: positive path
// ---------------------------------------------------------------------------

#[test]
fn verify_smime_signer_ok() {
    let leaf = load_fixture("leaf-san-alice-example.der");
    let root = load_fixture("root.der");
    let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
    let chain = [leaf];
    let mailbox = MailboxName::parse("alice@example.com").unwrap();

    let vp = verify_smime_signer(
        &chain,
        &anchors,
        Some(&mailbox),
        &Rfc5280Profile,
        NOW,
        &DefaultVerifier,
        &NoRevocation,
        &NoAiaFetcher,
    )
    .expect("matching mailbox + valid chain must succeed");
    assert_eq!(vp.anchor_index, 0);
    assert_eq!(vp.depth, 0);
}

/// Domain comparison is case-insensitive (matches the SAN-side normalization).
#[test]
fn verify_smime_signer_domain_case_insensitive() {
    let leaf = load_fixture("leaf-san-alice-example.der");
    let root = load_fixture("root.der");
    let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
    let chain = [leaf];
    let mailbox = MailboxName::parse("alice@Example.COM").unwrap();

    assert!(
        verify_smime_signer(
            &chain,
            &anchors,
            Some(&mailbox),
            &Rfc5280Profile,
            NOW,
            &DefaultVerifier,
            &NoRevocation,
            &NoAiaFetcher,
        )
        .is_ok(),
        "mixed-case domain must match"
    );
}

// ---------------------------------------------------------------------------
// verify_smime_signer: identity binding failures
// ---------------------------------------------------------------------------

#[test]
fn verify_smime_signer_mailbox_mismatch_returns_identity_error() {
    let leaf = load_fixture("leaf-san-alice-example.der");
    let root = load_fixture("root.der");
    let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
    let chain = [leaf];
    let mailbox = MailboxName::parse("bob@example.com").unwrap();

    let err = verify_smime_signer(
        &chain,
        &anchors,
        Some(&mailbox),
        &Rfc5280Profile,
        NOW,
        &DefaultVerifier,
        &NoRevocation,
        &NoAiaFetcher,
    )
    .expect_err("mismatched mailbox must fail");
    assert!(
        matches!(err, Error::Identity(IdentityError::NoMatchingSan)),
        "expected Error::Identity(NoMatchingSan), got: {err:?}"
    );
}

#[test]
fn verify_smime_signer_missing_san_returns_identity_error() {
    let leaf = load_fixture("leaf-no-san.der");
    let root = load_fixture("root.der");
    let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
    let chain = [leaf];
    let mailbox = MailboxName::parse("alice@example.com").unwrap();

    let err = verify_smime_signer(
        &chain,
        &anchors,
        Some(&mailbox),
        &Rfc5280Profile,
        NOW,
        &DefaultVerifier,
        &NoRevocation,
        &NoAiaFetcher,
    )
    .expect_err("leaf without SAN must fail identity check");
    assert!(
        matches!(err, Error::Identity(IdentityError::MissingSan)),
        "expected Error::Identity(MissingSan), got: {err:?}"
    );
}

// ---------------------------------------------------------------------------
// verify_smime_signer: order-of-checks invariant
// ---------------------------------------------------------------------------

#[test]
fn verify_smime_signer_path_validation_runs_before_identity() {
    let leaf = load_fixture("leaf-san-alice-example.der");
    let root = load_fixture("root.der");
    let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
    let chain = [leaf];
    let mailbox = MailboxName::parse("alice@example.com").unwrap();

    let err = verify_smime_signer(
        &chain,
        &anchors,
        Some(&mailbox),
        &Rfc5280Profile,
        BEFORE,
        &DefaultVerifier,
        &NoRevocation,
        &NoAiaFetcher,
    )
    .expect_err("before notBefore must fail at path validation, not identity");
    assert!(
        matches!(err, Error::Path(_)),
        "expected Error::Path(_), got: {err:?}"
    );
}

// ---------------------------------------------------------------------------
// verify_smime_recipient: identical mechanics, distinct API
// ---------------------------------------------------------------------------

/// The two wrappers have byte-identical bodies; the distinct name is the
/// API-ergonomic distinction. Both must accept the same fixture+mailbox.
#[test]
fn verify_smime_recipient_ok() {
    let leaf = load_fixture("leaf-san-alice-example.der");
    let root = load_fixture("root.der");
    let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
    let chain = [leaf];
    let mailbox = MailboxName::parse("alice@example.com").unwrap();

    let vp = verify_smime_recipient(
        &chain,
        &anchors,
        Some(&mailbox),
        &Rfc5280Profile,
        NOW,
        &DefaultVerifier,
        &NoRevocation,
        &NoAiaFetcher,
    )
    .expect("matching mailbox + valid chain must succeed for recipient too");
    assert_eq!(vp.anchor_index, 0);
}

#[test]
fn verify_smime_recipient_mailbox_mismatch_returns_identity_error() {
    let leaf = load_fixture("leaf-san-alice-example.der");
    let root = load_fixture("root.der");
    let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
    let chain = [leaf];
    let mailbox = MailboxName::parse("eve@example.com").unwrap();

    let err = verify_smime_recipient(
        &chain,
        &anchors,
        Some(&mailbox),
        &Rfc5280Profile,
        NOW,
        &DefaultVerifier,
        &NoRevocation,
        &NoAiaFetcher,
    )
    .expect_err("mismatched mailbox must fail for recipient too");
    assert!(
        matches!(err, Error::Identity(IdentityError::NoMatchingSan)),
        "expected Error::Identity(NoMatchingSan), got: {err:?}"
    );
}

// ---------------------------------------------------------------------------
// BasicSmimeProfile wiring smoke test
// ---------------------------------------------------------------------------

/// Exercise the profile generic with `BasicSmimeProfile`. The profile sets
/// `required_leaf_eku = [id-kp-emailProtection]` and `require_rfc822_san`,
/// both of which the fixture satisfies.
#[test]
fn verify_smime_signer_with_basic_smime_profile() {
    use pkix_profiles::BasicSmimeProfile;

    let leaf = load_fixture("leaf-san-alice-example.der");
    let root = load_fixture("root.der");
    let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
    let chain = [leaf];
    let mailbox = MailboxName::parse("alice@example.com").unwrap();

    let vp = verify_smime_signer(
        &chain,
        &anchors,
        Some(&mailbox),
        &BasicSmimeProfile,
        NOW,
        &DefaultVerifier,
        &NoRevocation,
        &NoAiaFetcher,
    )
    .expect("BasicSmimeProfile + emailProtection-EKU leaf + rfc822 SAN must succeed");
    assert_eq!(vp.anchor_index, 0);
}

/// `None` skips the address match and nothing else.
///
/// The TLS client wrappers have always taken `Option`; the S/MIME ones
/// took a required mailbox, so path-only validation meant dropping to
/// `verify_chain` and reassembling the profile's policy by hand. They
/// now match. See PKIX-q9hv.23.
///
/// The case that makes this worth a test: a mailbox that would FAIL the
/// match must succeed when the identity is `None`, which proves the
/// argument is what gates the matching rather than something incidental
/// to the chain.
#[test]
fn verify_smime_signer_none_skips_the_address_match_only() {
    let leaf = load_fixture("leaf-san-alice-example.der");
    let root = load_fixture("root.der");
    let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
    let chain = [leaf];

    // First establish that this certificate does NOT match bob@, so the
    // None case below cannot pass by accident of the fixture matching
    // everything.
    let wrong = MailboxName::parse("bob@example.com").unwrap();
    let err = verify_smime_signer(
        &chain,
        &anchors,
        Some(&wrong),
        &Rfc5280Profile,
        NOW,
        &DefaultVerifier,
        &NoRevocation,
        &NoAiaFetcher,
    );
    assert!(
        err.is_err(),
        "the fixture must not match bob@example.com, or this test proves nothing"
    );

    // Same chain, same profile, no identity: the path still validates.
    let vp = verify_smime_signer(
        &chain,
        &anchors,
        None,
        &Rfc5280Profile,
        NOW,
        &DefaultVerifier,
        &NoRevocation,
        &NoAiaFetcher,
    )
    .expect("path-only validation must succeed where only the address differed");
    assert_eq!(vp.anchor_index, 0);
    assert_eq!(vp.depth, 0);
}
