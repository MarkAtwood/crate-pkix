//! RFC 5280 §4.2.1.9 `pathLenConstraint` on the trust anchor (PKIX-zr0n).
//!
//! §6.1 never examines the anchor, so this is not a §6.1 step. RFC 6818
//! §4 leaves an implementation "free to make use of any additional
//! information that is included in a trust anchor representation, or to
//! ignore such information", and `TrustAnchor` uses it -- the fifth
//! anchor constraint retained, after the validity window,
//! `nameConstraints`, EKU and `cRLSign`.
//!
//! 820 of the 2,409 self-signed CA certificates in
//! `third_party/trust-stores` assert a `pathLenConstraint` and 692 assert
//! zero, so ignoring it discarded a statement issuers make constantly,
//! and OpenSSL enforces it -- `pkix-path` was accepting chains
//! `openssl verify` rejects.
//!
//! Fixtures: the three-certificate chain from `tests/fixtures/anchor-nc`
//! (root -> ICA -> leaf), with the root's `BasicConstraints` rewritten in
//! place. Editing the root's TBS breaks only the root's own
//! self-signature, which nothing checks: the ICA was signed by the root's
//! private key and verifies against the root's public key, which this
//! does not touch.

#![cfg(any(feature = "p256", feature = "p384", feature = "rsa"))]

mod support {
    pub mod raw_cert;
}

use der::{Decode as _, asn1::OctetString};
use pkix_path::{DefaultVerifier, Error, TrustAnchor, ValidationPolicy, validate_path};
use x509_cert::Certificate;

/// Inside the fixtures' validity window (2000-01-01 to 2050-01-01).
const NOW: u64 = 1_735_689_600; // 2025-01-01T00:00:00Z

const OID_BASIC_CONSTRAINTS: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("2.5.29.19");

fn load(name: &str) -> Certificate {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/anchor-nc")
        .join(name);
    let der = std::fs::read(&path).unwrap_or_else(|e| panic!("read {name}: {e}"));
    Certificate::from_der(&der).unwrap_or_else(|e| panic!("parse {name}: {e}"))
}

/// `BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE,
/// pathLenConstraint INTEGER (0..MAX) OPTIONAL }`, written out so the
/// test does not depend on an encoder to say what it means:
/// SEQUENCE(6) { BOOLEAN TRUE, INTEGER n }.
fn ca_with_path_len(n: u8) -> [u8; 8] {
    [0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, n]
}

/// The same certificate with its `BasicConstraints` replaced.
fn with_basic_constraints(cert: &Certificate, value: &[u8]) -> Certificate {
    support::raw_cert::edit_cert(cert, |raw| {
        let exts = raw
            .tbs_certificate
            .extensions
            .as_mut()
            .expect("fixture must have extensions");
        for ext in exts.iter_mut() {
            if ext.extn_id == OID_BASIC_CONSTRAINTS {
                ext.extn_value = OctetString::new(value).expect("OctetString::new");
            }
        }
    })
}

fn chain_under_root(root: Certificate) -> pkix_path::Result<pkix_path::ValidatedPath> {
    let anchor = TrustAnchor::from_cert(root).expect("fixture root is a usable anchor");
    validate_path(
        &[load("nc_int_ok_leaf.der"), load("nc_int_ok.der")],
        &[anchor],
        &ValidationPolicy::new(NOW),
        &DefaultVerifier,
    )
}

/// The control: the fixture chain validates with the root as published.
///
/// Without it, every refusal below could be the editing helper producing
/// a certificate that fails for some unrelated reason.
#[test]
fn the_unedited_chain_validates() {
    chain_under_root(load("nc_int_root.der")).expect("the fixture chain is valid");
}

/// The constraint reaches `TrustAnchor`, which is the half that would
/// otherwise fail silently: enforcement cannot work if the field is never
/// populated, and a chain-level test alone could not tell the two apart.
#[test]
fn the_constraint_is_read_from_the_certificate() {
    let as_published = TrustAnchor::from_cert(load("nc_int_root.der")).expect("anchor");
    assert_eq!(
        as_published.path_len_constraint, None,
        "the fixture root states no pathLenConstraint"
    );

    for n in [0u8, 1, 7] {
        let edited = with_basic_constraints(&load("nc_int_root.der"), &ca_with_path_len(n));
        let anchor = TrustAnchor::from_cert(edited).expect("anchor");
        assert_eq!(
            anchor.path_len_constraint,
            Some(n),
            "pathLenConstraint {n} must reach the anchor"
        );
    }
}

/// One intermediate is exactly what `pathLen 1` permits.
#[test]
fn one_intermediate_is_permitted_by_path_len_one() {
    let root = with_basic_constraints(&load("nc_int_root.der"), &ca_with_path_len(1));
    chain_under_root(root).expect("one intermediate is within pathLen 1");
}

/// `pathLen 0` forbids it.
#[test]
fn one_intermediate_is_refused_by_path_len_zero() {
    let root = with_basic_constraints(&load("nc_int_root.der"), &ca_with_path_len(0));
    let err = chain_under_root(root).expect_err("pathLen 0 permits no intermediate");
    assert_eq!(
        err,
        Error::PathTooLong,
        "the refusal must be PathTooLong, the same error the in-path check \
         at §6.1.4(l) reports, or a caller cannot tell the two apart"
    );
}

/// An anchor built by [`TrustAnchor::new`] has no certificate to read, so
/// it states no limit and constrains nothing.
///
/// A caller who supplies a bare subject and key has said nothing about
/// depth, and inventing a limit for them would refuse chains they never
/// asked to refuse.
#[test]
fn an_anchor_without_a_certificate_states_no_limit() {
    let root = load("nc_int_root.der");
    let bare = TrustAnchor::new(
        root.tbs_certificate().subject().clone(),
        root.tbs_certificate().subject_public_key_info().clone(),
    );
    assert_eq!(bare.path_len_constraint, None);
    validate_path(
        &[load("nc_int_ok_leaf.der"), load("nc_int_ok.der")],
        &[bare],
        &ValidationPolicy::new(NOW),
        &DefaultVerifier,
    )
    .expect("a bare anchor constrains no depth");
}
