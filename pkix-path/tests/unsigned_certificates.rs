//! RFC 9925 §4: a validator must reject `id-alg-unsigned`.
//!
//! RFC 9925 (2026) defines a profile for an unsigned X.509 certificate --
//! a container for subject information with no issuer, used where a
//! self-signature would be a placeholder with no security value. Its
//! §3.1 placeholder algorithm is `id-alg-unsigned`
//! (`1.3.6.1.5.5.7.6.36`), with parameters omitted and a zero-length
//! `signatureValue`.
//!
//! §4 is unambiguous about what a relying party does with one:
//!
//! > X.509 signatures of type id-alg-unsigned are always invalid: [...]
//! > When verifying X.509 signatures, receivers MUST reject id-alg-
//! > unsigned. In particular, X.509 validators MUST NOT accept id-alg-
//! > unsigned in the place of a signature in the certification path.
//!
//! §5 names the hazard, and it is a familiar one: "If an application
//! accepts id-alg-unsigned as part of a certification path [...] the
//! signature check would be bypassed", with "vulnerabilities analogous
//! to those described in [JWT]" -- `alg: none`.
//!
//! # Why this file exists when nothing here implements RFC 9925
//!
//! §4 also says how to comply, and it is to do nothing:
//!
//! > X.509 applications are thus RECOMMENDED to satisfy these
//! > requirements by ignoring this document and instead treating
//! > id-alg-unsigned as the same as an unrecognized signature algorithm.
//!
//! `pkix-path` recognises no such algorithm, so it complies by
//! construction. That is a claim about an absence, though, and an
//! absence is exactly what a refactor removes without noticing: a
//! verifier that grew a permissive fallback, or a `validate_path` that
//! treated `UnsupportedAlgorithm` as "cannot check, carry on", would
//! both reintroduce `alg: none` and no existing test would fail. These
//! tests are the regression bound on that.
//!
//! Oracle: RFC 9925 §3.1 for the encoding, §4 for the verdict.
#![cfg(all(feature = "p256", feature = "std"))]

mod support {
    pub mod raw_cert;
}

use der::{asn1::BitString, Decode as _};
use pkix_path::{
    validate_path, DefaultVerifier, Error, SignatureVerifier, TrustAnchor, ValidationPolicy,
    VerificationErrorKind,
};
use spki::{AlgorithmIdentifierOwned, AlgorithmIdentifierRef, SubjectPublicKeyInfoRef};
use x509_cert::der::{asn1::ObjectIdentifier, Encode as _};
use x509_cert::Certificate;

use support::raw_cert::edit_cert;

/// `id-alg-unsigned` — RFC 9925 §3.1.
const OID_ALG_UNSIGNED: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.36");

/// 2030-01-01T00:00:00Z, inside the fixture validity windows.
const NOW: u64 = 1_893_456_000;
const DIR: &str = "tests/fixtures/leaf-only-checks";

fn load(name: &str) -> Certificate {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(DIR)
        .join(name);
    let der = std::fs::read(&path).unwrap_or_else(|e| panic!("read {name}: {e}"));
    Certificate::from_der(&der).unwrap_or_else(|e| panic!("parse {name}: {e}"))
}

/// Rewrite a certificate into RFC 9925 §3.1 form: both
/// `AlgorithmIdentifier`s `id-alg-unsigned` with parameters omitted, and
/// a zero-length `signatureValue`.
fn make_unsigned(cert: &Certificate) -> Certificate {
    let alg = AlgorithmIdentifierOwned {
        oid: OID_ALG_UNSIGNED,
        parameters: None,
    };
    edit_cert(cert, |c| {
        c.tbs_certificate.signature = alg.clone();
        c.signature_algorithm = alg;
        c.signature = BitString::new(0, []).expect("empty BIT STRING");
    })
}

fn policy() -> ValidationPolicy {
    ValidationPolicy::new(NOW)
}

/// The control: the unmodified chain validates. Every rejection below
/// has to be attributable to the one field this file changes, and
/// without this that is an assumption.
#[test]
fn the_unmodified_chain_validates() {
    let chain = [load("leaf.der"), load("int.der")];
    let anchors = [TrustAnchor::from_cert(load("root.der")).expect("fixture CA is usable")];
    validate_path(&chain, &anchors, &policy(), &DefaultVerifier)
        .expect("the fixture chain is valid, or the rest of this file proves nothing");
}

/// RFC 9925 §4, at the verifier: `id-alg-unsigned` is not an algorithm
/// `DefaultVerifier` will verify under. Reported as
/// `UnsupportedAlgorithm` rather than `InvalidSignature`, which is the
/// §4-recommended "same as an unrecognized signature algorithm"
/// behaviour.
#[test]
fn the_default_verifier_does_not_recognise_id_alg_unsigned() {
    let leaf = load("leaf.der");
    let key_der = leaf
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .expect("encode SPKI");
    let alg_der = AlgorithmIdentifierOwned {
        oid: OID_ALG_UNSIGNED,
        parameters: None,
    }
    .to_der()
    .expect("encode AlgorithmIdentifier");

    let kind = DefaultVerifier
        .verify_signature(
            AlgorithmIdentifierRef::from_der(&alg_der).expect("algorithm identifier"),
            SubjectPublicKeyInfoRef::from_der(&key_der).expect("SPKI"),
            b"any message at all",
            // An empty signature, as RFC 9925 §3.1 requires. The point
            // is that the algorithm is refused before anything looks at
            // this.
            &[],
        )
        .expect_err("RFC 9925 §4: a verifying receiver MUST reject id-alg-unsigned");
    assert_eq!(kind.kind(), VerificationErrorKind::UnsupportedAlgorithm);
}

/// RFC 9925 §4's stronger sentence: "X.509 validators MUST NOT accept
/// id-alg-unsigned in the place of a signature in the certification
/// path." The leaf is rewritten into a conforming unsigned certificate
/// and the whole path must fail.
#[test]
fn an_unsigned_leaf_is_rejected_by_validate_path() {
    let chain = [make_unsigned(&load("leaf.der")), load("int.der")];
    let anchors = [TrustAnchor::from_cert(load("root.der")).expect("fixture CA is usable")];

    let err = validate_path(&chain, &anchors, &policy(), &DefaultVerifier)
        .expect_err("RFC 9925 §4 and §5: accepting this is the alg:none bypass");
    assert!(
        matches!(
            err,
            Error::SignatureNotVerified { index: 0, .. } | Error::SignatureInvalid { index: 0 }
        ),
        "the rejection must be about the leaf's signature, not an \
         incidental defect of the rewritten certificate; got {err:?}"
    );
}

/// The same for an intermediate, because the two positions take
/// different code paths through `chain_walk` and the §4 sentence is
/// about the path rather than about one position in it.
#[test]
fn an_unsigned_intermediate_is_rejected_by_validate_path() {
    let chain = [load("leaf.der"), make_unsigned(&load("int.der"))];
    let anchors = [TrustAnchor::from_cert(load("root.der")).expect("fixture CA is usable")];

    let err = validate_path(&chain, &anchors, &policy(), &DefaultVerifier)
        .expect_err("RFC 9925 §4: not in the place of a signature in the path");
    assert!(
        matches!(
            err,
            Error::SignatureNotVerified { .. } | Error::SignatureInvalid { .. }
        ),
        "got {err:?}"
    );
}

/// An unsigned certificate carries a real public key, so it is a usable
/// trust anchor and `TrustAnchor::from_cert` accepts it. That is not a
/// §4 violation and is worth pinning as the boundary of §4's reach: a
/// trust anchor is trusted out-of-band and its own signature is never
/// verified, which is the scenario RFC 9925 §1 was written for.
///
/// What §4 forbids is accepting the algorithm *in the path*, and the
/// tests above cover that. Note the chain below is the unmodified one --
/// the anchor being unsigned does not make the certificates it issued
/// unverifiable, because the anchor's key is unchanged.
#[test]
fn an_unsigned_trust_anchor_is_usable_because_its_signature_is_never_checked() {
    let unsigned_root = make_unsigned(&load("root.der"));
    let anchors = [TrustAnchor::from_cert(unsigned_root)
        .expect("a trust anchor's own signature is not verified, so §3.1's placeholder is no bar")];
    let chain = [load("leaf.der"), load("int.der")];
    validate_path(&chain, &anchors, &policy(), &DefaultVerifier)
        .expect("RFC 9925 §1's use case: the anchor is trusted out-of-band");
}
