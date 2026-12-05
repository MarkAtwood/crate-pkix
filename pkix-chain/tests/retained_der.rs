//! A chain that kept its DER reaches the same verdict, through the
//! umbrella, as one that did not.
//!
//! `pkix_path::validate_path` takes the signed message as a subslice when
//! the path element carries the certificate's own DER, and rebuilds it with
//! an encoder when it does not. That is worth about 61% of path validation
//! and it removes the assumption the encoder rests on — see
//! `pkix_path::tbs_der_slice`. None of it reaches a caller of this crate
//! unless the whole way down is generic over the element type, so these
//! tests drive the public entry points with both and compare.
//!
//! What is actually being checked is agreement, not speed. Two code paths
//! that are both wrong agree, so each test below also pins the verdict
//! itself — a chain that should validate validates, one that should not
//! fails for the stated reason — and not merely that the two halves match.
//!
//! The AIA case is the one worth having. A reassembled chain is built from
//! certificates fetched off the network as bytes, which is exactly where
//! rebuilding them from a parse is both slowest and least justified, and
//! it is the path where the element type has to survive a trip through
//! `CertPool`, the path builder and `sans_io`'s state machine rather than
//! being handed straight to `validate_path`.
//!
//! Fixtures are NIST PKITS certificates, shared with `e2e.rs`.

use pkix_aia::{AiaFetcher, Error as AiaError};
use pkix_chain::{
    CertificateWithDer, DefaultVerifier, Error, NoRevocation, TrustAnchor, ValidationPolicy,
    verify_chain, verify_chain_default,
};
use x509_cert::Certificate;
use x509_cert::der::Decode as _;

/// Serves one certificate at one URI and nothing else, so no test here
/// touches the network.
struct OneCert {
    uri: &'static str,
    der: &'static [u8],
}

impl AiaFetcher for OneCert {
    fn fetch(&self, uri: &str) -> Result<Vec<u8>, AiaError> {
        if uri == self.uri {
            Ok(self.der.to_vec())
        } else {
            Err(AiaError::HttpStatus(404))
        }
    }
}

/// 2020-01-01T00:00:00Z, inside the PKITS fixtures' validity window.
const PKITS_NOW: u64 = 1_577_836_800;

const TRUST_ANCHOR_DER: &[u8] =
    include_bytes!("../../pkix-path/tests/pkits/certs/TrustAnchorRootCertificate.crt");
const GOOD_CA_DER: &[u8] = include_bytes!("../../pkix-path/tests/pkits/certs/GoodCACert.crt");
const VALID_EE_DER: &[u8] =
    include_bytes!("../../pkix-path/tests/pkits/certs/ValidCertificatePathTest1EE.crt");
const EXPIRED_EE_DER: &[u8] =
    include_bytes!("../../pkix-path/tests/pkits/certs/InvalidEEnotAfterDateTest6EE.crt");

/// The AIA fixtures from `aia_chain_build.rs`: this leaf's `caIssuers`
/// points at `AIA_URI`, and the PKITS certificates above carry no AIA at
/// all, so reassembly has to use these.
const AIA_ROOT_DER: &[u8] = include_bytes!("fixtures/root.der");
const AIA_INTERMEDIATE_DER: &[u8] = include_bytes!("fixtures/intermediate.der");
const AIA_LEAF_DER: &[u8] = include_bytes!("fixtures/leaf-via-intermediate.der");
const AIA_URI: &str = "http://example.test/intermediate.der";

fn cert(der: &[u8]) -> Certificate {
    Certificate::from_der(der).expect("fixture should be a valid certificate")
}

/// An owning container, because `verify_chain` may reassemble the chain
/// from fetched bytes and a borrowed buffer could not hold them. See
/// `pkix_path::DecodeCertificate`.
fn held(der: &[u8]) -> CertificateWithDer<Vec<u8>> {
    CertificateWithDer::from_der(der.to_vec()).expect("fixture should be a valid certificate")
}

fn anchors() -> [TrustAnchor; 1] {
    [
        TrustAnchor::from_cert(cert(TRUST_ANCHOR_DER))
            .expect("PKITS root is a usable trust anchor"),
    ]
}

fn policy() -> ValidationPolicy {
    ValidationPolicy::new(PKITS_NOW)
}

/// A valid chain validates either way, and the two agree.
#[test]
fn a_valid_chain_validates_with_and_without_retained_der() {
    let anchors = anchors();
    let policy = policy();

    let parsed = [cert(VALID_EE_DER), cert(GOOD_CA_DER)];
    let retained = [held(VALID_EE_DER), held(GOOD_CA_DER)];

    let by_parsed = verify_chain_default(&parsed, &anchors, &policy, &NoRevocation);
    let by_retained = verify_chain_default(&retained, &anchors, &policy, &NoRevocation);

    by_parsed
        .as_ref()
        .expect("the PKITS valid path should verify");
    by_retained
        .as_ref()
        .expect("retaining the DER must not change that");
    assert_eq!(
        format!("{by_parsed:?}"),
        format!("{by_retained:?}"),
        "the two element types must reach the same ValidatedPath"
    );
}

/// A chain that should fail fails the same way either way.
///
/// The other direction, and it matters more than the success: a retained
/// chain that accepted something a parsed one rejected would be a hole, and
/// agreement on success alone would not notice. The leaf here is past its
/// `notAfter` at `PKITS_NOW`, which is not an AIA-recoverable failure, so
/// both calls take the fast path and stop at the same place.
#[test]
fn an_expired_leaf_fails_the_same_way_either_way() {
    let anchors = anchors();
    let policy = policy();

    let parsed = [cert(EXPIRED_EE_DER), cert(GOOD_CA_DER)];
    let retained = [held(EXPIRED_EE_DER), held(GOOD_CA_DER)];

    let by_parsed = verify_chain_default(&parsed, &anchors, &policy, &NoRevocation);
    let by_retained = verify_chain_default(&retained, &anchors, &policy, &NoRevocation);

    assert!(
        matches!(by_parsed, Err(Error::Path(_))),
        "the expired leaf should fail path validation, got {by_parsed:?}"
    );
    assert_eq!(
        format!("{by_parsed:?}"),
        format!("{by_retained:?}"),
        "the two element types must fail identically, down to the reason"
    );
}

/// The retained element really is carrying the bytes.
///
/// The premise guard. Every agreement test above would still pass if
/// `CertificateWithDer` quietly reported no signed bytes, because the
/// fallback produces the same answer — that is the whole point of the
/// fallback. Then none of this would be testing the retained path.
#[test]
fn the_retained_elements_supply_their_signed_bytes() {
    use pkix_chain::PathCertificate as _;

    for (label, der) in [
        ("leaf", VALID_EE_DER),
        ("ca", GOOD_CA_DER),
        ("anchor", TRUST_ANCHOR_DER),
    ] {
        let element = held(der);
        let tbs = element
            .signed_tbs()
            .unwrap_or_else(|| panic!("{label}: a retained element must supply its signed bytes"));
        assert_eq!(
            tbs,
            pkix_path::tbs_der_slice(der).expect("slice"),
            "{label}: and they must be the certificate's own"
        );
        assert!(
            pkix_path::PathCertificate::signed_tbs(&cert(der)).is_none(),
            "{label}: a bare Certificate has none to supply, which is what \
             makes the comparison above meaningful"
        );
    }
}

/// Reassembly through AIA keeps the element type, so a fetched
/// intermediate arrives with its bytes.
///
/// This is the half that had to travel: the supplied chain is missing its
/// intermediate, so the fast path fails as AIA-recoverable and the slow
/// path rebuilds the chain through `CertPool`, the path builder and
/// `sans_io`'s state machine. Every one of those had to become generic for
/// the fetched certificate to arrive as anything but a bare parse.
#[test]
fn an_aia_reassembled_chain_keeps_the_element_type() {
    let anchors = [TrustAnchor::from_cert(cert(AIA_ROOT_DER))
        .expect("the AIA fixture root is a usable trust anchor")];
    let policy = ValidationPolicy::new(PKITS_NOW);
    let fetcher = OneCert {
        uri: AIA_URI,
        der: AIA_INTERMEDIATE_DER,
    };

    // Leaf only. The intermediate has to be fetched.
    let parsed = [cert(AIA_LEAF_DER)];
    let retained = [held(AIA_LEAF_DER)];

    let by_parsed = verify_chain(
        &parsed,
        &anchors,
        &policy,
        &DefaultVerifier,
        &NoRevocation,
        &fetcher,
    );
    let by_retained = verify_chain(
        &retained,
        &anchors,
        &policy,
        &DefaultVerifier,
        &NoRevocation,
        &fetcher,
    );

    let a = by_parsed.expect("AIA should supply the missing intermediate");
    let b = by_retained.expect("and must do so for a retained chain too");
    assert_eq!(
        a.depth, 1,
        "one fetched intermediate sits between leaf and anchor"
    );
    assert_eq!(
        format!("{a:?}"),
        format!("{b:?}"),
        "reassembly must reach the same path either way"
    );
}
