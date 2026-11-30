//! RFC 9608 §3: a `noRevAvail` certificate that contradicts itself is invalid.
//!
//! RFC 9608 (2024) lets a CA state that no revocation information will
//! ever be published for a certificate. §3 forbids four things alongside
//! the extension and ends:
//!
//! > If any of the above are violated in a certificate, then the relying
//! > party MUST consider the certificate invalid.
//!
//! # Why a crate that checks no revocation enforces this
//!
//! §4 skips RFC 5280 §6.1.3 step (a)(3) for a `noRevAvail` certificate,
//! and `pkix-chain` implements that by dropping such a certificate from
//! `revocation_targets`. So the certificate gets to tell a relying party
//! not to check its revocation status.
//!
//! §3 is the entirety of what keeps that from being an escape hatch. A
//! conforming `noRevAvail` certificate names nowhere revocation
//! information could be published, so skipping costs nothing; one that
//! names a CRL or an OCSP responder asserts two incompatible things, and
//! accepting it while honouring §4 would let anyone who can get the
//! extension into a certificate escape revocation permanently.
//!
//! The guard runs in `chain_walk`, for every certificate, before any
//! revocation work is scheduled and whether or not the caller does any.
//!
//! Fixtures are signed rather than edited: `raw_cert::edit_cert` rewrites
//! the TBSCertificate, so `validate_path` rejects an edited certificate
//! with `SignatureInvalid` before reaching any extension check. See
//! `tests/fixtures/no-rev-avail/gen.py`.
//!
//! Oracle: RFC 9608 §3, read from the RFC.
#![cfg(all(feature = "p256", feature = "std"))]

use der::Decode as _;
use pkix_path::{
    DefaultVerifier, Error, NoRevAvailProhibition, TrustAnchor, ValidationPolicy, has_no_rev_avail,
    validate_path,
};
use x509_cert::Certificate;

/// 2030-01-01T00:00:00Z, inside every fixture's validity window.
const NOW: u64 = 1_893_456_000;
const DIR: &str = "tests/fixtures/no-rev-avail";

fn load(name: &str) -> Certificate {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(DIR)
        .join(format!("{name}.der"));
    let der = std::fs::read(&path).unwrap_or_else(|e| panic!("read {name}: {e}"));
    Certificate::from_der(&der).unwrap_or_else(|e| panic!("parse {name}: {e}"))
}

/// Validate `leaf` under `int` under `root`.
fn run(leaf: &str, intermediate: &str) -> Result<(), Error> {
    let chain = [load(leaf), load(intermediate)];
    let anchors = [TrustAnchor::from_cert(load("root")).expect("fixture CA is usable")];
    validate_path(
        &chain,
        &anchors,
        &ValidationPolicy::new(NOW),
        &DefaultVerifier,
    )
    .map(|_| ())
}

/// The control. `leaf` carries `noRevAvail` and nothing §3 forbids, so it
/// validates — the guard must not reject what RFC 9608 exists to permit,
/// and every rejection below has to be attributable to the one extension
/// its fixture adds.
#[test]
fn a_conforming_no_rev_avail_leaf_validates() {
    assert!(
        has_no_rev_avail(&load("leaf")),
        "the control must actually carry the extension"
    );
    run("leaf", "int").expect("RFC 9608 §3 forbids companions, not the extension itself");
}

/// §3's second and third prohibitions: a certificate asserting that no
/// revocation information exists must not name where to fetch it.
#[test]
fn a_crl_pointer_alongside_no_rev_avail_is_refused() {
    for (fixture, expected) in [
        ("leaf-cdp", NoRevAvailProhibition::CrlDistributionPoints),
        ("leaf-freshest-crl", NoRevAvailProhibition::FreshestCrl),
    ] {
        let err =
            run(fixture, "int").expect_err("RFC 9608 §3: MUST consider the certificate invalid");
        assert!(
            matches!(
                err,
                Error::NoRevAvailProfileViolation { index: 0, prohibition }
                    if prohibition == expected
            ),
            "{fixture}: got {err:?}"
        );
    }
}

/// §3's fourth prohibition is on the `id-ad-ocsp` accessMethod, not on
/// the `authorityInfoAccess` extension. Both directions, because reading
/// it as "no AIA" is the obvious misreading and would reject conforming
/// certificates.
#[test]
fn only_the_ocsp_access_method_is_refused() {
    run("leaf-aia-ca-issuers", "int")
        .expect("§3 forbids an id-ad-ocsp accessMethod, not the AIA extension");

    let err = run("leaf-aia-ocsp", "int").expect_err("§3 forbids the id-ad-ocsp accessMethod");
    assert!(
        matches!(
            err,
            Error::NoRevAvailProfileViolation {
                index: 0,
                prohibition: NoRevAvailProhibition::OcspAccessMethod
            }
        ),
        "got {err:?}"
    );
}

/// An `authorityInfoAccess` that does not decode is refused rather than
/// passed over: §3's consequence is invalidity, and a prohibition that
/// cannot be shown to hold has not been met. Fail-closed.
///
/// The fixture generator asserts `cryptography` cannot parse this
/// extension either, so the certificate is genuinely malformed rather
/// than merely unusual.
#[test]
fn an_undecodable_aia_alongside_no_rev_avail_is_refused() {
    let err =
        run("leaf-aia-malformed", "int").expect_err("a prohibition that cannot be checked fails");
    assert!(
        matches!(
            err,
            Error::NoRevAvailProfileViolation {
                index: 0,
                prohibition: NoRevAvailProhibition::UndecodableAuthorityInfoAccess
            }
        ),
        "got {err:?}"
    );
}

/// §3's first prohibition, and the most serious. A CA whose own
/// revocation status can never be published cannot be withdrawn once
/// issued, and because `pkix-chain` skips revocation for a `noRevAvail`
/// certificate, accepting this would mean a permanently unrevokable CA.
///
/// Also pins the index: the error must name the intermediate, not the
/// leaf.
#[test]
fn a_ca_carrying_no_rev_avail_is_refused_at_its_own_index() {
    let err = run("leaf", "int-no-rev-avail")
        .expect_err("RFC 9608 §3: certificates for CAs MUST NOT include noRevAvail");
    assert!(
        matches!(
            err,
            Error::NoRevAvailProfileViolation {
                index: 1,
                prohibition: NoRevAvailProhibition::CertificateAuthority
            }
        ),
        "got {err:?}"
    );
}

/// RFC 9608 §2 requires `noRevAvail` to be non-critical. A critical one
/// is refused by the older and more general rule: RFC 5280 §6.1.3(a)(4)
/// rejects a certificate carrying a critical extension the implementation
/// does not recognise, and `noRevAvail` is not in this crate's
/// handled-critical set.
///
/// Pinned so that adding `noRevAvail` to that set — which would look like
/// housekeeping now that the crate reads the extension — cannot silently
/// make a critical one acceptable.
#[test]
fn a_critical_no_rev_avail_is_refused_as_an_unhandled_critical_extension() {
    let err = run("leaf-critical", "int").expect_err("RFC 9608 §2: criticality MUST be FALSE");
    assert!(
        matches!(err, Error::UnhandledCriticalExtension { index: 0 }),
        "got {err:?}"
    );
}

/// `has_no_rev_avail` is what `pkix-chain` reads to decide whether to
/// skip revocation, so it must agree with the fixtures the guard above
/// was built from.
#[test]
fn has_no_rev_avail_agrees_with_the_fixtures() {
    assert!(!has_no_rev_avail(&load("root")));
    assert!(!has_no_rev_avail(&load("int")));
    assert!(has_no_rev_avail(&load("int-no-rev-avail")));
    for leaf in [
        "leaf",
        "leaf-cdp",
        "leaf-freshest-crl",
        "leaf-aia-ocsp",
        "leaf-aia-ca-issuers",
        "leaf-aia-malformed",
        "leaf-critical",
    ] {
        assert!(has_no_rev_avail(&load(leaf)), "{leaf}");
    }
}
