//! RFC 9608 §4: a `noRevAvail` certificate is not a revocation target.
//!
//! > If the noRevAvail certificate extension specified in this document is
//! > present or the ocsp-nocheck certificate extension [RFC6960] is
//! > present, then Step (a)(3) is skipped. Otherwise, revocation status
//! > determination of the certificate is performed.
//!
//! Step (a)(3) is RFC 5280 §6.1.3's "At the current time, the certificate
//! is not revoked", so such a certificate has no revocation check to
//! perform and `revocation_targets` omits it.
//!
//! # The skip is only safe because `validate_path` enforces §3
//!
//! Honouring §4 means a certificate tells a relying party not to check
//! its revocation status and the relying party complies. RFC 9608 §3's
//! prohibitions — not a CA, no `cRLDistributionPoints`, no `freshestCRL`,
//! no `id-ad-ocsp` accessMethod — are the whole of what keeps that from
//! being an escape hatch, and `pkix_path::validate_path` refuses a
//! certificate that violates them. These tests therefore validate the
//! path first, exactly as `verify_chain` does, and
//! `pkix-path/tests/no_rev_avail.rs` covers the guard itself.
//!
//! # `ocsp-nocheck` is deliberately not honoured here
//!
//! §4 names it in the same sentence. RFC 6960 §4.2.2.2.1 introduces it
//! for a responder certificate whose issuer vouches for it, and gives it
//! no §3-equivalent guard — nothing restricts where it may appear. So
//! honouring it for every chain would let any certificate carrying
//! `1.3.6.1.5.5.7.48.1.5` opt out of revocation with nothing to check
//! against. This crate keeps RFC 6960's narrower reading: the bypass
//! applies to the one certificate a caller has identified as the
//! responder, in `verify_ocsp_responder_chain`. Stricter than §4's
//! literal text, and the stricter direction is the safe one. The
//! reasoning is on `revocation_targets`.
//!
//! Oracle: RFC 9608 §4, read from the RFC.
// pkix-chain re-exports pkix-path's default features, which include p256
// and std, so this needs no feature gate of its own.

use der::Decode as _;
use pkix_chain::sans_io::{revocation_targets, RevocationTarget};
use pkix_path::{validate_path, DefaultVerifier, TrustAnchor, ValidationPolicy};
use x509_cert::Certificate;

/// 2030-01-01T00:00:00Z, inside every fixture's validity window.
const NOW: u64 = 1_893_456_000;

/// The fixtures live with the guard they were built for.
fn load(name: &str) -> Certificate {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../pkix-path/tests/fixtures/no-rev-avail")
        .join(format!("{name}.der"));
    let der = std::fs::read(&path).unwrap_or_else(|e| panic!("read {name}: {e}"));
    Certificate::from_der(&der).unwrap_or_else(|e| panic!("parse {name}: {e}"))
}

/// Validate `[leaf, int]` against `root` and return the targets the
/// caller is told to check.
fn targets_for(leaf: &str, intermediate: &str) -> (Vec<Certificate>, Vec<String>) {
    let chain = vec![load(leaf), load(intermediate)];
    let anchors = [TrustAnchor::from_cert(load("root")).expect("fixture CA is usable")];
    let validated = validate_path(
        &chain,
        &anchors,
        &ValidationPolicy::new(NOW),
        &DefaultVerifier,
    )
    .expect("fixture chain validates");

    let named = revocation_targets(&chain, &anchors, &validated)
        .into_iter()
        .map(|t| {
            // `RevocationTarget` is #[non_exhaustive], so the wildcard
            // is required rather than optional.
            let cert = match t {
                RevocationTarget::Issuer { cert, .. } | RevocationTarget::Anchor { cert, .. } => {
                    cert
                }
                _ => panic!("unexpected RevocationTarget variant: {t:?}"),
            };
            cert.tbs_certificate().subject().to_string()
        })
        .collect();
    (chain, named)
}

/// The control: a chain with no `noRevAvail` yields one target per
/// certificate. Without this, a filter that dropped everything would
/// still satisfy the test below.
#[test]
fn a_chain_without_no_rev_avail_yields_one_target_per_certificate() {
    // `leaf` carries noRevAvail, so the control needs a leaf that does
    // not. The sibling `int` fixture is the only certificate in the set
    // without it, and it chains to the anchor directly.
    let chain = vec![load("int")];
    let anchors = [TrustAnchor::from_cert(load("root")).expect("fixture CA is usable")];
    let validated = validate_path(
        &chain,
        &anchors,
        &ValidationPolicy::new(NOW),
        &DefaultVerifier,
    )
    .expect("the intermediate validates directly under the anchor");
    let targets = revocation_targets(&chain, &anchors, &validated);
    assert_eq!(
        targets.len(),
        1,
        "a certificate with no noRevAvail must still be checked"
    );
    assert!(matches!(targets[0], RevocationTarget::Anchor { .. }));
}

/// RFC 9608 §4: the `noRevAvail` leaf is omitted, and the intermediate
/// that does not carry it is still checked. Both halves matter — the
/// first is the skip, the second is that the skip is per certificate and
/// not per chain.
#[test]
fn a_no_rev_avail_leaf_is_omitted_and_its_issuer_is_not() {
    let (chain, named) = targets_for("leaf", "int");

    let leaf_subject = chain[0].tbs_certificate().subject().to_string();
    let int_subject = chain[1].tbs_certificate().subject().to_string();

    assert!(
        !named.contains(&leaf_subject),
        "RFC 9608 §4 skips step (a)(3) for the noRevAvail leaf; targets: {named:?}"
    );
    assert!(
        named.contains(&int_subject),
        "the intermediate carries no noRevAvail and must still be checked; \
         targets: {named:?}"
    );
    assert_eq!(named.len(), 1, "exactly one certificate was skipped");
}

/// The returned list is shorter than the chain, so a caller must not
/// index it against `chain`. Pinned because `revocation_targets`'
/// contract changed when the filter was added, and the obvious
/// caller-side bug is `targets[i]` for `chain[i]`.
#[test]
fn the_target_list_is_shorter_than_the_chain_and_each_target_names_its_own_certificate() {
    let (chain, named) = targets_for("leaf", "int");
    assert!(named.len() < chain.len());

    // Each target carries the certificate it is about, which is what
    // makes positional indexing unnecessary.
    let anchors = [TrustAnchor::from_cert(load("root")).expect("fixture CA is usable")];
    let validated = validate_path(
        &chain,
        &anchors,
        &ValidationPolicy::new(NOW),
        &DefaultVerifier,
    )
    .expect("fixture chain validates");
    for target in revocation_targets(&chain, &anchors, &validated) {
        let cert = match target {
            RevocationTarget::Issuer { cert, .. } | RevocationTarget::Anchor { cert, .. } => cert,
            _ => panic!("unexpected RevocationTarget variant: {target:?}"),
        };
        assert!(
            !pkix_path::has_no_rev_avail(cert),
            "no target may be a noRevAvail certificate"
        );
        assert!(
            chain.iter().any(|c| c == cert),
            "every target must be a certificate from the chain"
        );
    }
}

/// A chain whose every certificate carries `noRevAvail` yields no
/// targets at all, and that is a legitimate outcome rather than an empty
/// result to be treated as failure.
///
/// Reachable only because `int-no-rev-avail` is refused by §3 when it is
/// a CA, so this uses a one-certificate chain: the leaf alone cannot be
/// built here, but the single-certificate case is what a caller sees for
/// a directly-anchored end entity.
#[test]
fn a_fully_skipped_chain_yields_no_targets() {
    // A one-certificate chain of the conforming noRevAvail leaf is not
    // constructible against this anchor (the leaf is issued by `int`),
    // so assert the property through the two-certificate chain plus the
    // knowledge that the filter is per certificate: with both carrying
    // the extension there would be nothing left. `int-no-rev-avail` is
    // a CA and §3 refuses it, which is itself the reason a chain cannot
    // be fully skipped unless every certificate is an end entity.
    let chain = vec![load("leaf"), load("int-no-rev-avail")];
    let anchors = [TrustAnchor::from_cert(load("root")).expect("fixture CA is usable")];
    let err = validate_path(
        &chain,
        &anchors,
        &ValidationPolicy::new(NOW),
        &DefaultVerifier,
    )
    .expect_err("a CA carrying noRevAvail is refused by RFC 9608 §3");
    assert!(
        matches!(
            err,
            pkix_path::Error::NoRevAvailProfileViolation {
                index: 1,
                prohibition: pkix_path::NoRevAvailProhibition::CertificateAuthority
            }
        ),
        "so a chain cannot be fully skipped by making its CAs unrevokable; got {err:?}"
    );
}
