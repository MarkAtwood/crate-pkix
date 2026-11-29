//! `OcspChecker`'s two entry points differ only in where the issuer
//! identity comes from, and this file is the assertion of that.
//!
//! [`RevocationChecker::check_revocation`] is handed the issuer as a
//! [`Certificate`]; [`RevocationChecker::check_revocation_against_anchor`]
//! is handed a [`TrustAnchor`], because a certificate issued directly by a
//! trust anchor has no issuer certificate in the path. Everything after
//! that substitution -- responder resolution, signature verification,
//! `SingleResponse` selection, `CertID` binding, freshness, status -- is
//! the same processing on the same bytes, so for an anchor built *from*
//! the issuer certificate the two must return the identical `Result`.
//!
//! That was not previously checkable. The two methods were two full
//! implementations of the RFC 6960 flow, ~80 lines each, and the hazard
//! was the obvious one: a fix applied to one and missed in the other. The
//! individual tests elsewhere in this crate drive both entry points for a
//! handful of cases, which catches a divergence only where someone
//! thought to look. This asserts the general property over every response
//! shape the fixtures can produce, so a re-divergence fails here whether
//! or not anyone adds a paired test for it.
//!
//! # Why agreement alone is not enough, and the byKey case
//!
//! Two paths that are both wrong agree. The second test here is what
//! stops that reading: it requires the table to reach a spread of
//! outcomes and several successes, so a change that broke both paths
//! identically fails there even though agreement still holds.
//!
//! `ocsp-rid-good-bykey.der` is the success that carries the most. A
//! `byKey` `ResponderId` matches on SHA-1 of the issuer's
//! `subjectPublicKey` bit string, and the `CertID` `issuerKeyHash` hashes
//! those same octets; both entry points now read them from the
//! `SubjectPublicKeyInfo` reference they hand over rather than from the
//! owned `BitString` on a certificate. The fixture's `KeyHash` was
//! computed outside this workspace over the real key bits, so this triple
//! returning `Ok` is the statement that the reference yields exactly
//! those octets.
//!
//! # Not covered here
//!
//! `CertID` mismatch, which needs an issuer that passes the responder-id
//! and signature checks while hashing differently. `ocsp_certid_binding.rs`
//! has the fixture for it and already drives both entry points.
//!
//! Fixtures are the ones documented in `ocsp_checker_tests.rs`; `NOW` is
//! the same 2026-06-01 00:00:00 UTC that file uses.

#![cfg(feature = "ocsp")]

use der::Decode as _;
use pkix_path::{DefaultVerifier, TrustAnchor};
use pkix_revocation::{OcspChecker, RevocationChecker as _};
use std::collections::BTreeSet;
use x509_cert::Certificate;

/// 2026-06-01 00:00:00 UTC.
const NOW: u64 = 1_780_272_000;

/// `(issuer certificate, certificate under check, OCSP response)`.
///
/// Chosen to spread across the outcomes the checker can reach: a good
/// status, both revoked forms, an unknown status, an expired window, a
/// corrupted signature, an issuer that did not issue the certificate,
/// both `ResponderId` forms and both of their failures, and all five
/// delegated-responder dispositions.
const TRIPLES: &[(&str, &str, &str)] = &[
    ("ocsp-ca.der", "ocsp-leaf-good.der", "ocsp-good.der"),
    ("ocsp-ca.der", "ocsp-leaf-revoked.der", "ocsp-revoked.der"),
    (
        "ocsp-ca.der",
        "ocsp-leaf-revoked.der",
        "ocsp-revoked-no-reason.der",
    ),
    ("ocsp-ca.der", "ocsp-leaf-good.der", "ocsp-unknown.der"),
    ("ocsp-ca.der", "ocsp-leaf-good.der", "ocsp-expired.der"),
    ("ocsp-ca.der", "ocsp-leaf-good.der", "ocsp-bad-sig.der"),
    // CA-A's response for a certificate CA-B issued: refused at step (0).
    ("ocsp-ca-a.der", "ocsp-ca-b-leaf.der", "ocsp-ca-a-good.der"),
    (
        "ocsp-rid-ca.der",
        "ocsp-rid-leaf-good.der",
        "ocsp-rid-good-byname.der",
    ),
    (
        "ocsp-rid-ca.der",
        "ocsp-rid-leaf-good.der",
        "ocsp-rid-good-bykey.der",
    ),
    (
        "ocsp-rid-ca.der",
        "ocsp-rid-leaf-good.der",
        "ocsp-rid-bad-byname.der",
    ),
    (
        "ocsp-rid-ca.der",
        "ocsp-rid-leaf-good.der",
        "ocsp-rid-bad-bykey.der",
    ),
    (
        "ocsp-delegated-ca.der",
        "ocsp-delegated-leaf.der",
        "ocsp-delegated-good.der",
    ),
    (
        "ocsp-delegated-ca.der",
        "ocsp-delegated-leaf.der",
        "ocsp-delegated-no-eku.der",
    ),
    (
        "ocsp-delegated-ca.der",
        "ocsp-delegated-leaf.der",
        "ocsp-delegated-wrong-ca.der",
    ),
    (
        "ocsp-delegated-ca.der",
        "ocsp-delegated-leaf.der",
        "ocsp-delegated-expired-cert.der",
    ),
    (
        "ocsp-delegated-ca.der",
        "ocsp-delegated-leaf.der",
        "ocsp-delegated-bad-sig.der",
    ),
];

fn fixture(name: &str) -> Vec<u8> {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {name}: {e}"))
}

fn load_cert(name: &str) -> Certificate {
    Certificate::from_der(&fixture(name)).unwrap_or_else(|e| panic!("parse {name}: {e}"))
}

fn checker(response: &str) -> OcspChecker<DefaultVerifier> {
    OcspChecker::new(fixture(response), NOW, DefaultVerifier)
        .unwrap_or_else(|e| panic!("{response} should be a valid OCSP response: {e:?}"))
}

/// The `Result` each entry point produces for one triple, rendered for
/// comparison.
///
/// `Debug` is used because this needs to distinguish outcomes, not to make
/// a claim about any rendering: the only thing asserted of these strings
/// is that two of them are equal, or that a set of them has a certain
/// size.
fn outcomes(issuer_name: &str, leaf_name: &str, response: &str) -> (String, String) {
    let issuer = load_cert(issuer_name);
    let leaf = load_cert(leaf_name);
    let anchor = TrustAnchor::from_cert_ref(&issuer)
        .unwrap_or_else(|e| panic!("{issuer_name} should be a usable trust anchor: {e:?}"));

    let by_cert = checker(response).check_revocation(&leaf, &issuer);
    let by_anchor = checker(response).check_revocation_against_anchor(&leaf, &anchor);
    (format!("{by_cert:?}"), format!("{by_anchor:?}"))
}

/// For every triple, the certificate path and the anchor path reach the
/// same result.
///
/// The property itself. A divergence introduced into either method fails
/// here for whichever response shape reaches it, including shapes nobody
/// wrote a paired test for.
#[test]
fn both_entry_points_agree_on_every_response_shape() {
    for (issuer, leaf, response) in TRIPLES {
        let (by_cert, by_anchor) = outcomes(issuer, leaf, response);
        assert_eq!(
            by_cert, by_anchor,
            "{response} against {issuer}/{leaf}: the issuer certificate and \
             an anchor built from that same certificate are the same identity, \
             so the two entry points must agree"
        );
    }
}

/// The table above actually reaches a spread of outcomes.
///
/// The premise guard, and it earns its place: agreement is trivially true
/// if every triple fails the same way early. A fixture regeneration that
/// invalidated the responses, or a `NOW` that fell outside every window,
/// would leave the test above passing on sixteen identical errors. This
/// fails instead.
#[test]
fn the_table_reaches_many_distinct_outcomes() {
    let mut distinct = BTreeSet::new();
    let mut ok_count = 0;
    for (issuer, leaf, response) in TRIPLES {
        let (by_cert, _) = outcomes(issuer, leaf, response);
        if by_cert == "Ok(())" {
            ok_count += 1;
        }
        distinct.insert(by_cert);
    }

    assert!(
        ok_count >= 3,
        "at least the plain, byKey and delegated good responses should \
         succeed; got {ok_count} successes out of {} triples",
        TRIPLES.len()
    );
    assert!(
        distinct.len() >= 10,
        "the table should reach at least ten distinct outcomes, or the \
         agreement test is not exercising much; reached {}: {distinct:#?}",
        distinct.len()
    );
}
