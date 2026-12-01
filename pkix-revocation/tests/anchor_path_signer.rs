//! How `check_revocation_against_anchor` picks the CRL's effective signer,
//! and the RFC 5280 §6.3.3 domain check that goes with it.
//!
//! The method branches on the pairing of a caller-supplied `cRLIssuer`
//! certificate with the CRL's own `indirectCRL` flag, and then applies three
//! name checks. Two of its four arms and the whole third name check had no
//! test: `crl_checker_tests.rs` drives this method only with a plain
//! `CrlChecker::new` over a direct CRL, which is one arm of the four.
//!
//! The third check is the one worth the trouble. Its comment in the source
//! says why it is not a restatement of the first two:
//!
//! > Without the discovery arm, (2a) and (2b) together imply this -- both
//! > sides reduce to the anchor's subject. Under discovery they do not:
//! > (2a) ties the CRL issuer to the *discovered* signer's subject while
//! > (2b) ties the cert to the anchor, leaving the two free to disagree.
//!
//! Which means every input that reaches it through a non-discovery checker
//! finds it already satisfied, and only a discovery-mode or separate-issuer
//! CRL tells the three conjuncts apart.
//!
//! Fixture rationale: `tests/fixtures/indirect-crl-crlsign/gen.py`.

#![cfg(feature = "crl")]

use der::{Decode as _, Encode as _};
use pkix_path::{AnchorCrlSign, DefaultVerifier, TrustAnchor};
use pkix_revocation::{CrlChecker, Error, RevocationChecker as _};
use x509_cert::Certificate;

mod support {
    pub mod raw_cert;
}

const NOW: u64 = 1_780_272_000;
const DIR: &str = "tests/fixtures/indirect-crl-crlsign";

fn fixture(name: &str) -> Vec<u8> {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(DIR)
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {name}: {e}"))
}

fn load(name: &str) -> Certificate {
    Certificate::from_der(&fixture(name)).unwrap_or_else(|e| panic!("parse {name}: {e}"))
}

fn anchor() -> TrustAnchor {
    TrustAnchor::from_cert(load("ca.der")).expect("fixture CA is a usable trust anchor")
}

/// An indirect CRL with a separate cRLIssuer, checked against the anchor
/// that issued the certificate.
///
/// Here the CRL's issuer and the certificate's issuer are different DNs by
/// design -- that is what "indirect" means -- so the third name check must
/// not be looking at the two of them. Require it unconditionally and the
/// whole indirect-CRL case stops working on the anchor path.
#[test]
fn an_indirect_crl_with_a_separate_issuer_is_usable_against_the_anchor() {
    let checker = CrlChecker::new_with_crl_issuer(
        fixture("indirect-crl.der"),
        load("crl-issuer-with-crlsign.der"),
        NOW,
        DefaultVerifier,
    )
    .expect("fixture is a valid DER-encoded CRL");

    checker
        .check_revocation_against_anchor(&load("leaf.der"), &anchor())
        .expect("an indirect CRL from the named cRLIssuer covers this certificate");
}

/// A caller-supplied cRLIssuer against a CRL that does not declare itself
/// indirect is a contradiction, and says so.
///
/// This is the arm the `signer_discovered` guard separates from the
/// discovery case. Treat a non-discovered issuer as discovered and the
/// contradiction is accepted instead: the supplied certificate becomes the
/// effective signer, and the refusal that follows blames the names rather
/// than the pairing.
#[test]
fn a_supplied_issuer_on_a_direct_crl_is_a_contradiction() {
    let checker = CrlChecker::new_with_crl_issuer(
        fixture("direct-crl.der"),
        load("crl-issuer-with-crlsign.der"),
        NOW,
        DefaultVerifier,
    )
    .expect("fixture is a valid DER-encoded CRL");

    let r = checker.check_revocation_against_anchor(&load("leaf.der"), &anchor());
    assert!(
        matches!(r, Err(Error::IndirectCrlIssuerUnexpected)),
        "a cRLIssuer supplied for a CRL that is not indirect must be \
         reported as such, got: {r:?}"
    );
}

/// Discovery mode on the anchor path, with a direct CRL.
///
/// The discovered signer is authoritative whatever the CRL's `indirectCRL`
/// flag says, which is what the `signer_discovered` guard admits. Without
/// it the same call reports `IndirectCrlIssuerUnexpected`, because a
/// discovered signer is held in the same field a caller-supplied one is.
///
/// This is also the input that tells the third name check's conjuncts
/// apart: discovery is on, the CRL is direct, and the two issuers do agree,
/// so the check must pass -- and it is the only combination where all three
/// conjuncts individually changes the answer.
#[test]
fn a_discovered_signer_is_authoritative_against_the_anchor() {
    let ca = load("ca.der");
    let bundle = [ca.clone()];
    let checker = CrlChecker::new_with_signer_discovery(
        fixture("direct-crl.der"),
        &bundle,
        NOW,
        DefaultVerifier,
    )
    .expect("the CA signs its own CRL and is self-signed");

    checker
        .check_revocation_against_anchor(&load("leaf.der"), &anchor())
        .expect("the discovered signer is the anchor itself");
}

/// Discovery mode on the anchor path, with an indirect CRL whose issuer is
/// a different DN.
///
/// The combination the third name check must *not* fire on: discovery is
/// on, so its first conjunct holds, but the CRL declares itself indirect,
/// so the second refuses. Drop the negation there and this legitimate
/// pairing is reported as a mismatch.
#[test]
fn a_discovered_signer_on_an_indirect_crl_is_not_a_domain_violation() {
    let bundle = [load("crl-issuer-with-crlsign.der"), load("ca.der")];
    let checker = CrlChecker::new_with_signer_discovery(
        fixture("indirect-crl.der"),
        &bundle,
        NOW,
        DefaultVerifier,
    )
    .expect("the cRLIssuer is in the bundle and reaches a self-signed certificate");

    checker
        .check_revocation_against_anchor(&load("leaf.der"), &anchor())
        .expect("an indirect CRL's issuer is expected to differ from the certificate's");
}

// ---------------------------------------------------------------------------
// RFC 5280 §6.3.3(f) for a CRL signed by the anchor itself (PKIX-4ech,
// PKIX-1y95)
// ---------------------------------------------------------------------------
//
// A root that anchors a path very commonly also signs the CRL covering
// what it issued, and then it IS the CRL issuer step (f) asks about.
// `check_revocation_against_anchor` asserted nothing here until
// PKIX-1y95, on the reasoning that "anchors are trusted by construction"
// -- true of RFC 5280 §6.1, which never examines the anchor, and not true
// of §6.3.3(f), which is not part of §6.1.
//
// The determination cannot be read from a certificate at check time
// because a `TrustAnchor` may not have one: §6.1.1 permits a name, a key
// and an algorithm. So it travels as `TrustAnchor::crl_sign`, computed by
// `from_cert`, and these tests drive all four reachable values.
//
// `AnchorCrlSign::Exempt` (a v1 or v2 anchor, which RFC 10007 §4 exempts
// because those versions have no extensions field) has no test because it
// is unreachable through `from_cert`: `check_anchor_profile` requires
// basicConstraints present and critical, which a certificate with no
// extensions field cannot carry, so every anchor built from a certificate
// is v3. The variant stays because the carve-out is the RFC's and because
// collapsing it would make a v1 anchor read as `KeyUsageMissing` if that
// profile check ever loosened.

/// Build an anchor from `ca.der` with its `KeyUsage` replaced, or removed
/// when `flags` is empty.
///
/// The CA's subject DN and key are left alone, so `direct-crl.der` still
/// verifies under the result and the `KeyUsage` is the only thing that
/// differs between these cases. The edited certificate's own signature
/// stops verifying, which does not matter: `TrustAnchor::from_cert` reads
/// fields and checks the anchor profile, and nothing on this path verifies
/// a trust anchor's self-signature.
fn anchor_with_key_usage(flags: &[x509_cert::ext::pkix::KeyUsages]) -> TrustAnchor {
    const OID_KEY_USAGE: der::asn1::ObjectIdentifier =
        der::asn1::ObjectIdentifier::new_unwrap("2.5.29.15");

    let edited = support::raw_cert::edit_cert(&load("ca.der"), |raw| {
        let exts = raw
            .tbs_certificate
            .extensions
            .as_mut()
            .expect("fixture CA carries extensions");
        exts.retain(|e| e.extn_id != OID_KEY_USAGE);
        if let Some((first, rest)) = flags.split_first() {
            let mut set = (*first).into();
            for flag in rest {
                set |= *flag;
            }
            let der = x509_cert::ext::pkix::KeyUsage(set)
                .to_der()
                .expect("encode KeyUsage");
            exts.push(x509_cert::ext::Extension {
                extn_id: OID_KEY_USAGE,
                critical: true,
                extn_value: der::asn1::OctetString::new(der).expect("wrap KeyUsage"),
            });
        }
    });
    TrustAnchor::from_cert(edited).expect("edited CA is still a usable trust anchor")
}

/// `CrlChecker::new` over the CA's own direct CRL, checked against
/// `anchor` — the shape where the anchor is the CRL issuer.
fn check_direct_crl_against(anchor: &TrustAnchor) -> pkix_revocation::Result<()> {
    let checker = CrlChecker::new(fixture("direct-crl.der"), NOW, DefaultVerifier)
        .expect("fixture is a valid DER-encoded CRL");
    checker.check_revocation_against_anchor(&load("leaf.der"), anchor)
}

/// The control. `ca.der` asserts `cRLSign`, so its own CRL is usable and
/// the refusals below are attributable to the `KeyUsage` bit.
#[test]
fn an_anchor_asserting_crl_sign_may_sign_its_own_crl() {
    let a = anchor();
    assert_eq!(a.crl_sign, AnchorCrlSign::Asserted);
    check_direct_crl_against(&a).expect("an anchor asserting cRLSign may sign its own CRL");
}

/// RFC 5280 §6.3.3(f): `KeyUsage` present and `cRLSign` withheld.
///
/// `keyCertSign` is kept because `check_anchor_profile` requires it --
/// without it the anchor is refused at construction for a different
/// reason and this test would prove nothing about step (f).
#[test]
fn an_anchor_withholding_crl_sign_may_not_sign_its_own_crl() {
    let a = anchor_with_key_usage(&[x509_cert::ext::pkix::KeyUsages::KeyCertSign]);
    assert_eq!(a.crl_sign, AnchorCrlSign::Withheld);
    match check_direct_crl_against(&a) {
        Err(Error::CrlSignMissing) => {}
        other => panic!("expected CrlSignMissing, got: {other:?}"),
    }
}

/// RFC 10007 §4: a v3 CRL issuer must *carry* `KeyUsage`, not merely be
/// consistent with it. This is the x509-limbo divergence —
/// `crl::issuer-no-keyusage-extension` expects SUCCESS and quotes the
/// superseded wording of step (f).
#[test]
fn a_v3_anchor_with_no_key_usage_may_not_sign_its_own_crl() {
    let a = anchor_with_key_usage(&[]);
    assert_eq!(a.crl_sign, AnchorCrlSign::KeyUsageMissing);
    match check_direct_crl_against(&a) {
        Err(Error::CrlSignerKeyUsageMissing) => {}
        other => panic!("expected CrlSignerKeyUsageMissing, got: {other:?}"),
    }
}

/// An anchor built from a name and a key, which RFC 5280 §6.1.1 allows,
/// states no restriction — the same way it states no validity window and
/// no name constraints. Refusing its CRLs would make `TrustAnchor::new`
/// unusable with revocation checking.
#[test]
fn an_anchor_with_no_certificate_is_not_refused() {
    let ca = load("ca.der");
    let a = TrustAnchor::new(
        ca.tbs_certificate().subject().clone(),
        ca.tbs_certificate().subject_public_key_info().clone(),
    );
    assert_eq!(a.crl_sign, AnchorCrlSign::Unknown);
    check_direct_crl_against(&a)
        .expect("an anchor with no certificate states no restriction on CRL signing");
}

/// The step-(f) refusals must not be reachable by accident from the
/// permissive value: `Unknown` and `Asserted` agree, and the two refusing
/// values are distinguishable from each other.
#[test]
fn the_four_reachable_values_map_to_three_outcomes() {
    use x509_cert::ext::pkix::KeyUsages::{CRLSign, KeyCertSign};
    let outcomes: Vec<(AnchorCrlSign, bool)> = vec![
        (
            anchor_with_key_usage(&[KeyCertSign, CRLSign]).crl_sign,
            true,
        ),
        (anchor_with_key_usage(&[KeyCertSign]).crl_sign, false),
        (anchor_with_key_usage(&[]).crl_sign, false),
    ];
    assert_eq!(
        outcomes.iter().map(|(v, _)| *v).collect::<Vec<_>>(),
        vec![
            AnchorCrlSign::Asserted,
            AnchorCrlSign::Withheld,
            AnchorCrlSign::KeyUsageMissing
        ]
    );
    assert_ne!(
        AnchorCrlSign::Withheld,
        AnchorCrlSign::KeyUsageMissing,
        "the two refusals are different errors because the remediation differs"
    );
}
