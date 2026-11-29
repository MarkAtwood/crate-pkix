//! RFC 5280 §4.1.2.6: a CA must have a name; an end entity need not.
//!
//! > If the subject is a CA (e.g., the basic constraints extension, as
//! > discussed in Section 4.2.1.9, is present and the value of cA is
//! > TRUE), then the subject field MUST be populated with a non-empty
//! > distinguished name matching the contents of the issuer field
//! > (Section 4.1.2.4) in all certificates issued by the subject CA.
//!
//! The same section grants an *end entity* the opposite: where "subject
//! naming information is present only in the subjectAltName extension",
//! the subject MUST be empty and the SAN MUST be critical. So an empty
//! subject is conforming on a leaf and forbidden on a CA, and both halves
//! are pinned here — the rule is narrow and the easy mistake is to reject
//! every empty subject.
//!
//! # Why this is enforced when neighbouring §4.2 rules are not
//!
//! `pkix-path` validates RFC 5280 §6.1 and deliberately leaves §4.2
//! issuance conformance to `pkix-lint`: a certificate missing a
//! `subjectKeyIdentifier` violates §4.2.1.2 and still validates here,
//! because §6.1 has no step that rejects it. By that reasoning an empty
//! subject on a CA would be someone else's problem too.
//!
//! It is not, because it changes what §6.1 itself computes. §6.1.3(a)(4)
//! chains a certificate to its issuer by comparing its issuer field
//! against the working issuer name, and an empty DN compares equal to an
//! empty DN. A CA named by nothing therefore issues certificates whose
//! issuer field is also empty, and *any* such certificate chains to *any*
//! unnamed CA. Name chaining stops distinguishing issuers. The SAN cannot
//! stand in: §6.1.3 never reads a SAN as the working issuer name.
//!
//! Found by classifying the x509-limbo ground-truth disagreements
//! (PKIX-hbzo.2); `rfc5280::ca-empty-subject` was the one entry of 42 that
//! was a defect here rather than a difference of scope. Permissive OpenSSL
//! rejects that chain too.

use der::Decode as _;
use pkix_path::{AnchorDefect, DefaultVerifier, Error, TrustAnchor, ValidationPolicy};
use x509_cert::Certificate;

/// The generated fixtures are valid 2020-01-01 to 2040-01-01 and the
/// corpus ones span that, so any instant inside is as good as any other.
/// 2026-01-01 00:00:00 UTC.
///
/// Oracle: `date -u -d '2026-01-01 00:00:00' +%s`.
const NOW: u64 = 1_767_225_600;

/// From `rfc5280::ca-empty-subject`: a CA:TRUE certificate whose subject
/// is an empty `SEQUENCE`, and the leaf it issued — whose issuer field is
/// consequently also empty.
const CA_EMPTY_LEAF: &[u8] = include_bytes!("fixtures/empty-subject/ca-empty-subject-leaf.der");
const CA_EMPTY_ROOT: &[u8] = include_bytes!("fixtures/empty-subject/ca-empty-subject-root.der");

/// The same shape with a critical SAN added to the CA, to pin that the
/// end-entity exception does not extend to a CA.
const CA_EMPTY_SAN_LEAF: &[u8] =
    include_bytes!("fixtures/empty-subject/ca-empty-subject-with-san-leaf.der");
const CA_EMPTY_SAN_ROOT: &[u8] =
    include_bytes!("fixtures/empty-subject/ca-empty-subject-with-san-root.der");

/// The conforming shape §4.1.2.6 permits: a named CA issuing an end
/// entity named only by its critical SAN.
const SAN_IDENTITY_LEAF: &[u8] = include_bytes!("fixtures/empty-subject/san-identity-leaf.der");
const SAN_IDENTITY_ROOT: &[u8] = include_bytes!("fixtures/empty-subject/san-identity-root.der");

/// A properly named root over an unnamed CA:TRUE intermediate, over a
/// leaf. The only arrangement that reaches the in-path check: with the
/// unnamed CA as the anchor, `TrustAnchor::from_cert_ref` refuses it
/// first, and the corpus's own empty-subject CA is not self-issued so it
/// cannot stand as its own anchor either.
const UNNAMED_INTER_ROOT: &[u8] =
    include_bytes!("fixtures/empty-subject/unnamed-intermediate-root.der");
const UNNAMED_INTER_CA: &[u8] =
    include_bytes!("fixtures/empty-subject/unnamed-intermediate-ca.der");
const UNNAMED_INTER_LEAF: &[u8] =
    include_bytes!("fixtures/empty-subject/unnamed-intermediate-leaf.der");

/// From `rfc5280::san::noncritical-with-empty-subject`: an end entity with
/// an empty subject and a *non-critical* SAN.
const NONCRITICAL_LEAF: &[u8] = include_bytes!("fixtures/empty-subject/noncritical-san-leaf.der");
const NONCRITICAL_ROOT: &[u8] = include_bytes!("fixtures/empty-subject/noncritical-san-root.der");

fn cert(der: &[u8]) -> Certificate {
    Certificate::from_der(der).expect("the fixture should be a valid certificate")
}

/// An unnamed CA must not reach a trust store at all.
#[test]
fn an_unnamed_ca_is_refused_as_a_trust_anchor() {
    for (label, root_der) in [
        ("corpus", CA_EMPTY_ROOT),
        ("with a critical SAN", CA_EMPTY_SAN_ROOT),
    ] {
        let result = TrustAnchor::from_cert_ref(&cert(root_der));
        assert!(
            matches!(
                result,
                Err(Error::TrustAnchorRejected {
                    defect: AnchorDefect::EmptySubject
                })
            ),
            "{label}: a CA with an empty subject violates RFC 5280 §4.1.2.6 \
             and must not enter a trust store; got {result:?}"
        );
    }
}

/// And must not be usable as an issuer inside a path either. A chain can
/// carry its own root, and an intermediate is reachable the same way, so
/// the anchor check alone would not cover it.
#[test]
fn an_unnamed_ca_is_refused_as_an_issuer_in_the_path() {
    // The anchor is conforming, so the only thing wrong with this path is
    // the unnamed CA sitting inside it at index 1.
    let root = cert(UNNAMED_INTER_ROOT);
    let anchor =
        TrustAnchor::from_cert_ref(&root).expect("the generated root should meet the CA profile");
    let chain = [cert(UNNAMED_INTER_LEAF), cert(UNNAMED_INTER_CA)];
    let policy = ValidationPolicy::new(NOW);
    let result = pkix_path::validate_path(&chain, &[anchor], &policy, &DefaultVerifier);
    assert!(
        matches!(result, Err(Error::CaEmptySubject { index: 1 })),
        "the certificate at index 1 claims cA=TRUE with no name to be a CA \
         under, so it cannot issue the leaf below it; got {result:?}"
    );
}

/// `TrustAnchor::new` takes a bare name and key, so it has no certificate
/// to run the CA profile over — a caller holding a subject and an SPKI
/// from a trust store reaches `validate_path` without ever passing
/// `from_cert_ref`. The rule is applied at anchor matching too, or the
/// corpus chain would still validate: its leaf's issuer field is empty,
/// and an empty DN matches an empty DN.
#[test]
fn an_unnamed_anchor_is_refused_even_when_hand_built() {
    let root = cert(CA_EMPTY_ROOT);
    let anchor = TrustAnchor::new(
        root.tbs_certificate().subject().clone(),
        root.tbs_certificate().subject_public_key_info().clone(),
    );
    let policy = ValidationPolicy::new(NOW);
    let result =
        pkix_path::validate_path(&[cert(CA_EMPTY_LEAF)], &[anchor], &policy, &DefaultVerifier);
    assert!(
        matches!(
            result,
            Err(Error::TrustAnchorRejected {
                defect: AnchorDefect::EmptySubject
            })
        ),
        "an anchor that names nothing matches every certificate issued by \
         any unnamed CA, so it cannot be anyone's issuer; got {result:?}"
    );
}

/// The leaf under the unnamed CA-with-a-SAN, to pin that adding a critical
/// SAN to the CA buys it nothing: the chain fails for the CA's missing
/// name, not for anything about the leaf.
#[test]
fn a_critical_san_on_the_ca_does_not_rescue_the_chain() {
    let root = cert(CA_EMPTY_SAN_ROOT);
    let anchor = TrustAnchor::new(
        root.tbs_certificate().subject().clone(),
        root.tbs_certificate().subject_public_key_info().clone(),
    );
    let policy = ValidationPolicy::new(NOW);
    let result = pkix_path::validate_path(
        &[cert(CA_EMPTY_SAN_LEAF)],
        &[anchor],
        &policy,
        &DefaultVerifier,
    );
    assert!(
        matches!(
            result,
            Err(Error::TrustAnchorRejected {
                defect: AnchorDefect::EmptySubject
            })
        ),
        "§4.1.2.6 grants the subjectAltName exception only where the subject \
         is an end entity; §6.1.3 never reads a SAN as the working issuer \
         name; got {result:?}"
    );
}

/// The other half of §4.1.2.6, and the one a careless fix breaks: an end
/// entity named only by a critical SAN is conforming and must validate.
#[test]
fn an_end_entity_named_only_by_a_critical_san_still_validates() {
    let root = cert(SAN_IDENTITY_ROOT);
    let anchor =
        TrustAnchor::from_cert_ref(&root).expect("the generated root should meet the CA profile");
    let policy = ValidationPolicy::new(NOW);
    let result = pkix_path::validate_path(
        &[cert(SAN_IDENTITY_LEAF)],
        &[anchor],
        &policy,
        &DefaultVerifier,
    );
    assert!(
        result.is_ok(),
        "RFC 5280 §4.1.2.6 permits an empty subject where the SAN is \
         critical and carries the name; rejecting it would make the CA rule \
         into a ban on every empty subject; got {result:?}"
    );
}

/// A leaf with an empty subject and a *non*-critical SAN is non-conforming
/// per §4.2.1.6, and still validates — §6.1 has no step that rejects it,
/// which is why `rfc5280::san::noncritical-with-empty-subject` is
/// classified `scope` rather than fixed. Pinned so that the CA rule above
/// cannot quietly annex it: the two cases differ only in who the empty
/// subject belongs to.
#[test]
fn a_noncritical_san_with_an_empty_subject_is_left_to_the_linter() {
    let root = cert(NONCRITICAL_ROOT);
    let anchor =
        TrustAnchor::from_cert_ref(&root).expect("the corpus root should meet the CA profile");
    let policy = ValidationPolicy::new(NOW);
    let result = pkix_path::validate_path(
        &[cert(NONCRITICAL_LEAF)],
        &[anchor],
        &policy,
        &DefaultVerifier,
    );
    assert!(
        result.is_ok(),
        "§4.2.1.6 is an issuance rule with no §6.1 step behind it, and this \
         empty subject is the end entity's own; got {result:?}"
    );
}
