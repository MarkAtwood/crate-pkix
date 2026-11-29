//! A `subjectAltName` that cannot be decoded: when that is fatal, and when
//! `validate_path` never looks.
//!
//! The extension is decoded only where something reads it — the RFC 5280
//! §6.1.3(b)/(c) name constraint check, or a policy that requires the leaf
//! to carry a SAN. Nothing else in §6.1 consults it, and this crate does
//! not otherwise decode extensions it will not read: authority information
//! access, subject key identifier and CRL distribution points are all left
//! alone the same way.
//!
//! That is a performance decision with a security edge, so both sides of
//! the edge are pinned here rather than left to be discovered.
//!
//! # What is preserved
//!
//! A SAN that cannot be decoded must never be treated as *absent* by a
//! name constraint check: a certificate whose SAN is garbage would
//! otherwise slip past an `excludedSubtrees` entry it should have matched.
//! Whenever a constraint is in effect the extension is decoded and a
//! failure is [`Error::MalformedCertificate`], exactly as before.
//!
//! # What changed, and the shape of the exposure
//!
//! With no constraint in effect and no SAN requirement, `validate_path`
//! accepts these certificates. §6.1 asks nothing about their SAN and the
//! function answers only §6.1.
//!
//! The exposure is narrow, because a caller that cares about the SAN
//! necessarily reads it. Checking the leaf against a name — what a TLS
//! client does, via `pkix-chain` and `pkix-identity` — still rejects both
//! of these chains, and says so better than before: the x509-limbo
//! differential reports them as *"identity `example.com` not presented by
//! the leaf: certificate Subject Alternative Name extension is
//! malformed"*, where `validate_path` used to say only *"malformed
//! certificate at chain index 0"*. Across the corpus's 9,731 cases, 9,531
//! of them name-constraint cases, those two diagnostics are the only
//! thing that moved and neither verdict did.
//!
//! What a caller does give up is `validate_path` alone, with no
//! constraints and no identity check, as a conformance screen for this one
//! extension. That belongs to `pkix-lint`.
//!
//! # The fixtures
//!
//! Both from the vendored x509-limbo corpus, both corpus `FAILURE` cases,
//! both properly signed — nothing here is hand-edited, so the signature
//! checks below are real. See `fixtures/malformed-san/gen.py`.
//!
//! * `bad-der-*` (`rfc5280::san::malformed`): `extn_value` holds ASCII
//!   bytes where `GeneralNames` DER was expected, so the extension does
//!   not decode at all.
//! * `non-ia5-*` (`webpki::san::unicode-emoji-san`): a `dNSName` carrying
//!   an emoji — well-framed DER, but `IA5String` is ASCII only.
//!
//! Two shapes because they fail in different places: one in the outer
//! structure, one inside a string. A decoder relaxed in either direction
//! would still be caught by the other.

#![cfg(feature = "p256")]

mod support {
    pub mod raw_cert;
}

use der::{asn1::OctetString, Decode as _, Encode as _};
use pkix_path::{DefaultVerifier, Error, TrustAnchor, ValidationPolicy};
use x509_cert::ext::pkix::constraints::name::{GeneralSubtree, GeneralSubtrees};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::NameConstraints;
use x509_cert::ext::Extension;
use x509_cert::Certificate;

/// The fixtures are valid 1970-01-01 to 2969-05-03, so any instant inside
/// that span is as good as any other. 2026-01-01 00:00:00 UTC.
///
/// Oracle: `date -u -d '2026-01-01 00:00:00' +%s`.
const NOW: u64 = 1_767_225_600;

/// `id-ce-nameConstraints`, RFC 5280 §4.2.1.10.
const OID_NAME_CONSTRAINTS: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("2.5.29.30");

/// `id-ce-subjectAltName`, RFC 5280 §4.2.1.6.
const OID_SUBJECT_ALT_NAME: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("2.5.29.17");

/// `(label, leaf, root)` for each way the SAN is malformed.
const CHAINS: &[(&str, &[u8], &[u8])] = &[
    (
        "bad-der",
        include_bytes!("fixtures/malformed-san/bad-der-leaf.der"),
        include_bytes!("fixtures/malformed-san/bad-der-root.der"),
    ),
    (
        "non-ia5",
        include_bytes!("fixtures/malformed-san/non-ia5-leaf.der"),
        include_bytes!("fixtures/malformed-san/non-ia5-root.der"),
    ),
];

fn cert(der: &[u8]) -> Certificate {
    Certificate::from_der(der).expect("the fixture should be a valid certificate")
}

/// The root with a permitted `dNSName` subtree spliced in, so a name
/// constraint is in effect when the leaf is examined.
///
/// Editing the root is safe here and editing the leaf would not be. The
/// root's own signature is never verified — it is the anchor, not a member
/// of the chain — while its public key, which the leaf's signature is
/// checked against, is untouched. So the leaf's signature still verifies
/// and the test reaches the name constraint check for the right reason.
fn root_with_name_constraints(root_der: &[u8]) -> Certificate {
    let mut permitted = GeneralSubtrees::new();
    permitted.push(GeneralSubtree {
        base: GeneralName::DnsName("example.com".to_string().try_into().expect("IA5")),
        minimum: 0,
        maximum: None,
    });
    let nc = NameConstraints {
        permitted_subtrees: Some(permitted),
        excluded_subtrees: None,
    };

    support::raw_cert::edit_cert(&cert(root_der), |raw| {
        let exts = raw.tbs_certificate.extensions.get_or_insert_with(Vec::new);
        exts.push(Extension {
            extn_id: OID_NAME_CONSTRAINTS,
            critical: true,
            extn_value: OctetString::new(nc.to_der().expect("encode NameConstraints"))
                .expect("wrap NameConstraints"),
        });
    })
}

fn anchor(c: &Certificate) -> TrustAnchor {
    TrustAnchor::from_cert_ref(c).expect("the fixture root should meet the CA profile")
}

/// The leaves really do carry a SAN extension that does not decode.
///
/// The premise guard. If a corpus refresh replaced either fixture with a
/// well-formed one, every test below would pass while testing nothing:
/// "accepts the chain" would stop being interesting and "rejects it under
/// constraints" would be asserting the wrong thing.
#[test]
fn both_leaves_carry_an_undecodable_subject_alt_name() {
    for (label, leaf_der, _) in CHAINS {
        let leaf = cert(leaf_der);
        let ext = leaf
            .tbs_certificate()
            .extensions()
            .map(|v| v.as_slice())
            .unwrap_or_default()
            .iter()
            .find(|e| e.extn_id == OID_SUBJECT_ALT_NAME)
            .unwrap_or_else(|| panic!("{label}: the leaf should carry a subjectAltName"));

        assert!(
            x509_cert::ext::pkix::SubjectAltName::from_der(ext.extn_value.as_bytes()).is_err(),
            "{label}: the extension should not decode, or this fixture is the wrong one"
        );
    }
}

/// With no name constraint in effect, the chain validates.
///
/// The stated consequence, and the reason the decode can be skipped: §6.1
/// asks nothing about a certificate's subjectAltName unless a constraint
/// or a policy requires it, and these chains have neither.
///
/// Real signature verification, through `DefaultVerifier` — the fixtures
/// are corpus certificates, not edited ones, so reaching the end of the
/// path means the ECDSA P-256 signature verified.
#[test]
fn a_malformed_san_does_not_by_itself_fail_path_validation() {
    for (label, leaf_der, root_der) in CHAINS {
        let root = cert(root_der);
        let policy = ValidationPolicy::new(NOW);
        let result = pkix_path::validate_path(
            &[cert(leaf_der)],
            &[anchor(&root)],
            &policy,
            &DefaultVerifier,
        );
        assert!(
            result.is_ok(),
            "{label}: nothing in this path reads the SAN, so §6.1 has no \
             question to answer about it; got {result:?}"
        );
    }
}

/// With a name constraint in effect, the same leaf is rejected as a
/// malformed certificate.
///
/// The property that must not be lost. A SAN that cannot be decoded must
/// never be read as absent by a constraint check, or a certificate could
/// slip past a subtree it should have matched. Note the leaf's own names
/// would satisfy the `example.com` subtree spliced in here, so this fails
/// because the extension could not be examined and for no other reason.
#[test]
fn a_malformed_san_is_fatal_when_a_name_constraint_is_in_effect() {
    for (label, leaf_der, root_der) in CHAINS {
        let root = root_with_name_constraints(root_der);
        let policy = ValidationPolicy::new(NOW);
        let result = pkix_path::validate_path(
            &[cert(leaf_der)],
            &[anchor(&root)],
            &policy,
            &DefaultVerifier,
        );
        assert_eq!(
            result.err(),
            Some(Error::MalformedCertificate { index: 0 }),
            "{label}: a constraint is in effect, so the SAN has to be read, \
             and it cannot be"
        );
    }
}

/// The spliced root really does put a constraint in effect.
///
/// Guards the test above against passing for the wrong reason. If the
/// `NameConstraints` extension failed to take — a mis-encoded subtree, an
/// extension list that did not survive the edit — the rejection would be
/// indistinguishable from the one that happens anyway, and
/// `MalformedCertificate` would be coming from the root instead of from
/// the leaf's SAN.
#[test]
fn the_spliced_root_carries_decodable_name_constraints() {
    for (label, _, root_der) in CHAINS {
        let root = root_with_name_constraints(root_der);
        let ext = root
            .tbs_certificate()
            .extensions()
            .map(|v| v.as_slice())
            .unwrap_or_default()
            .iter()
            .find(|e| e.extn_id == OID_NAME_CONSTRAINTS)
            .unwrap_or_else(|| panic!("{label}: the edit should have added nameConstraints"));

        let nc = NameConstraints::from_der(ext.extn_value.as_bytes())
            .unwrap_or_else(|e| panic!("{label}: the spliced extension should decode: {e}"));
        let permitted = nc
            .permitted_subtrees
            .unwrap_or_else(|| panic!("{label}: it should carry a permitted subtree"));
        assert_eq!(permitted.len(), 1, "{label}: exactly one subtree");
        assert!(
            matches!(&permitted[0].base, GeneralName::DnsName(d) if d.as_str() == "example.com"),
            "{label}: the subtree should be the dNSName it was built from"
        );

        // And the edit must not have disturbed what the leaf's signature
        // is checked against.
        assert_eq!(
            root.tbs_certificate().subject_public_key_info(),
            cert(root_der).tbs_certificate().subject_public_key_info(),
            "{label}: splicing an extension must leave the anchor's key alone"
        );
    }
}

/// A policy that requires the leaf to carry a SAN also reads it, so a
/// malformed one is fatal there too.
///
/// The second reader, pinned separately because it is reached by a
/// different condition: `require_subject_alt_name` is a caller's choice
/// rather than something a CA above the leaf imposed, and a change that
/// made the decode conditional on constraints alone would pass every test
/// above and fail here.
#[test]
fn a_malformed_san_is_fatal_when_the_policy_requires_a_san() {
    for (label, leaf_der, root_der) in CHAINS {
        let root = cert(root_der);
        let mut policy = ValidationPolicy::new(NOW);
        policy.require_subject_alt_name = true;
        let result = pkix_path::validate_path(
            &[cert(leaf_der)],
            &[anchor(&root)],
            &policy,
            &DefaultVerifier,
        );
        assert_eq!(
            result.err(),
            Some(Error::MalformedCertificate { index: 0 }),
            "{label}: the policy asks whether the leaf has a SAN, which \
             means decoding it"
        );
    }
}
