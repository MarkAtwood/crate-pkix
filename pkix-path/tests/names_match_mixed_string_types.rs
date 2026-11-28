//! RFC 5280 §7.1 name comparison across ASN.1 string types, against one
//! real certificate that disagrees with itself.
//!
//! §7.1 requires `PrintableString` and `UTF8String` attribute values to
//! compare equal after the LDAP StringPrep profile of RFC 4518, so a name
//! comparison may not be a byte comparison of the encoded `Name`. The
//! workspace already tests the *rollover* form of this — PKITS §4.3.10,
//! `pkix-path/tests/pkits_4_3.rs`, where one CA re-issues under a different
//! string type and a path has to cross the change. This file tests a
//! different thing: a single certificate whose own subject and issuer
//! encode the same attribute value with different tags.
//!
//! # The fixture
//!
//! `fixtures/cn-csca-mixed-string-types.der` is China's ePassport Country
//! Signing CA, taken from the vendored ICAO master list at
//! `third_party/trust-stores/icao-csca/` (index 82 as committed). SHA-256 of
//! the DER: `21b338ca3e8bfdf85a72e432d61420662d14885579a9e75e9243c87575f56f9e`.
//!
//! Its subject and issuer hold the same five attributes with the same
//! characters, and **four of the five differ in ASN.1 string type**: the
//! issuer field encodes `organizationName`, both `organizationalUnitName`s
//! and `commonName` as `UTF8String` (tag `0x0c`), and the subject field
//! encodes all four as `PrintableString` (tag `0x13`). Only `countryName`
//! agrees, as `PrintableString` in both, which RFC 5280 §A.1 requires.
//!
//! So the two 164-byte `Name` encodings differ in exactly four bytes, every
//! one of them a string tag. Nothing was constructed here: a sovereign
//! passport authority encoded its own name one way when naming itself as
//! issuer and another way when naming itself as subject.
//!
//! # Why this case has teeth that the rollover case does not
//!
//! [`pkix_path::validate_path`] decides whether the top certificate of a
//! chain is self-issued by calling [`pkix_path::names_match`] on its own
//! subject and issuer, and that answer changes the outcome: for a
//! self-issued top whose key differs from the anchor's, a failed signature
//! is read as an RFC 5280 §3.2 name collision and reported as
//! `NoTrustedPath` rather than `SignatureInvalid`. So a `names_match` that
//! degraded to byte comparison would silently reclassify this certificate,
//! and the only visible symptom would be a different error variant from a
//! path that fails either way.
//!
//! That is not hypothetical: it is how this certificate was found. While
//! accounting for the outcome buckets in
//! `pkix-path/tests/vendored_paths.rs`, 24 candidate pairs looked
//! unexplained precisely because that test's own notion of "self-issued" is
//! a byte comparison and `validate_path`'s is §7.1. The implementation was
//! right and the test's bookkeeping was wrong.

use der::{Decode as _, Encode as _};
use x509_cert::Certificate;

const CN_CSCA_DER: &[u8] = include_bytes!("fixtures/cn-csca-mixed-string-types.der");

/// `UTF8String`, the tag the issuer field uses for `organizationName`.
const TAG_UTF8_STRING: u8 = 0x0c;

/// `PrintableString`, the tag the subject field uses for the same value.
const TAG_PRINTABLE_STRING: u8 = 0x13;

fn cert() -> Certificate {
    Certificate::from_der(CN_CSCA_DER).expect("the fixture should be a valid certificate")
}

fn issuer_der(cert: &Certificate) -> Vec<u8> {
    cert.tbs_certificate()
        .issuer()
        .to_der()
        .expect("a parsed Name should re-encode")
}

fn subject_der(cert: &Certificate) -> Vec<u8> {
    cert.tbs_certificate()
        .subject()
        .to_der()
        .expect("a parsed Name should re-encode")
}

/// The fixture still disagrees with itself in exactly the way this file
/// needs: four string tags, and nothing else.
///
/// Asserted against the encoded bytes, because what is under test is how
/// those bytes are compared. A fixture replaced by one whose subject and
/// issuer are byte-identical would leave every test below passing while
/// testing a byte comparison, which is the thing they exist to rule out.
#[test]
fn the_fixture_encodes_four_attribute_values_with_two_different_tags() {
    let cert = cert();
    let issuer = issuer_der(&cert);
    let subject = subject_der(&cert);

    assert_eq!(
        issuer.len(),
        subject.len(),
        "the two Name encodings should differ only in a tag, not in length"
    );
    assert_ne!(
        issuer, subject,
        "this fixture exists because its subject and issuer are NOT \
         byte-identical; if they are, it no longer tests §7.1"
    );

    let differing: Vec<usize> = issuer
        .iter()
        .zip(subject.iter())
        .enumerate()
        .filter(|(_, (a, b))| a != b)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(
        differing.len(),
        4,
        "four attribute values should differ in string tag; got differences \
         at {differing:?}"
    );

    for at in differing {
        assert_eq!(
            (issuer[at], subject[at]),
            (TAG_UTF8_STRING, TAG_PRINTABLE_STRING),
            "every difference should be a string tag, UTF8String in the \
             issuer and PrintableString in the subject, not a change of \
             content; byte {at} differs some other way"
        );
    }
}

/// §7.1: the subject and issuer of this certificate are the same name.
///
/// The claim the file is for. Would catch a `names_match` that compares
/// encoded bytes, or one that requires both values to carry the same tag
/// before comparing their contents — the error that gets the right answer
/// on most of the web PKI for the wrong reason, because most certificates
/// encode an attribute the same way throughout.
#[test]
fn names_match_treats_printablestring_and_utf8string_as_equal() {
    let cert = cert();
    assert!(
        pkix_path::names_match(
            cert.tbs_certificate().subject(),
            cert.tbs_certificate().issuer()
        ),
        "§7.1 requires PrintableString and UTF8String values to compare \
         equal after the RFC 4518 StringPrep profile, so this certificate \
         is self-issued"
    );
}

/// The comparison is symmetric.
///
/// Would catch a comparison that normalizes only its left argument, which
/// passes the test above and fails here — and which in `validate_path`
/// would make the self-issued determination depend on argument order.
#[test]
fn the_comparison_does_not_depend_on_argument_order() {
    let cert = cert();
    let subject = cert.tbs_certificate().subject();
    let issuer = cert.tbs_certificate().issuer();
    assert_eq!(
        pkix_path::names_match(subject, issuer),
        pkix_path::names_match(issuer, subject),
        "§7.1 name comparison must be symmetric"
    );
}

/// A name is equal to itself, and a different name is not equal to it.
///
/// The negative half matters: a `names_match` that returned `true`
/// unconditionally would pass every other test in this file. The
/// counter-name is built by changing one character of the real one, so it
/// differs in content rather than in encoding.
#[test]
fn names_match_still_distinguishes_genuinely_different_names() {
    let cert = cert();
    let subject = cert.tbs_certificate().subject();
    assert!(
        pkix_path::names_match(subject, subject),
        "a name must equal itself"
    );

    let other: x509_cert::name::Name = "CN=China Passport Country Signing Certificate,\
         OU=China Passport CA,OU=Ministry of Foreign Affairs,\
         O=Chinese Governmant,C=CN"
        .parse()
        .expect("the counter-name should parse");
    assert!(
        !pkix_path::names_match(subject, &other),
        "a name differing in an attribute's characters must not match"
    );
}
