//! RFC 5280 §4.2's one-instance rule, applied to a trust anchor.
//!
//! §4.2: "A certificate MUST NOT include more than one instance of a
//! particular extension." `validate_path` has always refused such a
//! certificate inside a path, as [`pkix_path::Error::MalformedCertificate`].
//! `TrustAnchor::from_cert` did not, so a duplicated extension on an anchor
//! was accepted — and because every lookup in the profile check finds an
//! extension by OID and reads the first match, the verdict depended on
//! which copy came first.
//!
//! # The fixture
//!
//! `fixtures/lenovo-pk-duplicate-keyusage.der` is a real Secure Boot
//! Platform Key: `C=US, ST=NC, L=Raleigh, O=Lenovo, CN=Lenovo UEFI PK`,
//! swept from `Lenovo/KEKUpdate_Lenovo_PK264.bin` in
//! `microsoft/secureboot_objects` and vendored at
//! `third_party/trust-stores/uefi-oem-pk/`. SHA-256 of the DER:
//! `289418e1f53755879834aa3f463c28a7ab106a59a5a67de5b2577c049cb90bc9`.
//!
//! It carries **two critical `KeyUsage` extensions** whose values disagree:
//!
//! ```text
//! 2.5.29.15 critical 03 02 02 04   BIT STRING, 2 unused bits, 0x04 -> keyCertSign
//! 2.5.29.15 critical 03 02 07 80   BIT STRING, 7 unused bits, 0x80 -> digitalSignature
//! ```
//!
//! One permits signing certificates and the other permits only digital
//! signature, so the two copies disagree about exactly the property that
//! decides whether this can be a trust anchor at all. It is the only
//! certificate with any duplicated extension among the 3,430 vendored under
//! `third_party/trust-stores/`.
//!
//! Nothing catches it at the encoding layer: the DER is well formed and
//! re-encoding the certificate is byte-identical, so this is a profile
//! check, not a parse. OpenSSL accepts it and prints both extensions.
//!
//! # Why the ordering of the check matters
//!
//! Before this rule, `from_cert` read the *first* `KeyUsage` — `keyCertSign`
//! — and accepted the certificate. Had it read the second it would have
//! refused with [`AnchorDefect::KeyCertSignMissing`]. So the old behaviour
//! was not merely wrong, it was wrong in the permissive direction, on a
//! malformed certificate, while the rest of this crate reads
//! `NameConstraints` fail-closed and refuses a BER-encoded `cA` boolean
//! outright.

#![cfg(feature = "p256")]

use der::Decode as _;
use pkix_path::{AnchorDefect, Error, TrustAnchor};
use x509_cert::Certificate;

const LENOVO_PK_DER: &[u8] = include_bytes!("fixtures/lenovo-pk-duplicate-keyusage.der");

/// `id-ce-keyUsage`.
const OID_KEY_USAGE: &str = "2.5.29.15";

fn cert() -> Certificate {
    Certificate::from_der(LENOVO_PK_DER).expect("the fixture should be a valid certificate")
}

/// The fixture still carries two critical `KeyUsage` extensions, and they
/// still disagree.
///
/// The premise guard. A fixture replaced by one with a single `KeyUsage`
/// would leave the test below asserting a refusal that happened for some
/// other reason, and the one-instance rule would go untested while
/// appearing tested. The two encoded values are pinned, not just the count,
/// because "two copies that agree" would be a materially weaker case.
#[test]
fn the_fixture_carries_two_critical_keyusage_extensions_that_disagree() {
    let cert = cert();
    let exts = cert
        .tbs_certificate()
        .extensions()
        .expect("the fixture has extensions");

    let key_usages: Vec<(bool, Vec<u8>)> = exts
        .iter()
        .filter(|e| e.extn_id.to_string() == OID_KEY_USAGE)
        .map(|e| (e.critical, e.extn_value.as_bytes().to_vec()))
        .collect();

    assert_eq!(
        key_usages.len(),
        2,
        "the fixture should carry exactly two KeyUsage extensions"
    );
    assert!(
        key_usages.iter().all(|(critical, _)| *critical),
        "both copies should be marked critical"
    );
    assert_eq!(
        key_usages[0].1,
        vec![0x03, 0x02, 0x02, 0x04],
        "the first copy should be the keyCertSign one"
    );
    assert_eq!(
        key_usages[1].1,
        vec![0x03, 0x02, 0x07, 0x80],
        "the second copy should be the digitalSignature-only one"
    );
    assert_ne!(
        key_usages[0].1, key_usages[1].1,
        "the two copies must disagree, or this fixture proves much less"
    );
}

/// A duplicated extension disqualifies the certificate as a trust anchor.
///
/// Would catch a lookup that silently takes the first instance, which is
/// what this crate did before: it read `keyCertSign` and accepted the
/// certificate. The defect is pinned to `DuplicateExtension` rather than
/// merely being an error, because a refusal reported as
/// `KeyCertSignMissing` or `MalformedExtension` would be a verdict on one
/// of the copies instead of on the fact that there are two.
#[test]
fn a_duplicated_extension_is_refused_as_such() {
    let result = TrustAnchor::from_cert(cert());

    assert_eq!(
        result.as_ref().err(),
        Some(&Error::TrustAnchorRejected {
            defect: AnchorDefect::DuplicateExtension,
        }),
        "a certificate with two KeyUsage extensions is not a usable anchor, \
         and the reason is the duplication itself, got: {result:?}"
    );
}

/// The duplication is reported in preference to the certificate's other
/// properties.
///
/// This certificate also asserts `basicConstraints` critical with
/// `cA=TRUE`, so it would otherwise satisfy the profile. That is what makes
/// it a clean test of precedence: the refusal cannot be coming from
/// anything else, which a certificate failing several checks at once could
/// not establish.
#[test]
fn the_certificate_is_otherwise_profile_conformant() {
    let cert = cert();
    let exts = cert
        .tbs_certificate()
        .extensions()
        .expect("the fixture has extensions");

    let basic_constraints = exts
        .iter()
        .find(|e| e.extn_id.to_string() == "2.5.29.19")
        .expect("the fixture asserts basicConstraints");

    assert!(
        basic_constraints.critical,
        "basicConstraints is critical here, so the refusal is not about that"
    );
    assert_eq!(
        basic_constraints.extn_value.as_bytes(),
        [0x30, 0x03, 0x01, 0x01, 0xff],
        "basicConstraints says cA=TRUE, DER-encoded, so NotCa is not the reason either"
    );
}
