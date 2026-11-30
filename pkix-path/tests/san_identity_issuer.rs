//! An issuer with an empty Subject, and why its `SubjectAltName` does not
//! stand in for one.
//!
//! These three chains were written to pin an accommodation this crate used
//! to make: when the working issuer had an empty Subject and a critical
//! SAN, `check_issuer_linkage` skipped the §6.1.3(a)(4) DN comparison
//! entirely, on the reading that §4.2.1.6 makes the SAN such a
//! certificate's identity so comparing against an empty DN says nothing.
//!
//! **The accommodation was wrong, and it was a name-chaining bypass.** The
//! first chain below is the demonstration: its leaf names `CN=si other` as
//! its issuer, which is *not* the certificate that signed it, and under the
//! old rule the chain validated — because the only check that would have
//! caught the mismatch was the one being skipped. The justification offered
//! was that the signature still binds the leaf to the issuer's key, which
//! is true and insufficient: §6.1's working issuer name is what name
//! constraints, policy mapping and the rest of the state machine key off,
//! and an unnamed CA gives them nothing to key off.
//!
//! The reading does not survive the text either. §4.2.1.6 governs how a
//! certificate's own *subject entity* is identified; it does not reach
//! §6.1.3(a)(4), which compares DNs and has no SAN provision. And §4.1.2.6
//! settles the case directly: "If the subject is a CA [...] then the
//! subject field MUST be populated with a non-empty distinguished name".
//! A certificate acting as the working issuer has issued the certificate
//! below it, so it is a CA and that MUST applies — whatever its SAN says.
//! §4.1.2.4 closes it from the other side: every certificate's issuer field
//! "MUST contain a non-empty distinguished name", so a certificate that
//! needs an empty issuer field in order to chain is itself non-conforming.
//!
//! So an unnamed CA is now refused outright, and the file is kept —
//! fixtures and all — to pin that it stays refused. See also
//! `empty_subject.rs`, and PKIX-5wak, which found this by way of
//! x509-limbo's `rfc5280::ca-empty-subject`.
//!
//! Nothing that was rejected before is accepted now: the two chains that
//! used to fail still fail, one of them earlier and with a more specific
//! error.
//!
//! Fixtures: `tests/fixtures/san-identity/` (see `gen.py`).

use der::Decode as _;
use pkix_path::{DefaultVerifier, Error, TrustAnchor, ValidationPolicy, validate_path};
use x509_cert::Certificate;

const NOW: u64 = 1_800_000_000; // 2027-01-15

fn load(name: &str) -> Certificate {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/san-identity")
        .join(format!("{name}.der"));
    Certificate::from_der(&std::fs::read(&p).expect("fixture present")).expect("parses")
}

fn run(leaf: &str, int_cert: &str) -> pkix_path::Result<pkix_path::ValidatedPath> {
    validate_path(
        &[load(leaf), load(int_cert)],
        &[TrustAnchor::from_cert(load("si-root")).expect("fixture CA is a usable trust anchor")],
        &ValidationPolicy::new(NOW),
        &DefaultVerifier,
    )
}

/// The bypass, closed. This chain used to validate.
///
/// The intermediate is a CA with an empty Subject and a critical SAN, and
/// the leaf names `CN=si other` — nobody's subject — as its issuer. It is
/// refused for the CA's missing name, before linkage is ever reached.
#[test]
fn an_unnamed_issuer_is_refused_whatever_its_san_says() {
    assert_eq!(
        run("si-leaf-empty", "si-int-empty").err(),
        Some(Error::CaEmptySubject { index: 1 }),
        "RFC 5280 §4.1.2.6: a CA must be populated with a non-empty \
         distinguished name, and a critical SAN does not supply one"
    );
}

/// A *named* issuer with a critical SAN still has its linkage checked, and
/// this is the case that keeps the fix honest in the other direction: a
/// critical SAN on a CA is unusual but legal, and it must not make the
/// Subject DN stop mattering. This leaf names the same wrong issuer as the
/// one above and is refused for that, not for the CA's name.
#[test]
fn a_named_issuer_with_a_critical_san_still_checks_dn_linkage() {
    assert_eq!(
        run("si-leaf-named", "si-int-named").err(),
        Some(Error::ChainBroken { index: 0 }),
        "the issuer has a Subject DN, so the leaf's issuer field must match it"
    );
}

/// An unnamed issuer whose SAN is non-critical. Rejected before, rejected
/// now: only the error moved, from `ChainBroken` at the leaf to
/// `CaEmptySubject` at the CA. Kept because it is the chain that showed the
/// old guard was reading the SAN's criticality at all, and because it pins
/// that the new rule does not depend on criticality either way.
#[test]
fn an_unnamed_issuer_with_a_noncritical_san_is_refused_too() {
    assert_eq!(
        run("si-leaf-noncrit", "si-int-noncrit").err(),
        Some(Error::CaEmptySubject { index: 1 }),
        "the CA has no name, which is decided before anything reads its SAN"
    );
}
