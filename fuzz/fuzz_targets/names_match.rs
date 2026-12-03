//! `names_match`, the RFC 5280 section 7.1 name comparison.
//!
//! Pure, and it takes two attacker-chosen `Name`s: both the
//! certificate's issuer field and a CRL's issuer reach it from the
//! wire. It is also the one target here that can check more than
//! "did not panic", because the comparison owes two properties.
#![no_main]

use der::Decode as _;
use libfuzzer_sys::fuzz_target;
use pkix_fuzz::split_two;
use pkix_path::{MAX_AVAS_PER_RDN, names_match};
use x509_cert::name::Name;

/// Whether any RDN is over the work cap `names_match` fails closed on.
fn over_cap(name: &Name) -> bool {
    name.iter_rdn().any(|rdn| rdn.len() > MAX_AVAS_PER_RDN)
}

fuzz_target!(|data: &[u8]| {
    let (left, right) = split_two(data);
    let Ok(a) = Name::from_der(left) else {
        return;
    };

    // Reflexive, except where the work cap deliberately says otherwise.
    // `names_match` returns false for any RDN holding more than
    // MAX_AVAS_PER_RDN assertions, because the AVA matching is quadratic
    // and the name is attacker-supplied before any signature has been
    // checked. Such a name matches nothing, itself included.
    //
    // Asserting bare reflexivity here would fail on a name the fuzzer
    // can reach -- 65 single-RDN AVAs decode fine through x509-cert --
    // and the obvious way to make the assertion pass is to remove the
    // cap, which reintroduces the blowup the cap exists to prevent. So
    // assert the contract instead: over the cap, matching nothing is
    // correct; under it, a name must equal itself.
    if over_cap(&a) {
        assert!(
            !names_match(&a, &a),
            "an RDN over the cap must match nothing, including itself: {a:?}"
        );
    } else {
        assert!(names_match(&a, &a), "names_match is not reflexive on {a:?}");
    }

    let Ok(b) = Name::from_der(right) else {
        return;
    };

    // Symmetric: section 7.1 defines equality, and an equality that
    // depends on argument order would mean a CRL applies to a
    // certificate but the certificate is not covered by the CRL.
    assert_eq!(
        names_match(&a, &b),
        names_match(&b, &a),
        "names_match is not symmetric on {a:?} and {b:?}"
    );
});
