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
use pkix_path::names_match;
use x509_cert::name::Name;

fuzz_target!(|data: &[u8]| {
    let (left, right) = split_two(data);
    let Ok(a) = Name::from_der(left) else {
        return;
    };

    // Reflexive: whatever the preparation algorithm does to a name, it
    // must do the same thing twice. A name that does not equal itself
    // would make revocation lookups depend on which copy was decoded.
    assert!(names_match(&a, &a), "names_match is not reflexive on {a:?}");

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
