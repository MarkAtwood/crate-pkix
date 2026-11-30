//! A brainpoolP512r1 national root is admitted as an anchor, and the
//! only thing we say about its curve is about us.
//!
//! Germany's CSCA archive is brainpool throughout -- four different
//! brainpool curves across its generations, P224r1, P256r1, P384r1 and
//! P512r1, the last of which no published crate implements. Two things
//! follow, and only one of them is a limitation:
//!
//! 1. **The anchor loads.** RFC 5280 §6.1.1(d) takes a name and a key
//!    from the certificate, and both are readable whatever the curve is.
//!    A trust anchor is what the operator installed, and BSI's choice of
//!    curve is BSI's to make; declining their root because we dislike
//!    their curve would be the `AnchorAdmission` mistake one layer down.
//!
//! 2. **We cannot verify signatures made by it**, because we have no
//!    arithmetic for the curve. That is a fact about this build, and the
//!    error says so -- `UnsupportedKey`, "this build does not do that",
//!    never `MalformedKey`, which would be a claim about the
//!    certificate.
//!
//! The distinction is the whole point. "I cannot compute on this curve"
//! is ours to own. "Your root is bad" would not be true.
//!
//! This file covers (1). The error kind in (2) is asserted in
//! `pkix-path/tests/explicit_ec_parameters.rs`, which can see `spki`.

use std::path::PathBuf;

fn de_csca_bundle() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../third_party/trust-stores/de-csca/de-csca-cas.pem");
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Every German CSCA certificate becomes an anchor, none is refused.
#[test]
fn the_german_csca_archive_loads_as_anchors() {
    let loaded = pkix_truststore::from_pem(&de_csca_bundle()).expect("bundle must load");
    assert!(
        loaded.rejected.is_empty(),
        "no German CSCA certificate should be refused; got {:?}",
        loaded.rejected,
    );
    assert!(
        !loaded.anchors.is_empty(),
        "the German archive should yield anchors",
    );
    eprintln!(
        "de-csca: {} anchors, {} deviations reported, 0 refused",
        loaded.anchors.len(),
        loaded.deviations.len(),
    );
}
