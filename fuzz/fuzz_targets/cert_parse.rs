//! `Certificate::from_der` and then the whole of `validate_path`.
//!
//! The deepest of the targets: a parse that succeeds runs on into path
//! validation against a fixed anchor, which is where the guards against
//! superlinear work live. Signature checking is stubbed out so the
//! fuzzer can get that far; see `pkix_fuzz`'s module documentation.
#![no_main]

use std::sync::OnceLock;

use der::Decode as _;
use libfuzzer_sys::fuzz_target;
use pkix_fuzz::{AcceptAll, NOW};
use pkix_path::{ValidationPolicy, validate_path};
use pkix_truststore::TrustAnchor;
use x509_cert::Certificate;

/// PKITS' own root, so a seeded corpus entry chains to something.
const ROOT_DER: &[u8] =
    include_bytes!("../../pkix-path/tests/pkits/certs/TrustAnchorRootCertificate.crt");

fn anchors() -> &'static [TrustAnchor] {
    static ANCHORS: OnceLock<Vec<TrustAnchor>> = OnceLock::new();
    ANCHORS.get_or_init(|| match pkix_truststore::from_der(ROOT_DER) {
        Ok(anchor) => vec![anchor],
        // An unusable anchor would make every iteration fail the same
        // way, which is a silently useless target rather than a crash.
        Err(e) => panic!("the vendored PKITS root should load as an anchor: {e}"),
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(cert) = Certificate::from_der(data) else {
        return;
    };
    let policy = ValidationPolicy::new(NOW);
    let _ = validate_path(&[cert], anchors(), &policy, &AcceptAll);
});
