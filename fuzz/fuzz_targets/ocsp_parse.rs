//! OCSP response handling, through to the revocation decision.
//!
//! `OcspChecker::new` is already this workspace's code -- it runs RFC
//! 6960 steps (1) to (5) in `parse_basic_response` -- and
//! `check_revocation` runs steps (0) and (6) to (9): issuer agreement,
//! signer resolution, `SingleResponse` selection and `CertID` binding,
//! freshness, status. Both halves are worth reaching, so the target
//! runs the parsed response against a real certificate and its real
//! issuer.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pkix_fuzz::{AcceptAll, NOW, pkits_pair};
use pkix_revocation::{OcspChecker, RevocationChecker as _};

fuzz_target!(|data: &[u8]| {
    let Ok(checker) = OcspChecker::new(data, NOW, AcceptAll) else {
        return;
    };
    let (cert, issuer) = pkits_pair();
    let _ = checker.check_revocation(cert, issuer);
});
