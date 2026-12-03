//! CRL handling, through to the revocation decision.
//!
//! `CrlChecker::new` is a thin wrapper over `CertificateList::from_der`
//! -- one upstream decode and a struct literal -- so a target that
//! stopped there would be fuzzing `x509-cert` rather than this
//! workspace. The RFC 5280 section 6.3.3 processing that is ours lives
//! in `check_revocation`: issuer agreement, `IssuingDistributionPoint`
//! scope, the revoked-entry scan, and the per-entry
//! `certificateIssuer` handling for indirect CRLs. So the target runs
//! a parsed CRL against a real certificate and its real issuer.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pkix_fuzz::{AcceptAll, NOW, pkits_pair};
use pkix_revocation::{CrlChecker, RevocationChecker as _};

fuzz_target!(|data: &[u8]| {
    let Ok(checker) = CrlChecker::new(data, NOW, AcceptAll) else {
        return;
    };
    let (cert, issuer) = pkits_pair();
    let _ = checker.check_revocation(cert, issuer);
});
