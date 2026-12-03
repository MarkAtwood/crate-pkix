//! The RFC 5755 attribute certificate parser.
//!
//! The newest parser in the workspace, and the only one that keeps a
//! byte range into the original DER rather than owning what it
//! decoded, so an index arithmetic mistake here is a panic rather than
//! a wrong answer.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pkix_ac::AttributeCertificate;

fuzz_target!(|data: &[u8]| {
    let _ = AttributeCertificate::from_der(data);
});
