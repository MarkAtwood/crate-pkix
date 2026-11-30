//! Helpers shared by the integration tests in this directory.
//!
//! Cargo compiles every file directly under `tests/` as its own test
//! binary, so they cannot share code the ordinary way. A subdirectory is
//! not compiled as a test target, which is why the Rust book's "Submodules
//! in Integration Tests" puts shared helpers in `tests/common/mod.rs` and
//! each test file reaches them with `mod common;`.
//!
//! Before this existed, `load_fixture` was copied byte-for-byte into nine
//! test files, `NOW` into ten, `BEFORE` into five and `anchors` into three.
//! Changing how a fixture is read -- a size cap, routing it through
//! `pkix_truststore::from_der`, a different fixtures layout, a better
//! panic message -- meant editing nine files in step, and a reviewer had
//! to grep all nine to know whether they still agreed.
//!
//! What is NOT here, deliberately: two test files pin a clock other than
//! [`NOW`] and say in a comment why, and `verify_attribute_cert.rs` builds
//! its anchors from a different fixture. Those stay local. A shared helper
//! is only worth having where the copies were identical, and folding a
//! deliberate difference into it would hide the deliberation.

// Each test binary uses a subset of these, so the rest are dead code in
// that binary. Allowing it here rather than per item keeps the helpers
// readable, and the module is test-only.
#![allow(dead_code)]

use pkix_chain::TrustAnchor;
use x509_cert::Certificate;
use x509_cert::der::Decode as _;

/// 2026-06-01T00:00:00Z. The clock most fixtures in this directory are
/// valid at.
///
/// A fixed instant, not `SystemTime::now()`: these are certificates with
/// real validity windows, and a test that moved with the wall clock would
/// pass until the fixtures expired and then fail for a reason having
/// nothing to do with the code.
pub const NOW: u64 = 1_780_272_000;

/// The Unix epoch, used where a test needs a clock before every fixture's
/// `notBefore` in order to exercise the not-yet-valid path.
pub const BEFORE: u64 = 0;

/// Read a DER fixture from `tests/fixtures` and parse it.
///
/// Panics naming the file on either failure: in a test, a missing or
/// corrupt fixture is a broken checkout rather than a condition worth
/// returning.
pub fn load_fixture(name: &str) -> Certificate {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    let der = std::fs::read(&path).unwrap_or_else(|e| panic!("read {name}: {e}"));
    Certificate::from_der(&der).unwrap_or_else(|e| panic!("parse {name}: {e}"))
}

/// The one-element anchor set built from `root.der`, the CA that issued
/// most fixtures here.
pub fn anchors() -> [TrustAnchor; 1] {
    [
        TrustAnchor::from_cert(load_fixture("root.der"))
            .expect("fixture CA is a usable trust anchor"),
    ]
}
