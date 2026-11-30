//! Where the `&'static` leak is bounded, and by what.
//!
//! `ZlintLintInfo` records must be leaked, because `Lint::id` returns
//! `&'static str` and zlint's catalogue is discovered at runtime. The
//! question this file pins is what the leak is bounded *by*.
//!
//! It used to be bounded by a process-wide
//! `OnceLock<Mutex<HashSet<&'static ZlintLintInfo>>>`, and the test
//! here asserted that two `all_lints` calls reused one record. That
//! global is gone (`PKIX-viz9`): it was a lock this library took on the
//! caller's thread over a set that never shrank, and it guarded a
//! pattern already pathological for another reason, since every
//! `all_lints` call spawns the zlint binary.
//!
//! The bound is now the catalogue, which the caller owns. So the
//! property worth pinning changed shape: one `ZlintCatalogue` can build
//! lint sets repeatedly for free, and two fetches are two leaks --
//! visible, counted by the caller, and their choice.
//!
//! Uses a fake zlint shell script (generated under CARGO_TARGET_TMPDIR)
//! that prints a one-entry `-list-lints-json` catalog, so it runs
//! without zlint installed.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;

use pkix_policy_zlint::ZlintCatalogue;
use pkix_zlint_bridge::{BridgeConfig, ZlintBridge};

#[test]
fn one_catalogue_builds_many_lint_sets_without_leaking_again() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("review-policy-zlint");
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("fake-zlint-catalog.sh");
    std::fs::write(
        &script,
        "#!/bin/sh\nprintf '%s\\n' '{\"name\":\"e_review_intern\",\"description\":\"d\",\"citation\":\"c\",\"source\":\"s\"}'\n",
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

    // NOTE: writing an executable and then spawning it is safe here only
    // because this file contains exactly one test, so no other thread can be
    // forking while this write's file descriptor is open. On Linux a forked
    // child inherits that descriptor and `execve` then fails with ETXTBSY
    // ("Text file busy"), which is what made
    // pkix-zlint-bridge/tests/review_timeout.rs flaky until its writes were
    // moved into a single LazyLock that completes before any test spawns.
    // Adding a second test to this file reintroduces that race; do the same
    // thing there if you do.

    let mut cfg = BridgeConfig::default();
    cfg.zlint_path = script;
    let bridge = Arc::new(ZlintBridge::new(cfg).unwrap());

    // One fetch: one leak, one spawn of the zlint binary.
    let catalogue = ZlintCatalogue::fetch(&bridge).expect("enumerate the catalogue");
    assert_eq!(catalogue.len(), 1);

    let first = catalogue.lints(Arc::clone(&bridge));
    let second = catalogue.lints(bridge);

    assert_eq!(first.len(), 1);
    assert_eq!(first[0].id(), "e_review_intern");

    // The whole point of holding a catalogue: both lint sets borrow the
    // same leaked record, so building the set again neither leaks nor
    // re-runs zlint. A pointer comparison rather than a string one,
    // because equal strings at different addresses would mean a second
    // leak -- which is exactly the regression this file exists to catch.
    assert!(
        std::ptr::eq(first[0].id(), second[0].id()),
        "lints() leaked a second copy of a catalogue record"
    );
}
