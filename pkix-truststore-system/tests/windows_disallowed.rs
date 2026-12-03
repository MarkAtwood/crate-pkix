//! The Windows `DISALLOWED` store is subtracted from `ROOT` (PKIX-29w8).
//!
//! # Why this test mutates the machine, and how it is kept from doing so
//! by accident
//!
//! There is no way to observe the subtraction without a distrusted
//! certificate to subtract, and no way to get one without writing to a
//! certificate store. So this test adds a certificate to the
//! **current-user** `Disallowed` store, checks it disappears from the
//! anchors, and deletes it again. `CurrentUser` needs no administrator,
//! and the certificate it distrusts is one already present in `ROOT`, so
//! nothing new is trusted at any point and the window of changed state is
//! one function call wide.
//!
//! It still refuses to run unless `PKIX_ALLOW_CERT_STORE_WRITES=1` is
//! set, and skips loudly otherwise. A test that silently edited a
//! developer's trust store because they typed `cargo test` would be a
//! worse bug than the one it is here to prevent. The CI job sets the
//! variable; `platform-truststore.yml` is the only place it is set.
//!
//! The cleanup runs even when an assertion fails, because leaving a root
//! on a deny list is exactly the state this crate exists to notice.

#![cfg(target_os = "windows")]

use pkix_truststore_system::from_system_with_report;
use schannel::cert_context::CertContext;
use schannel::cert_store::{CertAdd, CertStore};

const OPT_IN: &str = "PKIX_ALLOW_CERT_STORE_WRITES";

/// Removes `der` from the current-user `Disallowed` store.
///
/// Best-effort and deliberately quiet about a miss: it runs from a
/// failure path, where the assertion that failed is the news.
fn undeny(der: &[u8]) {
    if let Ok(store) = CertStore::open_current_user("Disallowed") {
        if let Some(found) = store.certs().find(|c| c.to_der() == der) {
            let _ = found.delete();
        }
    }
}

#[test]
fn a_distrusted_root_is_not_returned_as_an_anchor() {
    if std::env::var(OPT_IN).as_deref() != Ok("1") {
        eprintln!(
            "SKIP: {OPT_IN} is not 1. This test writes to the current-user \
             Disallowed certificate store and will not do that unasked."
        );
        return;
    }

    let (before, report_before) =
        from_system_with_report().expect("the platform store should load");
    assert!(
        !before.is_empty(),
        "no anchors to work with; the rest of this test would prove nothing"
    );

    // Pick a victim from ROOT, so distrusting it changes an answer. Its
    // own DER is the identity used throughout: the implementation
    // compares whole certificates rather than subjects, because one
    // subject names several different certificates in the wild.
    let victim = {
        let store = CertStore::open_local_machine("ROOT")
            .or_else(|_| CertStore::open_current_user("ROOT"))
            .expect("a ROOT store should open on Windows");
        store
            .certs()
            .map(|c| c.to_der().to_vec())
            .find(|der| pkix_truststore::from_der(der).is_ok())
            .expect("at least one ROOT entry should convert into an anchor")
    };

    {
        let ctx = CertContext::new(&victim).expect("the victim DER came from a live store");
        let mut deny = CertStore::open_current_user("Disallowed")
            .expect("the current-user Disallowed store should open");
        // ReplaceExisting rather than New: a runner whose Disallowed
        // store already holds this certificate would otherwise fail the
        // add and skip the only assertion that matters.
        deny.add_cert(&ctx, CertAdd::ReplaceExisting)
            .expect("adding to the current-user Disallowed store needs no privilege");
    }

    // Copied out before the closure so nothing non-Copy crosses the
    // unwind boundary.
    let distrusted_before = report_before.distrusted;
    let before_len = before.len();

    let result = std::panic::catch_unwind(|| {
        let (after, report_after) =
            from_system_with_report().expect("the platform store should still load");
        (after.len(), report_after.distrusted)
    });

    // Before the assertions, so a failing assertion does not leave a root
    // sitting on the deny list.
    undeny(&victim);

    let (after_len, distrusted_after) =
        result.expect("loading the store after the write should not panic");

    assert_eq!(
        after_len,
        before_len - 1,
        "distrusting one ROOT certificate should remove exactly one anchor"
    );
    assert_eq!(
        distrusted_after,
        distrusted_before + 1,
        "the report should count the subtraction, so an operator can see \
         the deny list took effect rather than inferring it from a total"
    );
}

/// No two anchors are redundant.
///
/// `CurrentUser\ROOT` is a virtual store presenting the machine roots as
/// well as the user's, so reading both hives offers nearly every root
/// twice; the backend deduplicates by whole DER. Without that the anchor
/// set is about double its true size, which is how this was found --
/// distrusting one certificate removed two anchors.
///
/// Redundancy is judged by `TrustAnchor`'s own equality, not by subject
/// and public key. Two certificates can share a name and a key and still
/// be different anchors: a root re-issued with a longer validity window,
/// or with `nameConstraints` or a `pathLenConstraint` added, is a
/// distinct statement about what that key may certify, and `TrustAnchor`
/// retains all three. Collapsing those would discard a constraint its
/// issuer wrote, which is a worse fault than carrying two entries. Nine
/// such pairs exist on the CI runner.
///
/// So what this pins is narrower than "no repeated name": no anchor is
/// wholly interchangeable with another.
#[test]
fn no_anchor_is_redundant() {
    let (anchors, _) = from_system_with_report().expect("the platform store should load");
    let mut redundant = 0usize;
    for (i, a) in anchors.iter().enumerate() {
        if anchors[..i].iter().any(|b| b == a) {
            redundant += 1;
        }
    }
    assert_eq!(
        redundant,
        0,
        "{redundant} of {} anchors are wholly interchangeable with an \
         earlier one; the two ROOT hives overlap and must be deduplicated",
        anchors.len()
    );
}

/// The control. With nothing added, the two loads agree.
///
/// Without this, the test above would pass on a backend whose anchor
/// count simply varied between calls.
#[test]
fn two_loads_without_a_write_agree() {
    let (first, first_report) = from_system_with_report().expect("the platform store should load");
    let (second, second_report) =
        from_system_with_report().expect("the platform store should load");
    assert_eq!(first.len(), second.len(), "anchor count should be stable");
    assert_eq!(
        first_report.distrusted, second_report.distrusted,
        "distrusted count should be stable"
    );
}
