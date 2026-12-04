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
    if let Ok(store) = CertStore::open_current_user("Disallowed")
        && let Some(found) = store.certs().find(|c| c.to_der() == der)
    {
        let _ = found.delete();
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

/// The overlapping hives are collapsed.
///
/// `CurrentUser\ROOT` is a virtual store presenting the machine roots as
/// well as the user's, so reading both hives offers nearly every root
/// twice. This counts the raw certificates and the distinct ones itself,
/// through the same API the backend uses, and then requires the anchor
/// set not to exceed the distinct count. On the CI runner that is 1020
/// raw and 510 distinct; before the deduplication the backend returned
/// all 1020.
///
/// Unconditional on purpose. The subtraction test above also proves the
/// deduplication -- distrusting one certificate removes one anchor only
/// if the certificate was held once -- but it needs an opt-in to write to
/// a certificate store, so it does not run in the ordinary test step.
/// This one needs no write and guards the property every time.
///
/// TWO KINDS OF DUPLICATE, both now collapsed, and the distinction is
/// worth keeping. The hive overlap is the same certificate offered twice
/// by two views of one store, removed by whole-DER identity. The other
/// kind is two DIFFERENT certificates -- different DER -- that produce
/// the same subject, key, validity window, name constraints, EKU,
/// cRLSign bit and path length; five of the runner's 510 are that, most
/// likely a root re-signed. PKIX-eou0 decided those too, and this test
/// asserts both properties, because collapsing equal anchors is safe for
/// a reason that has nothing to do with certificate identity: every
/// field a `TrustAnchor` carries is in its derived `PartialEq` and path
/// validation reads nothing else from one.
#[test]
fn the_overlapping_root_hives_are_collapsed() {
    let mut raw = 0usize;
    let mut distinct = std::collections::HashSet::new();
    for store in [
        CertStore::open_local_machine("ROOT"),
        CertStore::open_current_user("ROOT"),
    ]
    .into_iter()
    .flatten()
    {
        for cert in store.certs() {
            raw += 1;
            distinct.insert(cert.to_der().to_vec());
        }
    }
    assert!(raw > 0, "no ROOT certificates read; this proves nothing");

    let (anchors, report) = from_system_with_report().expect("the platform store should load");
    eprintln!(
        "ROOT: {raw} raw, {} distinct; anchors {}, skipped {}, distrusted {}",
        distinct.len(),
        anchors.len(),
        report.skipped,
        report.distrusted
    );
    assert!(
        anchors.len() <= distinct.len(),
        "{} anchors from {} distinct certificates: the hives overlap and \
         the duplicates are not being collapsed",
        anchors.len(),
        distinct.len()
    );

    // And no two of what remains are interchangeable. O(n^2) over a few
    // hundred anchors, which is cheaper than the store read above.
    // `TrustAnchor` is `Eq` but neither `Hash` nor `Ord`, so there is no
    // set to put them in.
    for (i, a) in anchors.iter().enumerate() {
        for (j, b) in anchors.iter().enumerate().skip(i + 1) {
            assert!(
                a != b,
                "anchors {i} and {j} are wholly equal; \
                 collapse_equal_anchors did not run or did not catch them"
            );
        }
    }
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
