//! CryptoAPI certificate-store backend for Windows.
//!
//! # Verification
//!
//! Compiled and run on a `windows-latest` runner on every change to
//! this crate: `from_system` reports `Source::Native` there and returns
//! a non-empty anchor set, so the CryptoAPI calls work and not merely
//! type-check. How many anchors a given machine yields, in what order,
//! and which it rejects is unmeasured — a runner's certificate stores
//! are not a user's. The `DISALLOWED` omission below is unaffected by
//! any of that. See the crate documentation's "Platform backend status"
//! section.
//!
//! # What it reads
//!
//! The `ROOT` system store minus the `DISALLOWED` store, from both the
//! local-machine and current-user hives, deduplicated by whole DER --
//! `CurrentUser\ROOT` is a virtual store presenting the machine roots as
//! well, so the two hives overlap almost entirely. Windows presents trust as the union of the two:
//! the machine store holds what Microsoft ships and what an
//! administrator or Group Policy installed, the user store holds what
//! the logged-in user added. A client that read only one would disagree
//! with the rest of the system about which roots are trusted.
//!
//! # What it does not do
//!
//! Windows has no equivalent of reading a flat trusted-root list and
//! being done. The `DISALLOWED` store is now subtracted (PKIX-29w8); one
//! real gap is left, and it is structural rather than unfinished:
//!
//! - **Auto-update roots are not fetched.** Modern Windows ships a
//!   small root set and pulls the rest on demand when a chain needs
//!   them. A root that has never been needed on this machine is not in
//!   the store, so a chain that Windows itself would complete may fail
//!   here. There is no supported way to trigger that fetch from outside
//!   CryptoAPI's own chain engine.
//!
//!   This is a ceiling, not a task: the `ROOT` store is a cache of what
//!   this machine has needed, the policy lives behind an API that
//!   returns verdicts rather than inputs, and no amount of work here
//!   reaches it. It is recorded in the crate documentation under
//!   "Ceiling: Windows auto-update roots" so that it is not filed as
//!   work again. It fails closed -- a chain can be refused for want of
//!   a root, never accepted for one that should not be there.
//!
//! Both are reasons the portable bundle reader remains the fallback
//! rather than being skipped on Windows.

use schannel::cert_store::CertStore;

use crate::Found;

/// Read anchors from the Windows `ROOT` stores.
///
/// Returns `None` when neither hive could be opened, so the caller falls
/// through to the portable reader rather than failing.
pub(crate) fn load() -> Option<Found> {
    let mut anchors = Vec::new();
    let mut skipped = 0usize;
    let mut distrusted = 0usize;
    let mut any_store_opened = false;

    // The deny list first, because a root has to be checked against it
    // before it becomes an anchor.
    //
    // Compared by whole DER rather than by subject: a distinguished name
    // identifies several different certificates across the vendored
    // stores this workspace tests against, so subtracting by name would
    // remove a certificate nobody distrusted. Exact bytes are the only
    // identity Windows and this crate are certain to agree on.
    //
    // Both hives, for the same reason `ROOT` reads both: an administrator
    // distrusts machine-wide and a user distrusts for themselves, and
    // honouring one and not the other would be arbitrary. A hive that
    // will not open contributes nothing rather than failing the load --
    // `DISALLOWED` is frequently absent or empty, which is not an error.
    let denied: std::collections::HashSet<Vec<u8>> = [
        CertStore::open_local_machine("Disallowed"),
        CertStore::open_current_user("Disallowed"),
    ]
    .into_iter()
    .flatten()
    .flat_map(|store| {
        store
            .certs()
            .map(|cert| cert.to_der().to_vec())
            .collect::<Vec<_>>()
    })
    .collect();

    // Machine store first, then user: same ordering rationale as the
    // Apple backend, and it puts the administrator-controlled set ahead
    // of the per-user one.
    let stores = [
        CertStore::open_local_machine("ROOT"),
        CertStore::open_current_user("ROOT"),
    ];

    // Seen-set, because the two hives overlap. `CurrentUser\ROOT` on
    // Windows is a virtual store that already presents the machine roots
    // alongside anything the user added, so reading both hives offers
    // nearly every root twice. Emitting it twice would be waste rather
    // than a security problem -- the same anchor matching twice changes
    // no verdict -- but it doubles the anchor set a consumer holds, and
    // it made the count meaningless as a thing to notice a regression
    // against. Found by the DISALLOWED test: distrusting one certificate
    // removed two anchors (PKIX-29w8).
    //
    // Keyed on whole DER, the same identity the deny list uses.
    let mut seen: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();

    for store in stores.into_iter().flatten() {
        any_store_opened = true;
        for cert in store.certs() {
            let der = cert.to_der();
            if !seen.insert(der.to_vec()) {
                // Already taken from the other hive.
                continue;
            }
            if denied.contains(der) {
                // Explicitly distrusted. Excluded, and counted apart
                // from `skipped`: this entry was handled correctly, and
                // conflating the two would hide a working deny list
                // among parse failures.
                distrusted += 1;
                continue;
            }
            match pkix_truststore::from_der(der) {
                Ok(anchor) => anchors.push(anchor),
                Err(_) => skipped += 1,
            }
        }
    }

    if !any_store_opened {
        return None;
    }

    // Collapse anchors that are wholly equal, on top of the whole-DER
    // deduplication above. Those are two different things: the DER pass
    // removes the same certificate offered twice by two views of one
    // store, and this removes two DIFFERENT certificates that yield the
    // same anchor -- a root re-signed, or re-issued differing only in
    // fields an anchor does not keep. Five of the 510 roots on the CI
    // runner are the second kind (PKIX-eou0).
    //
    // Opt-in in pkix-truststore and opted into here. It is safe because
    // every field a TrustAnchor carries is in its derived PartialEq and
    // path validation reads nothing else from one, so the anchors this
    // drops were interchangeable with the ones it keeps. What it buys is
    // paid on failure: validate_path returns at the first anchor that
    // works, so a duplicate behind a failing anchor is a second full
    // chain walk on input that may be an attacker's.
    pkix_truststore::collapse_equal_anchors(&mut anchors);

    Some(Found {
        anchors,
        skipped,
        distrusted,
    })
}
