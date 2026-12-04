//! Integration tests for `CtLogList` and the Google log_list.json parser.
//!
//! # Fixture
//!
//! `tests/fixtures/log_list_v3_snapshot.json` — a snapshot of Chrome's
//! Certificate Transparency log list, fetched from
//! <https://www.gstatic.com/ct/log_list/v3/log_list.json> on 2026-12-03.
//! At fetch time the schema version (the JSON's `"version"` field) was
//! `99.0` and the snapshot timestamp (`"log_list_timestamp"`) was
//! `2026-12-03T13:46:37Z`.
//!
//! The snapshot is committed verbatim. It will eventually go stale (Chrome
//! ships log-list updates every few months); the tests here validate
//! shape and a few specific log_ids whose 32-byte SHA-256 values are
//! public record and immutable for the life of each named log. A future
//! fixture refresh that drops one of the asserted logs will need to swap
//! to another currently-trusted log; this is expected maintenance.
//!
//! The 2026-12-03 refresh is what that paragraph predicted. The previous
//! snapshot was `85.72` from 2026-05-11, and in the seven months between
//! them Google's Argon2026h1 left the list altogether while Argon2026h2
//! went from `usable` to `readonly`. Both were asserted here. The shape
//! of the ecosystem also inverted: 35 classic against 21 tiled became 26
//! against 63, so the Static CT API is now the majority of the list and
//! the minority of what these tests cover. Three of the five log
//! assertions below are tiled for that reason.
//!
//! # Oracles
//!
//! Independent oracles for the asserted values:
//!
//! * Total log count — Chrome's log list itself is the public record,
//!   counted over BOTH `logs` and `tiled_logs`. The derivation is on
//!   [`SNAPSHOT_LOG_COUNT`], and getting it wrong is what let
//!   PKIX-vv3x through: the earlier one-liner summed `logs` alone,
//!   which is the parser's own blind spot, so this entry claimed an
//!   independence it did not have. An oracle computed by the method
//!   under test is not an oracle. The count is now cross-checked
//!   against the raw JSON by
//!   `snapshot_carries_both_log_shapes_and_the_parser_reads_all_of_them`
//!   rather than resting on a value recorded at snapshot time.
//! * Individual log_ids — Chrome and Google publish the SHA-256 of each
//!   log's `SubjectPublicKeyInfo`; these 32-byte values are stable for
//!   the life of the log. The hex values asserted below come from
//!   `base64 -d` of the snapshot's `log_id` field, independent of
//!   pkix-ct's own parser.
//! * Timestamps — Chrome publishes log-state transitions; converted to
//!   ms via `datetime.fromisoformat`, independent of pkix-ct's own RFC
//!   3339 parser.

#![cfg(feature = "log-list-json")]

use std::fs;

use pkix_ct::{CtLogList, UsableFrom};

const LOG_LIST_PATH: &str = "tests/fixtures/log_list_v3_snapshot.json";

/// Total log count in the snapshot: 26 classic plus 63 tiled.
///
/// Derive it by counting BOTH arrays:
///
/// ```text
/// python3 -c "import json,sys; d=json.load(open(sys.argv[1])); \
///   print(sum(len(o.get('logs',[]))+len(o.get('tiled_logs',[])) for o in d['operators']))" \
///   log_list.json
/// ```
///
/// This used to be 35, derived by a one-liner that summed `op['logs']`
/// alone. That is the same blind spot `from_google_log_list_json` had
/// (PKIX-vv3x), so the test and the parser agreed because they were
/// computed the same wrong way — the fixture carried the tiled logs the
/// whole time and the expected value was what hid them. An oracle
/// derived by the method under test cannot find a fault in that method.
///
/// The raw sum is the right expected value only while the snapshot holds
/// no log in the `pending` or `rejected` states, which the parser skips.
/// Version 99.0 holds none: its 89 logs are 55 usable, 25 qualified, 6
/// readonly and 3 retired. A refresh that picks up a pending or rejected
/// entry makes `parses_chrome_snapshot` fail with a count one too high,
/// and the fix then is to subtract them here rather than to widen what
/// the parser imports.
///
/// If a future snapshot refresh changes this, update the constant, the
/// count in the fixture's leading rustdoc, and check that both shapes
/// are still represented — `snapshot_carries_both_log_shapes` below
/// enforces that.
const SNAPSHOT_LOG_COUNT: usize = 89;

/// Google "Argon2026h2" log, a classic RFC 6962 log in the `readonly`
/// state. log_id is SHA-256 of the log's SubjectPublicKeyInfo, published
/// by Google and immutable for the life of the log. base64-decoded
/// `log_id` from the snapshot.
const ARGON2026H2_LOG_ID: [u8; 32] = [
    0xd7, 0x6d, 0x7d, 0x10, 0xd1, 0xa7, 0xf5, 0x77, 0xc2, 0xc7, 0xe9, 0x5f, 0xd7, 0x00, 0xbf, 0xf9,
    0x82, 0xc9, 0x33, 0x5a, 0x65, 0xe1, 0xd0, 0xb3, 0x01, 0x73, 0x17, 0xc0, 0xc8, 0xc5, 0x69, 0x77,
];
/// Cloudflare "Nimbus2026" log, a classic RFC 6962 log in the `usable`
/// state.
const NIMBUS2026_LOG_ID: [u8; 32] = [
    0xcb, 0x38, 0xf7, 0x15, 0x89, 0x7c, 0x84, 0xa1, 0x44, 0x5f, 0x5b, 0xc1, 0xdd, 0xfb, 0xc9, 0x6e,
    0xf2, 0x9a, 0x59, 0xcd, 0x47, 0x0a, 0x69, 0x05, 0x85, 0xb0, 0xcb, 0x14, 0xc3, 0x14, 0x58, 0xe7,
];
/// Let's Encrypt "Sycamore2026h2", a Static CT API (tiled) log in the
/// `usable` state.
const SYCAMORE2026H2_LOG_ID: [u8; 32] = [
    0x6c, 0xfe, 0x50, 0x19, 0x43, 0xa8, 0x5e, 0xa9, 0x16, 0xbc, 0x52, 0xd1, 0x33, 0xe4, 0xdc, 0xc9,
    0x1e, 0xf1, 0x41, 0x1c, 0x7d, 0x25, 0x84, 0x20, 0xd1, 0x73, 0x80, 0x9e, 0x18, 0x18, 0xeb, 0x3a,
];
/// GoDaddy "Aquamarine2026h2", a Static CT API (tiled) log in the
/// `qualified` state.
const AQUAMARINE2026H2_LOG_ID: [u8; 32] = [
    0xea, 0x30, 0x06, 0x94, 0x9d, 0x42, 0xba, 0x7b, 0x03, 0xd8, 0x50, 0x81, 0xe3, 0x26, 0x2c, 0xb9,
    0xae, 0x71, 0x8a, 0x5e, 0x6f, 0x50, 0x34, 0xf7, 0x78, 0xf1, 0x38, 0x05, 0x4e, 0x82, 0x74, 0x5c,
];

/// Cloudflare's Nimbus2026 entered "usable" at 2024-11-08T18:00:00Z.
/// Oracle: python `datetime.fromisoformat`.
const USABLE_2024_11_08_18_00_00_MS: u64 = 1_731_088_800_000;

/// Let's Encrypt's Sycamore2026h2 entered "usable" at
/// 2025-11-27T03:00:00Z.
const USABLE_2025_11_27_03_00_00_MS: u64 = 1_764_212_400_000;

/// Google's Argon2026h2 went "readonly" at 2026-11-13T17:30:00Z. The
/// parser stores a readonly timestamp as `retired_at_ms`, because a log
/// that has stopped accepting submissions bounds new SCTs the same way a
/// retired one does.
const READONLY_2026_11_13_17_30_00_MS: u64 = 1_794_591_000_000;

#[test]
fn parses_chrome_snapshot() {
    let json = fs::read_to_string(LOG_LIST_PATH).expect("read snapshot");
    let list = CtLogList::from_google_log_list_json(&json).expect("parse log list");
    assert_eq!(list.len(), SNAPSHOT_LOG_COUNT);
}

/// The snapshot must keep holding both log shapes, so a future refresh
/// cannot quietly restore the blind spot by picking a list where tiled
/// entries happen to be absent. Counted from the JSON directly rather
/// than through the parser, because the parser is what is under test.
#[test]
fn snapshot_carries_both_log_shapes_and_the_parser_reads_all_of_them() {
    let json = fs::read_to_string(LOG_LIST_PATH).expect("read snapshot");
    let raw: serde_json::Value = serde_json::from_str(&json).expect("snapshot is JSON");
    let operators = raw["operators"].as_array().expect("operators array");

    let count = |key: &str| -> usize {
        operators
            .iter()
            .map(|o| o[key].as_array().map_or(0, Vec::len))
            .sum()
    };
    let classic = count("logs");
    let tiled = count("tiled_logs");

    assert!(classic > 0, "the snapshot must hold classic RFC 6962 logs");
    assert!(
        tiled > 0,
        "the snapshot must hold Static CT API (tiled) logs: they are the \
         shape PKIX-vv3x was about, and a fixture without them cannot \
         catch its return"
    );
    assert_eq!(
        classic + tiled,
        SNAPSHOT_LOG_COUNT,
        "SNAPSHOT_LOG_COUNT must be the sum of BOTH arrays, not one of them"
    );

    let list = CtLogList::from_google_log_list_json(&json).expect("parse log list");
    assert_eq!(
        list.len(),
        classic + tiled,
        "the parser must read every log in the file; reading only `logs` \
         is what PKIX-vv3x was"
    );
}

/// Every state the parser imports must be present in the snapshot, for
/// the same reason the shape test exists: each one takes a different
/// branch of the `usable_from` / `retired_at_ms` derivation, and a
/// refresh that happened to drop a state would silently stop exercising
/// its branch.
///
/// `qualified` is the state version 85.72 did not have at all, and it is
/// the branch that matters most: it yields [`UsableFrom::Never`], which
/// rejects every SCT the log ever signs. 25 of the 89 logs in version
/// 99.0 are in it.
///
/// Counted from the JSON rather than through the parser, which is under
/// test. `pending` and `rejected` are deliberately not required: the
/// parser skips them, so their absence costs no coverage, and version
/// 99.0 has none.
#[test]
fn snapshot_carries_every_state_the_parser_imports() {
    let json = fs::read_to_string(LOG_LIST_PATH).expect("read snapshot");
    let raw: serde_json::Value = serde_json::from_str(&json).expect("snapshot is JSON");

    let present = |state: &str| -> usize {
        raw["operators"]
            .as_array()
            .expect("operators array")
            .iter()
            .flat_map(|o| ["logs", "tiled_logs"].into_iter().map(move |k| &o[k]))
            .filter_map(|arr| arr.as_array())
            .flatten()
            .filter(|log| log["state"].get(state).is_some())
            .count()
    };

    for state in ["usable", "qualified", "readonly", "retired"] {
        assert!(
            present(state) > 0,
            "the snapshot must hold at least one log in the `{state}` state: \
             each imported state takes a different branch of the \
             usable_from / retired_at_ms derivation"
        );
    }
}

#[test]
fn argon2026h2_present_and_readonly() {
    let json = fs::read_to_string(LOG_LIST_PATH).unwrap();
    let list = CtLogList::from_google_log_list_json(&json).unwrap();
    let log = list.get(&ARGON2026H2_LOG_ID).expect("Argon2026h2 in list");
    assert_eq!(log.log_id, ARGON2026H2_LOG_ID);
    assert!(log.description.contains("Argon2026h2"));
    assert_eq!(log.url, "https://ct.googleapis.com/logs/us1/argon2026h2/");
    // The v3 schema records only the current state, so a readonly log
    // carries no record of when it became usable even though it must
    // have been. `Unrecorded` says that instead of inventing a bound.
    assert_eq!(log.usable_from, UsableFrom::Unrecorded);
    assert_eq!(
        log.retired_at_ms,
        Some(READONLY_2026_11_13_17_30_00_MS),
        "a readonly timestamp is stored as retired_at_ms"
    );
}

#[test]
fn nimbus2026_present() {
    let json = fs::read_to_string(LOG_LIST_PATH).unwrap();
    let list = CtLogList::from_google_log_list_json(&json).unwrap();
    let log = list.get(&NIMBUS2026_LOG_ID).expect("Nimbus2026 in list");
    assert!(log.description.contains("Nimbus2026"));
    assert_eq!(log.url, "https://ct.cloudflare.com/logs/nimbus2026/");
    assert_eq!(
        log.usable_from,
        UsableFrom::At(USABLE_2024_11_08_18_00_00_MS)
    );
    assert_eq!(log.retired_at_ms, None);
}

/// A tiled log spells its submission endpoint `submission_url` rather
/// than `url`, and the parser reads it through a serde alias. Nothing
/// asserted that before this refresh, because version 85.72's tiled
/// entries were never named here — so the alias could have been dropped
/// and only the log *count* would have noticed.
#[test]
fn sycamore2026h2_is_a_tiled_log_read_through_the_submission_url_alias() {
    let json = fs::read_to_string(LOG_LIST_PATH).unwrap();
    let list = CtLogList::from_google_log_list_json(&json).unwrap();
    let log = list
        .get(&SYCAMORE2026H2_LOG_ID)
        .expect("Sycamore2026h2 in list");
    assert!(log.description.contains("Sycamore2026h2"));
    assert_eq!(log.url, "https://log.sycamore.ct.letsencrypt.org/2026h2/");
    assert_eq!(
        log.usable_from,
        UsableFrom::At(USABLE_2025_11_27_03_00_00_MS)
    );
    assert_eq!(log.retired_at_ms, None);
}

/// A `qualified` log is in the program but not yet trusted, so it must
/// import as [`UsableFrom::Never`] — not as usable from the moment it
/// qualified. The JSON does carry a timestamp on the `qualified` entry
/// (2026-09-30T13:40:00Z for this log); reading it as a usable-from
/// bound would trust every SCT the log signs from that moment, which is
/// exactly the mistake this asserts against.
#[test]
fn aquamarine2026h2_is_qualified_and_therefore_never_usable() {
    let json = fs::read_to_string(LOG_LIST_PATH).unwrap();
    let list = CtLogList::from_google_log_list_json(&json).unwrap();
    let log = list
        .get(&AQUAMARINE2026H2_LOG_ID)
        .expect("Aquamarine2026h2 in list");
    assert!(log.description.contains("Aquamarine2026h2"));
    assert_eq!(log.url, "https://ct-log-api.godaddy.com/aquamarine2026h2/");
    assert_eq!(log.usable_from, UsableFrom::Never);
    assert_eq!(log.retired_at_ms, None);
}

#[test]
fn all_logs_pass_consistency_check() {
    // The parser enforces log_id == SHA-256(key_der) at insert time, so
    // a successful parse implies every log in the snapshot passes. This
    // test exists as a regression guard: if the consistency check were
    // ever weakened, a hand-edited fixture with a bad entry would still
    // parse, and this test would catch it via the lower-level CtLogList
    // API.
    let json = fs::read_to_string(LOG_LIST_PATH).unwrap();
    let list = CtLogList::from_google_log_list_json(&json).unwrap();

    let mut list2 = CtLogList::new();
    for log in list.iter() {
        // Re-insert each log into a fresh list — exercises the consistency
        // check on each entry independently.
        list2.insert(log.clone()).expect("consistency check");
    }
    assert_eq!(list2.len(), SNAPSHOT_LOG_COUNT);
}

#[test]
fn rejects_garbage_json() {
    let err = CtLogList::from_google_log_list_json("not json at all").unwrap_err();
    assert_eq!(err, pkix_ct::Error::ParseError);
}

#[test]
fn rejects_empty_object() {
    // Missing `operators` field.
    let err = CtLogList::from_google_log_list_json("{}").unwrap_err();
    assert_eq!(err, pkix_ct::Error::ParseError);
}
