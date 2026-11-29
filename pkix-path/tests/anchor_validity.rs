//! Integration tests for the trust anchor's own validity window.
//!
//! RFC 5280 §6.1 treats the trust anchor as an input and never examines it, so
//! the literal algorithm accepts an expired root. `validate_path` checks it
//! anyway and reports [`AnchorDefect::Expired`] or
//! [`AnchorDefect::NotYetValid`]; see `TrustAnchor::validity_unix`.
//!
//! Oracle: DER fixtures from `tests/fixtures/anchor-validity/gen.sh`, which
//! pins every validity date to a literal so these clocks stay inside and
//! outside the windows they are meant to be.
//!
//! `root-unrelated` (2026-01-01 .. 2036-01-01) shares that DN too, with a
//! third key, and signed nothing in this directory. It is an RFC 5280 §3.2
//! name collision rather than half of a rollover, and it exists to show what
//! happens to the expired root's defect when some other anchor of the same
//! name fails for a more specific reason.
//!
//! `root-old` (2020-01-01 .. 2025-01-01) and `root-new`
//! (2026-01-01 .. 2036-01-01) deliberately share the subject DN
//! `CN=PKIX anchor validity CA` while holding different keys. That is a root
//! key rollover: for as long as certificates issued under either key are in
//! circulation, both roots sit in the trust store under one name. The check
//! therefore cannot return on the first anchor it finds outside its window —
//! it records the defect and keeps looking, so the retired root cannot shadow
//! the live one. `leaf` is issued by `root-new`.

#![cfg(feature = "p256")]

use der::Decode as _;
use pkix_path::{AnchorDefect, DefaultVerifier, Error, TrustAnchor, ValidationPolicy};
use x509_cert::Certificate;

/// 2027-01-01 00:00:00 UTC. Inside `root-new` and `leaf`, past `root-old`.
const NOW_2027: u64 = 1_798_761_600;

/// 2019-01-01 00:00:00 UTC. Before every fixture window opens.
const NOW_2019: u64 = 1_546_300_800;

/// 2037-01-01 00:00:00 UTC. After every fixture window has closed.
const NOW_2037: u64 = 2_114_380_800;

/// 2025-06-01 00:00:00 UTC. In the gap: `root-old` has expired and `root-new`
/// has not yet opened.
const NOW_2025_GAP: u64 = 1_748_736_000;

fn fixture(name: &str) -> Certificate {
    let path = format!(
        "{}/tests/fixtures/anchor-validity/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let der = std::fs::read(&path).unwrap_or_else(|e| panic!("fixture not found: {path}: {e}"));
    Certificate::from_der(&der).unwrap_or_else(|e| panic!("invalid cert DER in {path}: {e}"))
}

fn anchor(name: &str) -> TrustAnchor {
    TrustAnchor::from_cert(fixture(name)).expect("fixture CA is a usable trust anchor")
}

/// The two roots really are a rollover pair: one DN, two keys.
///
/// Every other test here rests on that, and a regenerated fixture set that
/// lost either half would make them pass for the wrong reason — a lone live
/// anchor, or two anchors that never compete for the same name.
#[test]
fn the_two_roots_share_a_dn_and_differ_in_key() {
    let old = anchor("root-old.der");
    let new = anchor("root-new.der");

    assert_eq!(
        old.subject, new.subject,
        "the rollover pair must share a subject DN"
    );
    assert_ne!(
        old.subject_public_key_info, new.subject_public_key_info,
        "the rollover pair must hold different keys"
    );
    assert_eq!(
        old.validity_unix,
        (1_577_836_800, 1_735_689_600),
        "root-old"
    );
    assert_eq!(
        new.validity_unix,
        (1_767_225_600, 2_082_758_400),
        "root-new"
    );
}

/// A lone matching anchor past its `notAfter` is reported as expired, not as
/// an absent path.
///
/// Oracle: `root-old` closed 2025-01-01; the clock is 2027. Would catch a
/// check that drops the skipped anchor's defect on the floor and lets the
/// final `NoTrustedPath` stand — true, but it names the wrong problem, and an
/// expired root in a trust store is exactly the thing nobody notices.
#[test]
fn an_expired_sole_anchor_is_named_as_expired_not_as_no_path() {
    let policy = ValidationPolicy::new(NOW_2027);
    let result = pkix_path::validate_path(
        &[fixture("leaf.der")],
        &[anchor("root-old.der")],
        &policy,
        &DefaultVerifier,
    );

    assert_eq!(
        result.as_ref().err(),
        Some(&Error::TrustAnchorRejected {
            defect: AnchorDefect::Expired,
        }),
        "expired anchor must be reported as such, got: {result:?}"
    );
    assert!(
        !matches!(result, Err(Error::NoTrustedPath)),
        "NoTrustedPath would hide why the anchor was unusable"
    );
}

/// A lone matching anchor before its `notBefore` is reported as not yet valid.
///
/// Oracle: `root-old` opens 2020-01-01; the clock is 2019. Would catch a check
/// written as a single `notAfter` comparison, which would let a pre-dated
/// anchor through, and one that collapses both ends into `Expired`.
#[test]
fn a_not_yet_valid_sole_anchor_is_named_as_not_yet_valid() {
    let policy = ValidationPolicy::new(NOW_2019);
    let result = pkix_path::validate_path(
        &[fixture("leaf.der")],
        &[anchor("root-old.der")],
        &policy,
        &DefaultVerifier,
    );

    assert_eq!(
        result.as_ref().err(),
        Some(&Error::TrustAnchorRejected {
            defect: AnchorDefect::NotYetValid,
        }),
        "anchor before its notBefore must be reported as not yet valid, got: {result:?}"
    );
}

/// The case the skip-and-record design exists for: an expired root does not
/// shadow the live root it shares a DN with.
///
/// Oracle: at the 2027 clock `root-old` is expired and `root-new` is live;
/// `leaf` is issued by `root-new`. `anchor_index` must be 1, so the test
/// states which anchor carried the path rather than merely that one did.
/// Would catch an immediate `Err` on the first out-of-window anchor, which
/// breaks every CA mid-rollover.
#[test]
fn an_expired_anchor_does_not_shadow_the_live_root_sharing_its_dn() {
    let policy = ValidationPolicy::new(NOW_2027);
    let anchors = [anchor("root-old.der"), anchor("root-new.der")];

    let validated =
        pkix_path::validate_path(&[fixture("leaf.der")], &anchors, &policy, &DefaultVerifier)
            .expect("the live root of the rollover pair must still validate the leaf");

    assert_eq!(
        validated.anchor_index, 1,
        "the path must be anchored at root-new, the live half of the pair"
    );
}

/// The rollover pair in the other order validates too: the outcome does not
/// depend on how the trust store happens to be ordered.
///
/// Oracle: the same 2027 clock with the anchors reversed, so `root-new` is
/// index 0. Would catch a loop that only ever consults the first matching
/// anchor, which passes the test above by luck of ordering.
#[test]
fn the_live_root_is_found_whichever_order_the_anchors_arrive_in() {
    let policy = ValidationPolicy::new(NOW_2027);
    let anchors = [anchor("root-new.der"), anchor("root-old.der")];

    let validated =
        pkix_path::validate_path(&[fixture("leaf.der")], &anchors, &policy, &DefaultVerifier)
            .expect("anchor order must not decide whether a valid path exists");

    assert_eq!(
        validated.anchor_index, 0,
        "the path must be anchored at root-new wherever it sits in the slice"
    );
}

/// With the whole rollover pair behind it, the answer is still `Expired` and
/// still order-independent.
///
/// Oracle: the 2037 clock is past both `notAfter` values, so `Expired` is the
/// only defect either anchor exhibits. Both orders are asserted anyway, so
/// that the test would survive a change to how several skipped anchors are
/// reconciled — see
/// [`a_rollover_pair_straddling_the_clock_is_reported_as_expired_in_either_order`].
#[test]
fn a_fully_expired_rollover_pair_is_reported_as_expired_in_either_order() {
    let policy = ValidationPolicy::new(NOW_2037);
    let expected = Error::TrustAnchorRejected {
        defect: AnchorDefect::Expired,
    };

    for anchors in [
        [anchor("root-old.der"), anchor("root-new.der")],
        [anchor("root-new.der"), anchor("root-old.der")],
    ] {
        let result =
            pkix_path::validate_path(&[fixture("leaf.der")], &anchors, &policy, &DefaultVerifier);
        assert_eq!(
            result.as_ref().err(),
            Some(&expected),
            "both halves of the pair are past notAfter, got: {result:?}"
        );
    }
}

/// When the two anchors fail their windows at opposite ends, `Expired` is
/// reported in either order.
///
/// Oracle: at the 2025-06-01 clock `root-old` is past its `notAfter` and
/// `root-new` has not reached its `notBefore`, so both defects arise and only
/// a ranking can make the answer independent of the order the trust store
/// supplied its anchors in. `Expired` outranks `NotYetValid`, naming the root
/// the deployment was relying on rather than the one it has not started
/// relying on yet.
///
/// Would catch a rejection that degrades to `NoTrustedPath` once more than one
/// anchor is skipped, a defect that leaks out as something neither anchor
/// exhibits, and a return to recording whichever anchor was skipped last.
#[test]
fn a_rollover_pair_straddling_the_clock_is_reported_as_expired_in_either_order() {
    let policy = ValidationPolicy::new(NOW_2025_GAP);
    let expected = Error::TrustAnchorRejected {
        defect: AnchorDefect::Expired,
    };

    for anchors in [
        [anchor("root-old.der"), anchor("root-new.der")],
        [anchor("root-new.der"), anchor("root-old.der")],
    ] {
        let result =
            pkix_path::validate_path(&[fixture("leaf.der")], &anchors, &policy, &DefaultVerifier);
        assert_eq!(
            result.as_ref().err(),
            Some(&expected),
            "the pair straddles the clock, so the expired half must be named, got: {result:?}"
        );
    }
}

/// The third root really is a distinct CA under the same name.
///
/// The premise guard for the test below. If it shared a key with either
/// half of the rollover pair, or differed in DN, the scenario would not be
/// a name collision and the behaviour under test would not arise.
#[test]
fn a_third_root_shares_the_dn_with_a_third_key() {
    let old = anchor("root-old.der");
    let new = anchor("root-new.der");
    let unrelated = anchor("root-unrelated.der");

    assert_eq!(
        unrelated.subject, old.subject,
        "the collision root must share the rollover pair's DN"
    );
    assert_ne!(
        unrelated.subject_public_key_info, old.subject_public_key_info,
        "and hold a key of its own"
    );
    assert_ne!(
        unrelated.subject_public_key_info, new.subject_public_key_info,
        "distinct from the live root's too"
    );
    assert_eq!(
        unrelated.validity_unix,
        (1_767_225_600, 2_082_758_400),
        "root-unrelated is live at the 2027 clock, so it is reached rather \
         than skipped"
    );
}

/// An expired anchor's defect is not reported when another anchor of the
/// same name fails for a more specific reason.
///
/// `validate_path` upgrades `NoTrustedPath` to `TrustAnchorRejected` only
/// when no candidate produced a more specific error -- the
/// `matches!(last_err, Error::NoTrustedPath)` guard. So with an expired
/// root beside an unrelated root of the same name, the signature failure
/// wins and nothing mentions the expired one.
///
/// Specific-error-wins is the right precedence: a caller told "this
/// anchor's key did not sign your certificate" learns more than one told
/// "one of your roots is expired" when the expired root was never going to
/// be the issuer anyway. The point of pinning it is that it is a real
/// consequence, documented on `Error::TrustAnchorRejected`, and silent --
/// the expired root is genuinely invisible in this answer.
///
/// The contrast is asserted in the same test rather than left to the
/// reader: the identical expired anchor, alone, does report `Expired`. So
/// what changes the answer is the company it keeps, not the anchor.
///
/// Both orders, because the guard depends on which errors have been seen
/// and a reader should not have to work out whether ordering matters.
#[test]
fn an_expired_anchor_is_not_reported_when_another_anchor_fails_more_specifically() {
    let policy = ValidationPolicy::new(NOW_2027);

    for anchors in [
        [anchor("root-old.der"), anchor("root-unrelated.der")],
        [anchor("root-unrelated.der"), anchor("root-old.der")],
    ] {
        let result =
            pkix_path::validate_path(&[fixture("leaf.der")], &anchors, &policy, &DefaultVerifier);
        assert_eq!(
            result.as_ref().err(),
            Some(&Error::SignatureInvalid { index: 0 }),
            "the signature failure is more specific than the expiry and wins, \
             got: {result:?}"
        );
        assert!(
            !matches!(result, Err(Error::TrustAnchorRejected { .. })),
            "the expired root is not named when another anchor fails specifically"
        );
    }

    // Same expired anchor, same clock, same leaf -- alone.
    let alone = pkix_path::validate_path(
        &[fixture("leaf.der")],
        &[anchor("root-old.der")],
        &policy,
        &DefaultVerifier,
    );
    assert_eq!(
        alone.as_ref().err(),
        Some(&Error::TrustAnchorRejected {
            defect: AnchorDefect::Expired,
        }),
        "with nothing more specific to report, the expiry is the answer"
    );
}
