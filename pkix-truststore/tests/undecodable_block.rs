//! A bundle containing a block that is not a certificate still loads.
//!
//! `from_pem` used to fail the whole input on the first block it could not
//! decode, because that is what `Certificate::load_pem_chain` does. Three
//! malformed attestation roots in the FIDO Alliance's 267-root metadata
//! bundle therefore yielded no anchors at all — not even a rejection list
//! naming them. See `third_party/trust-stores/fido-mds/` and the
//! `UNPARSEABLE` table in `vendored_stores.rs`.
//!
//! The behaviour now matches what [`pkix_truststore::LoadedAnchors`] already
//! said about profile refusals: a bundle is a collection, so one unusable
//! certificate in it is not a reason to withhold the rest.
//!
//! # Where recovery stops
//!
//! It stops at doubt about the DELIMITATION, and that is tested for
//! rather than inferred from a block failing to decode. Two shapes are
//! refused and the whole bundle fails:
//!
//! - a block containing an embedded `BEGIN`, meaning its own `END` was
//!   damaged and the boundary search swallowed at least one following
//!   certificate;
//! - a block with no `END` at all, meaning the file stops mid-block and
//!   entries past the cut were gone before the loader saw them.
//!
//! Everything else is recovered, including bodies that are not DER and
//! base64 the PEM reader refuses. An earlier revision made all of those
//! fatal too, reasoning that corrupt base64 might leave later blocks
//! misaligned; the delimitation is done by searching for boundary
//! strings before any body is decoded, so a corrupt body cannot
//! misalign its neighbours, and the shape that can is now named
//! directly.
//!
//! The asymmetry is deliberate. Losing an anchor is fail-closed: it
//! makes legitimate certificates fail to validate and can never make a
//! forged one validate. So recovering what can be delimited
//! unambiguously is cheap, while the swallowed-certificate case is worth
//! refusing over precisely because its loss would be invisible.
//!
//! # The undecodable block
//!
//! Built here rather than taken from the corpus, so the test is
//! self-contained and ships with the crate. Its body is `30 03 02 01 05` —
//! a DER `SEQUENCE` holding `INTEGER 5`. That is structurally valid DER, so
//! the PEM layer is satisfied and the failure is specifically that the body
//! is not a `Certificate`, which is the path under test. A block of random
//! bytes would fail at the PEM layer instead and prove nothing.

use pkix_truststore::{Error, from_pem};

const CERT1_PEM: &str = include_str!("fixtures/cert1.pem");

/// Base64 of `30 03 02 01 05`: valid DER, not a certificate.
const NOT_A_CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----\nMAMCAQU=\n-----END CERTIFICATE-----";

/// A good certificate loads even when an undecodable block precedes it, and
/// the bad block is named by index.
///
/// Both orders are exercised so the result cannot depend on the undecodable
/// block being last — which is where a loop that stopped early rather than
/// recording would still look correct.
#[test]
fn an_undecodable_block_is_recorded_and_the_rest_of_the_bundle_loads() {
    let good = CERT1_PEM.trim_end();

    for (label, bundle, bad_index) in [
        ("bad first", format!("{NOT_A_CERTIFICATE}\n{good}\n"), 0),
        ("bad last", format!("{good}\n{NOT_A_CERTIFICATE}\n"), 1),
    ] {
        let loaded = from_pem(bundle.as_bytes()).unwrap_or_else(|e| {
            panic!("{label}: one undecodable block must not fail the bundle: {e}")
        });

        assert_eq!(
            loaded.anchors.len(),
            1,
            "{label}: the good certificate should still become an anchor"
        );
        assert_eq!(
            loaded.rejected.len(),
            1,
            "{label}: the undecodable block should be reported, not dropped"
        );
        assert_eq!(
            loaded.rejected[0].index, bad_index,
            "{label}: the rejection should name the block's position in the bundle"
        );
        assert!(
            matches!(
                loaded.rejected[0].source,
                pkix_truststore::AnchorError::Der(_)
            ),
            "{label}: the rejection should carry a DER error, got {:?}",
            loaded.rejected[0].source
        );
        assert!(
            !loaded.is_clean(),
            "{label}: a bundle with a rejected block is not clean"
        );
    }
}

/// A bundle of nothing but undecodable blocks succeeds with no anchors.
///
/// The alternative — erroring once nothing usable is left — would reinstate
/// the old all-or-nothing behaviour for the one input where it matters
/// least, and would make the result depend on how many *other* certificates
/// happened to be in the file.
#[test]
fn a_bundle_of_only_undecodable_blocks_yields_no_anchors_and_two_rejections() {
    let bundle = format!("{NOT_A_CERTIFICATE}\n{NOT_A_CERTIFICATE}\n");
    let loaded =
        from_pem(bundle.as_bytes()).expect("blocks decoded as PEM, so this is not a PEM error");

    assert!(loaded.anchors.is_empty(), "no block was a certificate");
    assert_eq!(loaded.rejected.len(), 2, "both blocks should be reported");
    assert_eq!(
        (loaded.rejected[0].index, loaded.rejected[1].index),
        (0, 1),
        "indices should be the blocks' positions"
    );
}

/// Corrupt base64 inside an intact frame is one rejection, not a failed
/// bundle.
///
/// This asserted `Err(Error::Pem(_))` for a long time, and its own
/// comment explained why: corrupt base64 might mean the file is
/// truncated and later blocks are misaligned, so the doubt was taken to
/// be about the delimitation rather than about one certificate. It
/// warned that a loosening here "would let a truncated bundle load as
/// though it were merely imperfect".
///
/// That warning was right, and it is the reason the loosening tests for
/// the two dangerous shapes directly instead of inferring them from a
/// decode failure. A truncated bundle has no closing `END`, and
/// `an_unterminated_block_fails_the_whole_bundle` below still pins that.
/// A bundle whose `END` was damaged contains an embedded `BEGIN`, and
/// `a_damaged_end_boundary_is_fatal_because_it_swallows_a_certificate`
/// pins that. Neither can reach `rejected`.
///
/// What is left — a frame that opened, closed, and holds one unusable
/// body — says nothing about any other block, so it is reported as the
/// one entry it is.
#[test]
fn corrupt_base64_in_an_intact_frame_is_one_rejected_entry() {
    let good = CERT1_PEM.trim_end();
    let corrupt = "-----BEGIN CERTIFICATE-----\nnot!valid!base64!\n-----END CERTIFICATE-----";

    let loaded = from_pem(format!("{good}\n{corrupt}\n").as_bytes())
        .expect("an intact frame around corrupt base64 must not fail the bundle");
    assert_eq!(
        loaded.anchors.len(),
        1,
        "the good certificate must still load"
    );
    assert_eq!(
        loaded.rejected.len(),
        1,
        "and the corrupt block must be reported, got {:?}",
        loaded.rejected
    );
    assert_eq!(
        loaded.rejected[0].index, 1,
        "at its own position in the bundle"
    );
    assert!(
        !loaded.is_clean(),
        "a caller needing the old all-or-nothing behaviour refuses on is_clean"
    );
}

/// A damaged `END` merges two blocks, and that stays fatal.
///
/// This is what makes recovering the test above safe. With the first
/// entry's `END` mangled, the boundary search runs from the first
/// `BEGIN` to the SECOND block's `END` and swallows a perfectly good
/// certificate. Recording one rejection here would lose an anchor
/// nobody knows was there, and a caller counting `rejected` would see
/// one problem where there were two.
///
/// Losing an anchor is otherwise fail-closed and therefore tolerable —
/// it makes legitimate certificates fail, never forged ones pass. This
/// case is the exception worth refusing over, because the loss is
/// invisible.
#[test]
fn a_damaged_end_boundary_is_fatal_because_it_swallows_a_certificate() {
    let good = CERT1_PEM.trim_end();
    let damaged = good.replacen("-----END CERTIFICATE-----", "-----END CERTIFICATEX----", 1);
    let bundle = format!("{damaged}\n{good}\n");

    assert_eq!(
        bundle.matches("-----BEGIN CERTIFICATE-----").count(),
        2,
        "two BEGIN markers"
    );
    assert_eq!(
        bundle.matches("-----END CERTIFICATE-----").count(),
        1,
        "but one END, which is what merges the blocks"
    );

    let result = from_pem(bundle.as_bytes());
    assert!(
        matches!(result, Err(Error::Pem(_)) | Err(Error::Der(_))),
        "a merged block must fail the bundle rather than hide a certificate, got {result:?}"
    );
}

/// A `BEGIN` with no matching `END` is fatal too: without a closing
/// boundary the remaining blocks cannot be delimited, so there is nothing
/// to report per block.
#[test]
fn an_unterminated_block_fails_the_whole_bundle() {
    let good = CERT1_PEM.trim_end();
    let unterminated = "-----BEGIN CERTIFICATE-----\nMAMCAQU=\n";

    let result = from_pem(format!("{good}\n{unterminated}").as_bytes());
    assert!(
        matches!(result, Err(Error::Pem(_))),
        "an unterminated block must remain a PEM error, got {result:?}"
    );
}
