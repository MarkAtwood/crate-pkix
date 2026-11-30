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

/// A PEM-level failure is still fatal, which is the distinction the change
/// rests on.
///
/// Corrupt base64 means the file may be truncated mid-block and later
/// blocks may be misaligned, so the doubt is about the delimitation rather
/// than about one certificate. Would catch a loosening that swept PEM
/// failures into `rejected` too, which would let a truncated bundle load as
/// though it were merely imperfect.
#[test]
fn a_malformed_pem_block_still_fails_the_whole_bundle() {
    let good = CERT1_PEM.trim_end();
    let corrupt = "-----BEGIN CERTIFICATE-----\nnot!valid!base64!\n-----END CERTIFICATE-----";

    let result = from_pem(format!("{good}\n{corrupt}\n").as_bytes());
    assert!(
        matches!(result, Err(Error::Pem(_))),
        "corrupt base64 must remain a PEM error, got {result:?}"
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
