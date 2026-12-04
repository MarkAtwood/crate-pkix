//! [`pkix_truststore::collapse_equal_anchors`] and its `LoadedAnchors`
//! method, including the case the crate's documentation used to get
//! wrong.
//!
//! The operation is safe because every field a [`TrustAnchor`] carries
//! is covered by its derived `PartialEq` and path validation reads
//! nothing else from one, so two equal anchors are interchangeable. The
//! tests below pin the half of that which is testable here: that
//! equality is what decides, and not some weaker key.
//!
//! PKIX-eou0.

use pkix_path::TrustAnchor;
use pkix_truststore::{collapse_equal_anchors, from_pem};

/// A real bundle, so the anchors are real anchors and not hand-built
/// ones that happen to satisfy the type.
const BUNDLE: &[u8] = include_bytes!("fixtures/debian-ca-certificates.crt");

fn anchors() -> Vec<TrustAnchor> {
    from_pem(BUNDLE)
        .expect("the vendored Debian bundle loads")
        .anchors
}

#[test]
fn a_bundle_with_no_duplicates_is_left_alone() {
    let mut a = anchors();
    let before = a.len();
    assert!(
        before > 100,
        "fixture should be a real bundle, got {before}"
    );

    let removed = collapse_equal_anchors(&mut a);

    assert_eq!(removed, 0, "Debian's bundle ships no two equal anchors");
    assert_eq!(a.len(), before, "nothing was removed, so nothing moved");
}

#[test]
fn duplicates_collapse_and_the_first_of_each_set_is_kept() {
    let original = anchors();
    // Three copies of the first anchor and two of the second, planted at
    // the front so that "keeps the first" is distinguishable from "keeps
    // the last".
    let mut a = vec![
        original[0].clone(),
        original[1].clone(),
        original[0].clone(),
        original[2].clone(),
        original[1].clone(),
        original[0].clone(),
    ];

    let removed = collapse_equal_anchors(&mut a);

    assert_eq!(removed, 3, "two extra copies of [0] and one of [1]");
    assert_eq!(
        a,
        vec![
            original[0].clone(),
            original[1].clone(),
            original[2].clone()
        ],
        "first of each set kept, in first-seen order"
    );
}

#[test]
fn the_method_and_the_function_agree() {
    let mut loaded = from_pem(BUNDLE).expect("loads");
    let planted = loaded.anchors[0].clone();
    loaded.anchors.push(planted);
    let rejected_before = loaded.rejected.len();
    let deviations_before = loaded.deviations.len();

    let removed = loaded.collapse_equal_anchors();

    assert_eq!(removed, 1);
    assert_eq!(
        loaded.rejected.len(),
        rejected_before,
        "rejected entries index the INPUT sequence and must not be touched"
    );
    assert_eq!(
        loaded.deviations.len(),
        deviations_before,
        "deviations index the INPUT sequence and must not be touched"
    );
}

/// The documentation used to name `(subject, subject_public_key_info)` as
/// "the canonical approach" to deduplication. It is not: two anchors can
/// share both and still differ in something that decides what validates.
///
/// This builds that pair out of one real anchor by giving the copy an
/// `extended_key_usage` restriction, and asserts the two are NOT
/// collapsed -- which is the whole reason this function compares whole
/// anchors instead.
#[test]
fn anchors_sharing_subject_and_key_but_differing_elsewhere_are_kept() {
    let original = anchors();
    let base = original[0].clone();

    // Cloned and then altered in ONE field, so the pair differs in
    // exactly the thing under test. Building it with `TrustAnchor::new`
    // would also have reset the validity window, which would have made
    // the assertion below true for the wrong reason.
    let mut restricted = base.clone();
    restricted.extended_key_usage = Some(vec![
        // id-kp-serverAuth
        der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1"),
    ]);
    assert_eq!(
        restricted.name_constraints, base.name_constraints,
        "only the EKU differs"
    );
    assert_eq!(restricted.validity_unix, base.validity_unix);

    assert_eq!(
        restricted.subject, base.subject,
        "the pair shares a subject, which is the point"
    );
    assert_eq!(
        restricted.subject_public_key_info, base.subject_public_key_info,
        "and a key"
    );
    assert_ne!(
        restricted, base,
        "but they are not equal, because the EKU differs"
    );

    let mut a = vec![base.clone(), restricted.clone()];
    let removed = collapse_equal_anchors(&mut a);

    assert_eq!(
        removed, 0,
        "a weaker key would have collapsed these and changed what validates"
    );
    assert_eq!(a, vec![base, restricted]);
}
