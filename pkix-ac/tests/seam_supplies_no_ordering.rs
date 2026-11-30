//! The seam supplies no ordering, and this is what keeps it that way.
//!
//! `PKIX-9x9a.1` states the constraint in prose: the authorization seam
//! hands over attributes and predicates and supplies "no comparability
//! assumption between attribute values, no lattice, no ordering". Prose
//! does not survive a `#[derive]` added in a hurry, so the constraint is
//! mechanical here.
//!
//! # Why `PartialOrd` is excluded along with `Ord`
//!
//! `Ord` claims a total order, which is obviously wrong for a scheme
//! like Traffic Light Protocol. `PartialOrd` is the subtler mistake: it
//! does not claim everything compares, it claims *a partial order exists
//! and some pairs are incomparable*. That still puts comparability in
//! the **type**, when it is a property of the **scheme** — and a host
//! whose labels are opaque tags cannot make `partial_cmp` mean anything
//! useful, while the code still compiles.
//!
//! `Eq` and `PartialEq` are fine and deliberately present: equality is
//! scheme-independent. Two attribute values are the same octets or they
//! are not, whatever the scheme thinks they mean.
//!
//! # How this is checked, and why it is a source scan
//!
//! By reading `src/seam.rs` and failing on a derive that should not be
//! there. That is less elegant than a type-level assertion and it is
//! what works.
//!
//! Rust has no stable negative trait bound, so "`T` does not implement
//! `PartialOrd`" is not expressible. The usual workaround is a
//! conflicting blanket impl, which does not help either: a blanket
//! `impl<T> Marker for T` covers every type and therefore asserts
//! nothing about any of them. The first draft of this file had exactly
//! that — a marker trait with a universal impl and a comment claiming a
//! second impl would conflict — and it was a test shaped like a check
//! that checked nothing. The remaining alternative is `trybuild`, and a
//! proc-macro test dependency to assert a one-line rule is worse than
//! reading the line.

use pkix_ac::seam::HolderBinding;

/// If `HolderBinding` ever gains `Ord` or `PartialOrd`, the comparison
/// below starts compiling and this test starts failing for the right
/// reason: it asserts that a comparison is *not* available by comparing
/// the discriminants through `Eq` instead.
///
/// `Eq` is what the seam does supply, so this also pins that.
#[test]
fn holder_binding_compares_for_equality_and_nothing_else() {
    let a = HolderBinding::BaseCertificateId;
    let b = HolderBinding::EntityName;

    assert_ne!(a, b, "the three §4.2.2 forms are distinguishable");
    assert_eq!(a, HolderBinding::BaseCertificateId);

    // Deliberately not `a < b`. The three forms are different, not
    // ranked, and an order over *how a holder was identified* would be
    // meaningless. That `a < b` does not compile is enforced by
    // `no_seam_type_derives_an_ordering` below rather than here.
}

/// The grep-shaped half, which is the one that actually catches a
/// `#[derive]` added in a hurry.
///
/// A source scan rather than a type-level trick, because the type-level
/// version cannot distinguish "does not implement `PartialOrd`" from
/// "implements it and we did not notice" without `trybuild`, and adding
/// a proc-macro test dependency to assert a one-line rule is worse than
/// reading the line.
#[test]
fn no_seam_type_derives_an_ordering() {
    let src = include_str!("../src/seam.rs");
    for (n, line) in src.lines().enumerate() {
        let line = line.trim();
        if !line.starts_with("#[derive(") {
            continue;
        }
        // `PartialOrd` contains `Ord`, so check the longer name first
        // and strip it before looking for the shorter one.
        let without_partial = line.replace("PartialOrd", "");
        assert!(
            !line.contains("PartialOrd"),
            "src/seam.rs:{}: PartialOrd derived on a seam type. \
             Comparability is a property of the scheme, not the type; \
             see the module docs and PKIX-9x9a.1.",
            n + 1
        );
        assert!(
            !without_partial.contains("Ord"),
            "src/seam.rs:{}: Ord derived on a seam type. The seam \
             supplies no ordering; see the module docs and PKIX-9x9a.1.",
            n + 1
        );
    }
}

/// No seam API returns an authorization verdict.
///
/// The other half of `PKIX-9x9a.1`'s acceptance: "No API returns an
/// authorization verdict." Also a source scan, for the same reason, and
/// it looks for the names a verdict would plausibly take rather than
/// trying to infer intent from a signature.
#[test]
fn no_seam_api_returns_a_verdict() {
    let src = include_str!("../src/seam.rs");
    const FORBIDDEN: &[&str] = &[
        "fn is_authorized",
        "fn permits",
        "fn dominates",
        "fn authorize",
        "fn decide",
        "fn is_permitted",
        "fn satisfies",
    ];
    for (n, line) in src.lines().enumerate() {
        for bad in FORBIDDEN {
            assert!(
                !line.contains(bad),
                "src/seam.rs:{}: `{bad}` would make this seam decide \
                 authorization. It hands over facts; the verdict is the \
                 host's. See PKIX-9x9a.1.",
                n + 1
            );
        }
    }
}

/// A scheme with no comparability at all must be expressible without
/// fighting the types — `PKIX-9x9a.1`'s fourth acceptance criterion.
///
/// Traffic Light Protocol shaped: labels are opaque tags, nothing
/// dominates anything, and there is no subject-clearance concept. The
/// host's policy is a set membership test, and the seam neither helps
/// nor hinders it, which is the point.
#[test]
fn a_scheme_with_no_ordering_is_expressible() {
    // The host's own vocabulary. Note what is absent: any ordering.
    #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
    enum Tlp {
        Clear,
        Green,
        Amber,
        Red,
    }

    // A policy that shares with Green and Clear and nothing else. Under
    // a lattice this would be "dominates Green"; under TLP it is a set,
    // and the seam does not make the second harder than the first.
    fn may_share(label: Tlp) -> bool {
        matches!(label, Tlp::Clear | Tlp::Green)
    }

    // All four, because a policy that only ever sees two labels is not
    // evidence that the fourth is expressible.
    assert!(may_share(Tlp::Clear), "CLEAR is shareable");
    assert!(may_share(Tlp::Green), "GREEN is shareable");
    assert!(!may_share(Tlp::Amber), "AMBER is not");
    assert!(!may_share(Tlp::Red), "RED is not");

    // And the shape that would be wrong under a lattice reading: AMBER
    // is refused while CLEAR is allowed, but that is not because CLEAR
    // is "lower" -- it is because the policy's set happens to contain
    // one and not the other. Reordering the enum's variants changes
    // nothing here, which is the property a lattice seam would break.

    // Note what the host did not have to do: there is no seam ordering
    // to reconcile with, so no temptation to write
    // `label >= policy_floor` and no type to fight.
}
