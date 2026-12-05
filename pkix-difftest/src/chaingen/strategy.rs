//! Property-based strategies over [`ChainSpec`] (PKIX-mg8u).
//!
//! [`spec`] says a spec is data rather than a fluent builder "because
//! the generator exists to be driven by a property-based strategy, and a
//! strategy produces values". This is that strategy, and the reason it
//! is worth having over a loop that builds random specs is shrinking: a
//! disagreement found at depth 4 with three departures from conformance
//! is not reportable until it is reduced to the one departure that
//! caused it, and reducing it by hand is the step that does not happen.
//!
//! # Not an arbitrary `CertSpec`
//!
//! The obvious strategy — fill every [`CertSpec`] field from a
//! generator — is the wrong one twice over. Almost every such value is
//! rejected by the first check it reaches, so the run spends its budget
//! re-deriving that a chain signed by the wrong key fails; and when one
//! does disagree, the printed counterexample is forty fields of which
//! two matter.
//!
//! So a value here is a **conforming chain plus a list of departures
//! from it**. [`ChainSpec::conforming`] is the control the hand-written
//! tests already use, each [`Perturbation`] is one named change to it,
//! and the counterexample proptest prints is the depth and the list.
//! Shrinking drops perturbations one at a time and lowers the depth,
//! which lands on the minimal failing chain without anyone narrowing it
//! by hand.
//!
//! # Where ground truth comes from
//!
//! The module docs for [`chaingen`] are blunt that a generated chain has
//! no expected result and that oracle agreement is not truth. That is
//! true of a chain drawn from nowhere. It is not true of a chain built
//! from a *stated* departure: RFC 5280 says what an expired certificate
//! in a path does, so a spec that says "make certificate 2 expired"
//! knows the answer without asking an oracle.
//!
//! [`Perturbation::expected_pass`] is that answer, per variant, from the
//! specification rather than from a vote. It is the strongest check here
//! because it survives every oracle being wrong together — which is the
//! failure mode `PKIX-hbzo.3` names and the corpus gates cannot see.
//!
//! Three dimensions deliberately have **no** ground truth stated, and
//! appear only through [`comparable_departures`] where oracles are
//! compared against each other:
//!
//! * the trust anchor's own validity period, which §6.1 does not say is
//!   checked,
//! * a critical extension on the anchor, which §6.1 does not say is
//!   processed,
//! * name constraints asserted by the anchor certificate rather than
//!   supplied as an input.
//!
//! Each is a real question this workspace has not answered, and writing
//! an `expected_pass` for one would be recording a guess as a fact.
//! `the_anchors_own_certificate_is_checked_the_same_way_by_both` in
//! `tests/chaingen.rs` records what both implementations do with them
//! instead, which is a fact about the implementations rather than about
//! the specification.
//!
//! # The one divergence this does not generate
//!
//! [`comparable_departures`] excludes
//! [`EmptyPermittedSubtrees`][Perturbation::EmptyPermittedSubtrees],
//! because `pkix-path` and OpenSSL disagree about it at every chain
//! position and that disagreement is already pinned by
//! `an_empty_permitted_subtree_set_is_refused`. Generating it would make
//! the differential property permanently red while telling nobody
//! anything new.
//!
//! This is the thing the first version of this module claimed it would
//! not need. The claim was that the one known `pkix-path`/OpenSSL
//! divergence -- OpenSSL rejecting the final instant of a validity
//! period -- was not reachable from these strategies, so no exclusion
//! list was required. The differential property's first run falsified
//! that in sixteen seconds: `permittedSubtrees` present and empty is a
//! second divergence, and it was created by the fix for this bead's own
//! finding 3. Before the fix both accepted the chain; after it
//! `pkix-path` refuses the encoding and OpenSSL still accepts it, and
//! nothing in the tree said so, because the test written alongside the
//! fix asked only `pkix-path`.
//!
//! An exclusion that names one perturbation and points at the test
//! pinning it is a different thing from an allowlist of verdict
//! strings, which is what the original claim was really against. A
//! second entry here should be hard to add and should come with its own
//! two-sided test, the way this one did.
//!
//! # Running more than the default
//!
//! proptest's case count is the unbounded supply this bead wanted, and
//! it needs no runner of its own:
//!
//! ```text
//! PROPTEST_CASES=100000 cargo test -p pkix-difftest --test chaingen_properties
//! ```
//!
//! [`spec`]: super::spec
//! [`chaingen`]: super
//! [`CertSpec`]: super::spec::CertSpec

use der::asn1::ObjectIdentifier;
use proptest::prelude::*;
use proptest::strategy::Union;

use super::spec::{
    BasicConstraintsSpec, ChainSpec, NameConstraintsSpec, POLICY_A, POLICY_B, SubtreeSpec,
};
use crate::InitialPolicyInputs;

/// `basicConstraints` (RFC 5280 §4.2.1.9), the extension
/// [`Perturbation::DuplicateExtension`] emits twice.
///
/// Every certificate [`ChainSpec::conforming`] produces carries it, at
/// every position, which is what makes it the one OID the duplication
/// dimension can use without first asking what the certificate holds.
const BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");

/// An OID under the same unassigned private arc as [`POLICY_A`], for
/// [`Perturbation::UnknownCriticalExtension`].
///
/// Nothing may recognise it, now or later, which is the whole
/// requirement: §6.1.3(f) fails a path carrying a critical extension the
/// verifier does not process, and an OID that someone later assigns a
/// meaning to would stop testing that.
const UNKNOWN_EXTENSION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.99999.77");

/// The widest depth a strategy here generates.
///
/// `conforming` asserts `depth < POOL_SIZE` because each certificate
/// takes its own key, so 7 is the ceiling the key pool imposes. 4 is the
/// ceiling chosen: the §6.1 state machine has no rule that first comes
/// into effect at depth 5, `pathLenConstraint` and policy counters are
/// both exercised by depth 4, and the cost of a case is a chain built,
/// signed, and handed to a subprocess. Raise it when a dimension needs
/// the room, not for its own sake.
pub const MAX_DEPTH: usize = 4;

/// One named departure from a conforming chain.
///
/// `index` is into [`ChainSpec::certs`], which is **root first**:
/// `certs[0]` is the trust anchor and the last entry is the leaf. Every
/// strategy in this module produces only indices that exist in the chain
/// it is paired with, and [`apply`](Self::apply) is a no-op rather than a
/// panic if one does not — a perturbation that survives shrinking onto a
/// shorter chain should drop out of the counterexample, not crash the
/// run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Perturbation {
    /// `notAfter` one second before the validation instant.
    Expired {
        /// Which certificate.
        index: usize,
    },
    /// `notBefore` one second after the validation instant.
    NotYetValid {
        /// Which certificate.
        index: usize,
    },
    /// Clear the `cA` bit on a certificate that has to issue.
    NotACa {
        /// Which certificate.
        index: usize,
    },
    /// Replace `keyUsage` with `cRLSign` alone, dropping `keyCertSign`
    /// from a certificate that has to issue.
    NoKeyCertSign {
        /// Which certificate.
        index: usize,
    },
    /// State `pathLenConstraint` on a CA certificate.
    ///
    /// The only variant whose verdict depends on the chain as well as on
    /// itself: `len` is compared against the non-self-issued
    /// intermediates actually below `index`.
    PathLen {
        /// Which certificate.
        index: usize,
        /// The constraint to state.
        len: u8,
    },
    /// Add a critical extension nothing recognises.
    UnknownCriticalExtension {
        /// Which certificate.
        index: usize,
    },
    /// Emit `basicConstraints` twice, byte-identically.
    DuplicateExtension {
        /// Which certificate.
        index: usize,
    },
    /// Take the issuer's subject DN, making the certificate self-issued
    /// — the key-rollover shape, which is conforming.
    SelfIssued {
        /// Which certificate.
        index: usize,
    },
    /// A critical `nameConstraints` permitting a `dNSName` subtree the
    /// leaf's own name sits under.
    DnsPermittingLeaf {
        /// Which certificate.
        index: usize,
    },
    /// A critical `nameConstraints` permitting a `dNSName` subtree the
    /// leaf's name does not sit under.
    DnsExcludingLeaf {
        /// Which certificate.
        index: usize,
    },
    /// A critical `nameConstraints` whose `excludedSubtrees` covers the
    /// leaf's own name.
    DnsExclusionCoveringLeaf {
        /// Which certificate.
        index: usize,
    },
    /// A critical `nameConstraints` whose `permittedSubtrees` is present
    /// and empty, which `SEQUENCE SIZE (1..MAX)` forbids.
    EmptyPermittedSubtrees {
        /// Which certificate.
        index: usize,
    },
    /// Ask for a peer name the leaf does not present.
    ///
    /// Not comparable against OpenSSL: see
    /// [`is_path_only`](Self::is_path_only).
    WrongPeerName,
    /// Require an `extKeyUsage` purpose the leaf does not assert.
    ///
    /// Not comparable against OpenSSL.
    WrongRequiredEku,
    /// Demand a `user-initial-policy-set` the chain does not assert,
    /// with `initial-explicit-policy` set so the demand bites.
    ///
    /// Not comparable against OpenSSL.
    UnassertedInitialPolicy,
}

impl Perturbation {
    /// Apply this departure to `spec` in place.
    ///
    /// A no-op when the index is outside `spec.certs`, or when the
    /// variant needs a leaf `dNSName` and the leaf has none.
    pub fn apply(&self, spec: &mut ChainSpec) {
        let len = spec.certs.len();
        if let Some(index) = self.index()
            && index >= len
        {
            return;
        }
        match *self {
            Self::Expired { index } => {
                spec.certs[index].not_after = spec.validation_time - 1;
            }
            Self::NotYetValid { index } => {
                spec.certs[index].not_before = spec.validation_time + 1;
            }
            Self::NotACa { index } => {
                spec.certs[index].basic_constraints = Some(BasicConstraintsSpec::end_entity());
            }
            Self::NoKeyCertSign { index } => {
                // cRLSign alone: the extension stays present, so this is
                // the "asserts the wrong bit" case rather than the
                // "omits keyUsage" one, which §6.1.4(n) treats
                // differently.
                spec.certs[index].key_usage_bits = Some(vec![6]);
            }
            Self::PathLen {
                index,
                len: constraint,
            } => {
                spec.certs[index].basic_constraints =
                    Some(BasicConstraintsSpec::ca_with_path_len(constraint));
            }
            Self::UnknownCriticalExtension { index } => {
                spec.certs[index]
                    .raw_extensions
                    .push(super::spec::RawExtensionSpec {
                        oid: UNKNOWN_EXTENSION,
                        critical: true,
                        // DER NULL. The value is never read -- the point
                        // is the unrecognised OID marked critical -- but
                        // it has to be well-formed DER or the failure
                        // would be a parse error instead.
                        value: vec![0x05, 0x00],
                    });
            }
            Self::DuplicateExtension { index } => {
                spec.certs[index].duplicate.push(BASIC_CONSTRAINTS);
            }
            Self::SelfIssued { index } => {
                spec.certs[index].self_issued = true;
            }
            Self::DnsPermittingLeaf { index } => {
                let Some(parent) = leaf_dns_parent(spec) else {
                    return;
                };
                spec.certs[index].name_constraints =
                    Some(NameConstraintsSpec::permitting(vec![SubtreeSpec::Dns(
                        parent,
                    )]));
            }
            Self::DnsExcludingLeaf { index } => {
                spec.certs[index].name_constraints = Some(NameConstraintsSpec::permitting(vec![
                    // A TLD that cannot be delegated (RFC 2606 reserves
                    // `.test`), so no leaf this generator produces can
                    // accidentally fall inside it.
                    SubtreeSpec::Dns("other.test".to_owned()),
                ]));
            }
            Self::DnsExclusionCoveringLeaf { index } => {
                let Some(parent) = leaf_dns_parent(spec) else {
                    return;
                };
                spec.certs[index].name_constraints =
                    Some(NameConstraintsSpec::excluding(vec![SubtreeSpec::Dns(
                        parent,
                    )]));
            }
            Self::EmptyPermittedSubtrees { index } => {
                spec.certs[index].name_constraints = Some(NameConstraintsSpec {
                    empty_permitted: true,
                    critical: true,
                    ..NameConstraintsSpec::default()
                });
            }
            Self::WrongPeerName => {
                spec.peer_names = vec!["not-the-leaf.example.com".to_owned()];
            }
            Self::WrongRequiredEku => {
                // `conforming` gives the leaf `serverAuth` only.
                spec.required_leaf_ekus = vec!["clientAuth".to_owned()];
            }
            Self::UnassertedInitialPolicy => {
                for cert in &mut spec.certs {
                    cert.policies = vec![POLICY_A];
                }
                spec.policy_inputs = InitialPolicyInputs {
                    policy_set: vec![POLICY_B],
                    explicit_policy: true,
                    ..InitialPolicyInputs::default()
                };
            }
        }
    }

    /// Which certificate this departure lands on, if it lands on one.
    #[must_use]
    pub const fn index(&self) -> Option<usize> {
        match *self {
            Self::Expired { index }
            | Self::NotYetValid { index }
            | Self::NotACa { index }
            | Self::NoKeyCertSign { index }
            | Self::PathLen { index, .. }
            | Self::UnknownCriticalExtension { index }
            | Self::DuplicateExtension { index }
            | Self::SelfIssued { index }
            | Self::DnsPermittingLeaf { index }
            | Self::DnsExcludingLeaf { index }
            | Self::DnsExclusionCoveringLeaf { index }
            | Self::EmptyPermittedSubtrees { index } => Some(index),
            Self::WrongPeerName | Self::WrongRequiredEku | Self::UnassertedInitialPolicy => None,
        }
    }

    /// Whether RFC 5280 §6.1 says a chain of `chain_len` certificates
    /// still validates after this single departure.
    ///
    /// This is the specification's answer, not an oracle's. It is only
    /// meaningful for a chain carrying **one** perturbation: two
    /// departures can interact — [`SelfIssued`] changes what
    /// [`PathLen`] is counted against — and no claim is made about the
    /// composition.
    ///
    /// [`SelfIssued`]: Self::SelfIssued
    /// [`PathLen`]: Self::PathLen
    #[must_use]
    pub const fn expected_pass(&self, chain_len: usize) -> bool {
        match *self {
            // A key rollover is conforming, and a permitted subtree the
            // leaf sits inside permits it.
            Self::SelfIssued { .. } | Self::DnsPermittingLeaf { .. } => true,

            // §6.1.4(l) and §4.2.1.9 count the non-self-issued
            // intermediate certificates *below* the constraint. For
            // `index` in a root-first chain of `chain_len`, those are
            // the entries from `index + 1` up to but not including the
            // leaf: `chain_len - index - 2`. A single perturbation
            // means none of them is self-issued.
            Self::PathLen { index, len } => {
                let below = chain_len.saturating_sub(index + 2);
                (len as usize) >= below
            }

            // Everything else is a stated violation.
            Self::Expired { .. }
            | Self::NotYetValid { .. }
            | Self::NotACa { .. }
            | Self::NoKeyCertSign { .. }
            | Self::UnknownCriticalExtension { .. }
            | Self::DuplicateExtension { .. }
            | Self::DnsExcludingLeaf { .. }
            | Self::DnsExclusionCoveringLeaf { .. }
            | Self::EmptyPermittedSubtrees { .. }
            | Self::WrongPeerName
            | Self::WrongRequiredEku
            | Self::UnassertedInitialPolicy => false,
        }
    }

    /// Whether a chain carrying this departure can be compared against
    /// an oracle that only validates the path.
    ///
    /// Three variants state something OpenSSL is never asked:
    /// [`OracleName::honours_peer_identity`],
    /// [`honours_required_eku`] and [`honours_policy_inputs`] are all
    /// false for it, so it would answer "is this path valid" while the
    /// spec asked "is this path valid for this name / purpose / policy
    /// set", and the differing answer would be scored as a
    /// disagreement.
    ///
    /// [`OracleName::honours_peer_identity`]: crate::OracleName::honours_peer_identity
    /// [`honours_required_eku`]: crate::OracleName::honours_required_eku
    /// [`honours_policy_inputs`]: crate::OracleName::honours_policy_inputs
    #[must_use]
    pub const fn is_path_only(&self) -> bool {
        !matches!(
            *self,
            Self::WrongPeerName | Self::WrongRequiredEku | Self::UnassertedInitialPolicy
        )
    }

    /// Whether `pkix-path` and OpenSSL are known to answer differently
    /// about this departure, so that generating it in the differential
    /// property would re-find a recorded divergence rather than a new
    /// one.
    ///
    /// One variant qualifies. A `permittedSubtrees` that is present and
    /// empty violates `GeneralSubtrees ::= SEQUENCE SIZE (1..MAX)`
    /// (RFC 5280 §4.2.1.10); `pkix-path` refuses the encoding at every
    /// chain position including the anchor, and OpenSSL accepts it at
    /// every position. x509-limbo expects FAILURE for the chain
    /// (`webpki::nc::intermediate-permitted-excluded-subtrees-both-empty-sequences`),
    /// so `pkix-path` is the one that has it right, and
    /// `an_empty_permitted_subtree_set_is_refused` in
    /// `tests/chaingen.rs` asserts both sides.
    ///
    /// It still appears in [`single_departure`], where the expected
    /// verdict comes from §4.2.1.10 rather than from OpenSSL.
    #[must_use]
    pub const fn diverges_from_openssl(&self) -> bool {
        matches!(*self, Self::EmptyPermittedSubtrees { .. })
    }
}

/// The leaf's `dNSName` with its first label removed, as a `dNSName`
/// subtree covering it.
///
/// `conforming` gives the leaf `leaf.example.com`, so this is
/// `example.com`. Derived rather than hard-coded so that a caller which
/// renamed the leaf still gets a subtree that covers it.
fn leaf_dns_parent(spec: &ChainSpec) -> Option<String> {
    let name = spec.leaf().first_dns_name()?;
    let (_label, parent) = name.split_once('.')?;
    Some(parent.to_owned())
}

/// Every perturbation that has a stated `expected_pass`, for a chain of
/// `chain_len` certificates.
///
/// The three anchor-position cases listed in the module docs are absent:
/// a `expected_pass` for them would be a guess. They appear in
/// [`comparable_departures`], where no ground truth is claimed.
fn grounded_perturbation(chain_len: usize) -> BoxedStrategy<Perturbation> {
    // Positions, root-first. `certs[0]` is the anchor and the last entry
    // is the leaf, so a rule about "a certificate in the path" covers
    // `1..chain_len` and a rule about "a certificate that issues"
    // covers `1..chain_len - 1`.
    let in_path = 1usize..chain_len;
    let issuing = 1usize..chain_len.saturating_sub(1);
    let has_intermediate = chain_len >= 3;

    let mut arms: Vec<BoxedStrategy<Perturbation>> = vec![
        in_path
            .clone()
            .prop_map(|index| Perturbation::Expired { index })
            .boxed(),
        in_path
            .clone()
            .prop_map(|index| Perturbation::NotYetValid { index })
            .boxed(),
        in_path
            .clone()
            .prop_map(|index| Perturbation::UnknownCriticalExtension { index })
            .boxed(),
        in_path
            .prop_map(|index| Perturbation::DuplicateExtension { index })
            .boxed(),
        // `pathLenConstraint` is the one dimension the anchor is
        // included in, because `the_anchors_path_len_constraint_is_applied`
        // settled that it applies there and both oracles agree.
        (0usize..chain_len.saturating_sub(1), 0u8..=3)
            .prop_map(|(index, len)| Perturbation::PathLen { index, len })
            .boxed(),
        Just(Perturbation::WrongPeerName).boxed(),
        Just(Perturbation::WrongRequiredEku).boxed(),
        Just(Perturbation::UnassertedInitialPolicy).boxed(),
    ];

    // Depth 1 is a root and a leaf: there is no intermediate to make
    // non-issuing, to roll over, or to hang name constraints on. An
    // empty range is a proptest panic, not an empty strategy, so the
    // arms are added rather than filtered.
    if has_intermediate {
        arms.extend([
            issuing
                .clone()
                .prop_map(|index| Perturbation::NotACa { index })
                .boxed(),
            issuing
                .clone()
                .prop_map(|index| Perturbation::NoKeyCertSign { index })
                .boxed(),
            issuing
                .clone()
                .prop_map(|index| Perturbation::SelfIssued { index })
                .boxed(),
            issuing
                .clone()
                .prop_map(|index| Perturbation::DnsPermittingLeaf { index })
                .boxed(),
            issuing
                .clone()
                .prop_map(|index| Perturbation::DnsExcludingLeaf { index })
                .boxed(),
            issuing
                .clone()
                .prop_map(|index| Perturbation::DnsExclusionCoveringLeaf { index })
                .boxed(),
            issuing
                .prop_map(|index| Perturbation::EmptyPermittedSubtrees { index })
                .boxed(),
        ]);
    }

    Union::new(arms).boxed()
}

/// Every perturbation an oracle comparison may see, including the three
/// anchor-position cases that have no stated ground truth.
fn comparable_perturbation(chain_len: usize) -> BoxedStrategy<Perturbation> {
    let mut arms: Vec<BoxedStrategy<Perturbation>> = vec![
        grounded_perturbation(chain_len)
            .prop_filter(
                "only departures both implementations are asked the same \
                 question about, and whose answer is not already a \
                 recorded divergence",
                |p| p.is_path_only() && !p.diverges_from_openssl(),
            )
            .boxed(),
        // The anchor cases. §6.1 is silent on whether the trust
        // anchor's own validity period and extensions are processed, so
        // these go to the oracles with no expected result attached --
        // which is what this strategy is for.
        Just(Perturbation::Expired { index: 0 }).boxed(),
        Just(Perturbation::NotYetValid { index: 0 }).boxed(),
        Just(Perturbation::UnknownCriticalExtension { index: 0 }).boxed(),
    ];
    arms.extend([
        Just(Perturbation::DnsExcludingLeaf { index: 0 }).boxed(),
        Just(Perturbation::DnsExclusionCoveringLeaf { index: 0 }).boxed(),
        // `EmptyPermittedSubtrees { index: 0 }` belongs in this list by
        // subject matter and is left out by `diverges_from_openssl`:
        // it is how that divergence was found, and keeping it would
        // leave the property red.
    ]);
    Union::new(arms).boxed()
}

/// A conforming chain and exactly one departure from it, with the
/// verdict RFC 5280 implies.
///
/// One departure, because [`Perturbation::expected_pass`] makes no claim
/// about how two compose. This is the strategy with ground truth, and so
/// the one whose failures are defects rather than questions.
pub fn single_departure() -> impl Strategy<Value = (ChainSpec, Perturbation, bool)> {
    (1usize..=MAX_DEPTH).prop_flat_map(|depth| {
        let chain_len = depth + 1;
        grounded_perturbation(chain_len).prop_map(move |perturbation| {
            let mut spec = ChainSpec::conforming(depth);
            perturbation.apply(&mut spec);
            spec.label = format!("depth-{depth}-{perturbation:?}");
            let expected = perturbation.expected_pass(chain_len);
            (spec, perturbation, expected)
        })
    })
}

/// A conforming chain and up to three departures, all of them ones an
/// external path-validation oracle may be compared on.
///
/// No expected verdict: this is the differential half, where the signal
/// is two implementations answering differently and agreement means only
/// that neither noticed anything.
pub fn comparable_departures() -> impl Strategy<Value = (ChainSpec, Vec<Perturbation>)> {
    (1usize..=MAX_DEPTH).prop_flat_map(|depth| {
        let chain_len = depth + 1;
        proptest::collection::vec(comparable_perturbation(chain_len), 1..=3).prop_map(
            move |perturbations| {
                let mut spec = ChainSpec::conforming(depth);
                // The peer-name and EKU questions are the leaf's own,
                // not the path's, and no oracle but pkix-path is asked
                // them. Clearing them is what `path_only` does in the
                // hand-written tests.
                spec.peer_names.clear();
                spec.required_leaf_ekus.clear();
                for perturbation in &perturbations {
                    perturbation.apply(&mut spec);
                }
                spec.label = format!("depth-{depth}-{perturbations:?}");
                (spec, perturbations)
            },
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The arithmetic in `expected_pass` against the four cases the
    /// hand-written `the_anchors_path_len_constraint_is_applied` and
    /// `path_len_constraint_is_compared_against_the_depth_below_it`
    /// already assert, so that the model and the measured behaviour
    /// cannot drift apart silently.
    #[test]
    fn the_path_len_model_matches_the_hand_written_cases() {
        // root(pathLen 1), ca1, ca2, leaf -- two intermediates below.
        assert!(!Perturbation::PathLen { index: 0, len: 1 }.expected_pass(4));
        // root(pathLen 1), ca1, leaf -- one intermediate below.
        assert!(Perturbation::PathLen { index: 0, len: 1 }.expected_pass(3));
        // root(pathLen 0), leaf -- none below, so pathLen 0 permits it.
        assert!(Perturbation::PathLen { index: 0, len: 0 }.expected_pass(2));
        // root(pathLen 0), ca1, leaf -- one below.
        assert!(!Perturbation::PathLen { index: 0, len: 0 }.expected_pass(3));
        // root, ca1(pathLen 0), ca2, leaf -- one below ca1.
        assert!(!Perturbation::PathLen { index: 1, len: 0 }.expected_pass(4));
        assert!(Perturbation::PathLen { index: 1, len: 1 }.expected_pass(4));
    }

    /// An index past the end leaves the spec alone, so shrinking a
    /// perturbation onto a shorter chain cannot panic.
    #[test]
    fn an_out_of_range_index_is_a_no_op() {
        let before = ChainSpec::conforming(1);
        let mut after = before.clone();
        Perturbation::Expired { index: 99 }.apply(&mut after);
        assert_eq!(before, after);
    }

    /// The subtree a `DnsPermittingLeaf` uses is derived from the leaf,
    /// not hard-coded.
    #[test]
    fn the_permitting_subtree_covers_the_leafs_own_name() {
        let mut spec = ChainSpec::conforming(2);
        spec.leaf_mut().dns_names = vec!["host.sub.example.org".to_owned()];
        assert_eq!(leaf_dns_parent(&spec).as_deref(), Some("sub.example.org"));
    }

    /// A leaf with no `dNSName` has no subtree to derive, and the
    /// perturbation declines rather than inventing one.
    #[test]
    fn a_leaf_without_a_dns_name_leaves_the_constraint_unset() {
        let mut spec = ChainSpec::conforming(2);
        spec.leaf_mut().dns_names.clear();
        Perturbation::DnsPermittingLeaf { index: 1 }.apply(&mut spec);
        assert!(spec.certs[1].name_constraints.is_none());
    }

    /// Every variant that `is_path_only` rejects is one of the three
    /// named in its docs, and every other variant is accepted -- so a
    /// variant added later is not silently excluded from the
    /// differential strategy.
    #[test]
    fn only_the_three_leaf_question_variants_are_not_path_only() {
        for p in [
            Perturbation::WrongPeerName,
            Perturbation::WrongRequiredEku,
            Perturbation::UnassertedInitialPolicy,
        ] {
            assert!(!p.is_path_only(), "{p:?}");
        }
        for p in [
            Perturbation::Expired { index: 1 },
            Perturbation::NotYetValid { index: 1 },
            Perturbation::NotACa { index: 1 },
            Perturbation::NoKeyCertSign { index: 1 },
            Perturbation::PathLen { index: 0, len: 0 },
            Perturbation::UnknownCriticalExtension { index: 1 },
            Perturbation::DuplicateExtension { index: 1 },
            Perturbation::SelfIssued { index: 1 },
            Perturbation::DnsPermittingLeaf { index: 1 },
            Perturbation::DnsExcludingLeaf { index: 1 },
            Perturbation::DnsExclusionCoveringLeaf { index: 1 },
            Perturbation::EmptyPermittedSubtrees { index: 1 },
        ] {
            assert!(p.is_path_only(), "{p:?}");
        }
    }

    /// Depth 1 has no intermediate, so the strategy for it must still
    /// produce values -- an empty `Union` is a proptest panic.
    #[test]
    fn the_depth_one_strategy_is_not_empty() {
        use proptest::strategy::ValueTree as _;
        use proptest::test_runner::TestRunner;

        let mut runner = TestRunner::deterministic();
        for chain_len in 2..=MAX_DEPTH + 1 {
            let tree = grounded_perturbation(chain_len)
                .new_tree(&mut runner)
                .expect("the strategy has at least one arm at every depth");
            let p = tree.current();
            if let Some(index) = p.index() {
                assert!(index < chain_len, "{p:?} is outside a chain of {chain_len}");
            }
        }
    }
}
