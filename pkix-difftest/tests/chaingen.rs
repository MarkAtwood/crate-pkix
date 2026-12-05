//! The chain generator (PKIX-mg8u), dimension by dimension.
//!
//! Two jobs. The first is to show that each dimension in
//! [`CertSpec`](pkix_difftest::chaingen::spec::CertSpec) is actually
//! expressible and reaches a verifier as the thing it claims to be — a
//! generator whose `pathLenConstraint` field never changed a verdict
//! would be worse than no generator, because the runs would look like
//! coverage.
//!
//! The second is the control. [`ChainSpec::conforming`] has to pass every
//! oracle at every depth, or nothing built on top of it means anything:
//! a departure from a chain that already fails is confounded.
//!
//! These tests require the `openssl` binary on `$PATH`, like the rest of
//! this crate's oracle tests. Three findings from the first generated run
//! are pinned here as well, each in a test that asserts both sides of the
//! difference so that a change in either is caught — see
//! `openssl_treats_the_final_instant_of_validity_as_expired`,
//! `an_empty_permitted_subtree_set_is_refused` and
//! `the_anchors_path_len_constraint_is_not_applied`.

use der::Decode as _;
use der::asn1::ObjectIdentifier;
use pkix_difftest::chaingen::spec::{
    BasicConstraintsSpec, CertSpec, ChainSpec, CrossSignSpec, DEFAULT_NOT_AFTER,
    DEFAULT_NOT_BEFORE, DEFAULT_VALIDATION_TIME, DN_ORGANIZATION, NameConstraintsSpec, POLICY_A,
    POLICY_B, PolicyConstraintsSpec, RawExtensionSpec, SubtreeSpec,
};
use pkix_difftest::chaingen::{build, keys::KeyPool};
use pkix_difftest::{Chain, InitialPolicyInputs, Verdict, oracles};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn pkix_path(chain: &Chain) -> Verdict {
    oracles::pkix_path::verify(chain).expect("the pkix-path oracle is in-process and cannot fail")
}

fn openssl(chain: &Chain) -> Verdict {
    match oracles::openssl::verify(chain) {
        Ok(v) => v,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => panic!(
            "openssl binary not on $PATH; install OpenSSL >= 1.1 or set \
             PKIX_DIFFTEST_OPENSSL_BIN. Original: {e}"
        ),
        Err(e) => panic!("openssl oracle harness error: {e}"),
    }
}

/// Builds the spec and asserts both oracles reach `expected`.
///
/// Used only where the two are expected to agree. Where they do not, the
/// test names them separately, because a shared assertion would hide
/// which one moved.
fn both(spec: &ChainSpec, keys: &KeyPool, expected_pass: bool, what: &str) {
    let chain = build(spec, keys).unwrap_or_else(|e| panic!("{what}: build failed: {e}"));
    let pp = pkix_path(&chain);
    let os = openssl(&chain);
    assert_eq!(
        pp.is_pass(),
        expected_pass,
        "{what}: pkix-path said {pp}, expected {}",
        if expected_pass { "Pass" } else { "Fail" }
    );
    assert_eq!(
        os.is_pass(),
        expected_pass,
        "{what}: openssl said {os}, expected {}",
        if expected_pass { "Pass" } else { "Fail" }
    );
}

/// A spec with the peer-name and EKU questions removed, so a test about
/// path validation is not also asking about identity. Those two have
/// their own tests below.
fn path_only(depth: usize) -> ChainSpec {
    let mut spec = ChainSpec::conforming(depth);
    spec.peer_names.clear();
    spec.required_leaf_ekus.clear();
    spec
}

// ---------------------------------------------------------------------------
// The control
// ---------------------------------------------------------------------------

/// The chain every other test is a departure from.
#[test]
fn the_conforming_chain_passes_at_every_depth() {
    let keys = KeyPool::new();
    for depth in 1..=4 {
        both(
            &ChainSpec::conforming(depth),
            &keys,
            true,
            &format!("conforming depth {depth}"),
        );
    }
}

/// Reproducibility, which is what makes a generated failure worth
/// reporting: the same spec must give the same bytes.
#[test]
fn the_same_spec_builds_the_same_bytes() {
    let spec = ChainSpec::conforming(3);
    let first = build(&spec, &KeyPool::new()).expect("build");
    let second = build(&spec, &KeyPool::new()).expect("build");
    assert_eq!(
        first.certs_der, second.certs_der,
        "a spec must be reproducible, or a proptest failure cannot be replayed"
    );
}

// ---------------------------------------------------------------------------
// Validity
// ---------------------------------------------------------------------------

/// RFC 5280 §4.1.2.5: "The validity period for a certificate is the
/// period of time from notBefore through notAfter, inclusive."
///
/// Both bounds, one second either side, so an off-by-one in either
/// direction is caught. The `notAfter == now` case is deliberately absent
/// here and has its own test, because the oracles disagree on it.
#[test]
fn validity_bounds_are_checked_one_second_either_side() {
    let keys = KeyPool::new();
    let now = DEFAULT_VALIDATION_TIME;

    for (not_before, not_after, expected, what) in [
        (
            DEFAULT_NOT_BEFORE,
            now - 1,
            false,
            "notAfter one second ago",
        ),
        (
            DEFAULT_NOT_BEFORE,
            now + 1,
            true,
            "notAfter one second hence",
        ),
        (now, DEFAULT_NOT_AFTER, true, "notBefore is now, inclusive"),
        (
            now + 1,
            DEFAULT_NOT_AFTER,
            false,
            "notBefore one second hence",
        ),
        (now - 1, DEFAULT_NOT_AFTER, true, "notBefore one second ago"),
    ] {
        let mut spec = path_only(2);
        spec.leaf_mut().not_before = not_before;
        spec.leaf_mut().not_after = not_after;
        both(&spec, &keys, expected, what);
    }
}

/// A finding from the generator's first run, pinned rather than fixed:
/// OpenSSL 3.0 rejects a certificate at the exact instant of its
/// `notAfter`, and the other three oracles accept it.
///
/// RFC 5280 §4.1.2.5 makes the period inclusive, so the instant is inside
/// it. pyca/cryptography and rustls-webpki agree with `pkix-path`;
/// OpenSSL alone disagrees, and it does so at every chain position. The
/// mechanism is in `X509_cmp_time`, which has no way to say "equal" --
/// its return value reserves 0 for a parse error -- so equality comes
/// back as "earlier", and `check_cert_time` reads that as expired on the
/// `notAfter` comparison and as acceptable on the `notBefore` one. Hence
/// the asymmetry the test above records: `notBefore == now` agrees.
///
/// Nothing to fix here. The test exists so that if either side changes,
/// the difference is noticed deliberately rather than read as a
/// regression in whichever one moved.
#[test]
fn openssl_treats_the_final_instant_of_validity_as_expired() {
    let keys = KeyPool::new();
    for (position, label) in [(0usize, "leaf"), (1, "intermediate"), (2, "root")] {
        let mut spec = path_only(2);
        // path_only(2) is root, ca1, leaf in spec order; index from the
        // leaf end to match how a reader thinks about a chain.
        let index = spec.certs.len() - 1 - position;
        spec.certs[index].not_after = DEFAULT_VALIDATION_TIME;
        let chain = build(&spec, &keys).expect("build");
        assert!(
            pkix_path(&chain).is_pass(),
            "{label}: notAfter is inclusive per RFC 5280 4.1.2.5, so pkix-path must accept it"
        );
        let os = openssl(&chain);
        assert!(
            !os.is_pass(),
            "{label}: OpenSSL has always rejected the final instant; if it now accepts it, \
             drop this test and the COMPARISON.md note with it. Got {os}"
        );
    }
}

// ---------------------------------------------------------------------------
// Basic constraints
// ---------------------------------------------------------------------------

#[test]
fn path_len_constraint_is_compared_against_the_depth_below_it() {
    let keys = KeyPool::new();

    // root, ca1, ca2, leaf: one CA below ca1.
    let mut too_short = path_only(3);
    too_short.certs[1].basic_constraints = Some(BasicConstraintsSpec::ca_with_path_len(0));
    both(&too_short, &keys, false, "pathLen 0 with one CA below");

    let mut exact = path_only(3);
    exact.certs[1].basic_constraints = Some(BasicConstraintsSpec::ca_with_path_len(1));
    both(&exact, &keys, true, "pathLen 1 with one CA below");
}

#[test]
fn a_ca_that_does_not_assert_the_ca_bit_is_refused() {
    let keys = KeyPool::new();

    let mut not_a_ca = path_only(2);
    not_a_ca.certs[1].basic_constraints = Some(BasicConstraintsSpec::end_entity());
    both(&not_a_ca, &keys, false, "intermediate with cA false");

    let mut absent = path_only(2);
    absent.certs[1].basic_constraints = None;
    both(
        &absent,
        &keys,
        false,
        "intermediate with no basicConstraints",
    );
}

/// RFC 5280 §6.1 never examines the anchor, so a root's
/// `pathLenConstraint` is not a §6.1 input. RFC 6818 §4 leaves an
/// implementation free to use anchor information or ignore it, and
/// `pkix-path` uses it -- the fifth anchor constraint `TrustAnchor`
/// retains, after the validity window, `nameConstraints`, EKU and
/// `cRLSign`.
///
/// It did not, until PKIX-zr0n. 820 of the 2,409 self-signed CA
/// certificates in `third_party/trust-stores` assert a
/// `pathLenConstraint` and 692 assert zero, so ignoring it discarded a
/// statement issuers make constantly -- and OpenSSL enforces it, so
/// `pkix-path` was accepting chains `openssl verify` rejects. Both
/// oracles now agree, which is why this test asserts them together
/// where it used to assert them apart.
#[test]
fn the_anchors_path_len_constraint_is_applied() {
    let keys = KeyPool::new();

    // root (pathLen 1), ca1, ca2, leaf: two non-self-issued CAs below
    // the root, which pathLen 1 forbids.
    let mut too_deep = path_only(3);
    too_deep.certs[0].basic_constraints = Some(BasicConstraintsSpec::ca_with_path_len(1));
    both(
        &too_deep,
        &keys,
        false,
        "two intermediates under an anchor stating pathLen 1",
    );

    // One fewer intermediate is exactly what pathLen 1 allows.
    let mut exact = path_only(2);
    exact.certs[0].basic_constraints = Some(BasicConstraintsSpec::ca_with_path_len(1));
    both(
        &exact,
        &keys,
        true,
        "one intermediate under an anchor stating pathLen 1",
    );

    // pathLen 0 means no intermediates, not no chain: root -> leaf is
    // still permitted. Getting this backwards would break every
    // two-certificate PKI, and 692 vendored anchors state pathLen 0 --
    // the ICAO and CSCA document-signer hierarchies among them.
    let mut direct = path_only(1);
    direct.certs[0].basic_constraints = Some(BasicConstraintsSpec::ca_with_path_len(0));
    both(
        &direct,
        &keys,
        true,
        "a leaf issued directly by an anchor stating pathLen 0",
    );

    let mut one_too_many = path_only(2);
    one_too_many.certs[0].basic_constraints = Some(BasicConstraintsSpec::ca_with_path_len(0));
    both(
        &one_too_many,
        &keys,
        false,
        "one intermediate under an anchor stating pathLen 0",
    );

    // An anchor stating no constraint still constrains nothing.
    let unconstrained = path_only(3);
    both(
        &unconstrained,
        &keys,
        true,
        "three certificates under an unconstrained anchor",
    );
}

/// RFC 5280 §6.1.4(l) and §4.2.1.9 count "non-self-issued intermediate
/// certificates", so a key-rollover certificate does not consume depth.
///
/// The anchor check has to count the same way the in-path check does, or
/// a root asserting `pathLen 0` would forbid its own key rollover --
/// which is the one thing such a root must be able to do.
#[test]
fn a_self_issued_certificate_does_not_consume_the_anchors_path_len() {
    let keys = KeyPool::new();

    // root (pathLen 0) -> root' (self-issued rollover) -> leaf.
    let mut rollover = path_only(1);
    rollover.certs[0].basic_constraints = Some(BasicConstraintsSpec::ca_with_path_len(0));
    rollover.certs.insert(
        1,
        CertSpec {
            self_issued: true,
            serial: 11,
            ..CertSpec::ca("root-rollover", 4)
        },
    );
    let chain = build(&rollover, &keys).expect("build");
    assert!(
        pkix_path(&chain).is_pass(),
        "a self-issued rollover must not consume the anchor's pathLen 0"
    );

    // The control: swap the rollover for an ordinary intermediate at the
    // same position and the same anchor now refuses it. Without this the
    // test above would pass if the anchor check had simply stopped
    // counting.
    let mut ordinary = path_only(1);
    ordinary.certs[0].basic_constraints = Some(BasicConstraintsSpec::ca_with_path_len(0));
    ordinary.certs.insert(
        1,
        CertSpec {
            serial: 11,
            ..CertSpec::ca("ordinary-ica", 4)
        },
    );
    let chain = build(&ordinary, &keys).expect("build");
    assert!(
        !pkix_path(&chain).is_pass(),
        "a non-self-issued intermediate must consume the anchor's pathLen"
    );
}

// ---------------------------------------------------------------------------
// Self-issued certificates
// ---------------------------------------------------------------------------

/// RFC 5280 §6.1.4(l): `max_path_length` is decremented only for a
/// certificate that is not self-issued, and §4.2.1.9 counts
/// "non-self-issued intermediate certificates".
///
/// The key-rollover shape: root, ca1, ca1' (same DN, new key), leaf. One
/// non-self-issued intermediate, so `pathLen 1` on ca1 permits it.
#[test]
fn a_self_issued_intermediate_does_not_count_against_path_len() {
    let keys = KeyPool::new();
    let mut spec = path_only(2);
    spec.certs.insert(
        2,
        CertSpec {
            self_issued: true,
            serial: 7,
            ..CertSpec::ca("ca1-rollover", 3)
        },
    );
    spec.certs[1].basic_constraints = Some(BasicConstraintsSpec::ca_with_path_len(1));
    both(&spec, &keys, true, "self-issued rollover under pathLen 1");

    // And the certificate really is self-issued, rather than the spec
    // field having been ignored: its issuer and subject must be equal.
    let chain = build(&spec, &keys).expect("build");
    let rollover = x509_cert::Certificate::from_der(&chain.certs_der[1]).expect("parse");
    assert_eq!(
        rollover.tbs_certificate().issuer(),
        rollover.tbs_certificate().subject(),
        "self_issued must make issuer and subject the same DN"
    );
}

// ---------------------------------------------------------------------------
// Name constraints
// ---------------------------------------------------------------------------

#[test]
fn dns_name_constraints_are_applied_to_the_leafs_san() {
    let keys = KeyPool::new();

    let mut permitted = path_only(2);
    permitted.certs[1].name_constraints =
        Some(NameConstraintsSpec::permitting(vec![SubtreeSpec::Dns(
            "example.com".to_owned(),
        )]));
    both(
        &permitted,
        &keys,
        true,
        "dNSName within the permitted subtree",
    );

    let mut outside = path_only(2);
    outside.certs[1].name_constraints =
        Some(NameConstraintsSpec::permitting(vec![SubtreeSpec::Dns(
            "other.test".to_owned(),
        )]));
    both(
        &outside,
        &keys,
        false,
        "dNSName outside the permitted subtree",
    );

    let mut excluded = path_only(2);
    excluded.certs[1].name_constraints =
        Some(NameConstraintsSpec::excluding(vec![SubtreeSpec::Dns(
            "example.com".to_owned(),
        )]));
    both(
        &excluded,
        &keys,
        false,
        "dNSName inside an excluded subtree",
    );
}

#[test]
fn directory_name_constraints_are_applied_to_the_subject_dn() {
    let keys = KeyPool::new();

    let mut permitted = path_only(2);
    permitted.certs[1].name_constraints = Some(NameConstraintsSpec::permitting(vec![
        SubtreeSpec::DirectoryName(format!("O={DN_ORGANIZATION}")),
    ]));
    both(
        &permitted,
        &keys,
        true,
        "subject DN within the permitted subtree",
    );

    let mut outside = path_only(2);
    outside.certs[1].name_constraints = Some(NameConstraintsSpec::permitting(vec![
        SubtreeSpec::DirectoryName("O=somewhere else".to_owned()),
    ]));
    both(
        &outside,
        &keys,
        false,
        "subject DN outside the permitted subtree",
    );
}

/// A finding from the generator's first run, and the one of the three
/// that was a defect: a critical `nameConstraints` whose
/// `permittedSubtrees` is present and empty was read as constraining
/// nothing.
///
/// `GeneralSubtrees ::= SEQUENCE SIZE (1..MAX) OF GeneralSubtree`
/// (RFC 5280 §4.2.1.10), so an empty one is not a valid encoding. It
/// reached `cert_name_constraints`, whose own documentation says it is
/// fail-closed on a non-conformant subtree set "rather than silently
/// ignoring the constraints", and was adopted as a permitted set
/// constraining no name type at all -- so "permit nothing" became "permit
/// everything" on a critical extension. `PKIX-mg8u` has the trail.
///
/// x509-limbo does contain this chain, as
/// `webpki::nc::intermediate-permitted-excluded-subtrees-both-empty-sequences`,
/// and the pre-fix verdict was recorded in `baseline-limbo.json` as a
/// ground-truth disagreement with a written rationale calling it deliberate
/// scope. So the corpus knew, and had known for as long as the rationale
/// existed. What the generator added was not a chain nobody had; it was the
/// same chain with no rationale attached to it, where the acceptance read as
/// a defect instead of as a filed decision. That is PKIX-hbzo.3's hazard
/// exactly -- a disagreement pinned as expected cannot tell you that you are
/// wrong about it.
#[test]
fn an_empty_permitted_subtree_set_is_refused() {
    let keys = KeyPool::new();
    for (permitted, excluded, what) in [
        (true, false, "empty permittedSubtrees"),
        (false, true, "empty excludedSubtrees"),
        (true, true, "both empty"),
    ] {
        let mut spec = path_only(2);
        spec.certs[1].name_constraints = Some(NameConstraintsSpec {
            empty_permitted: permitted,
            empty_excluded: excluded,
            critical: true,
            ..NameConstraintsSpec::default()
        });
        let chain = build(&spec, &keys).expect("build");
        let verdict = pkix_path(&chain);
        assert!(
            !verdict.is_pass(),
            "{what} violates SIZE (1..MAX) and must not be read as no constraint. Got {verdict}"
        );
        // OpenSSL accepts all three. Asserted rather than merely noted,
        // because this test used to ask pkix-path alone and so could
        // not see that the fix above had turned an agreement into a
        // divergence -- which is what the property test in
        // tests/chaingen_properties.rs then found. x509-limbo expects
        // FAILURE for the chain, so pkix-path is the one that has it
        // right; if OpenSSL ever starts refusing the encoding, this
        // assertion is where that shows up.
        let os = openssl(&chain);
        assert!(
            os.is_pass(),
            "{what}: OpenSSL has accepted a present-but-empty GeneralSubtrees at \
             every chain position; if it now refuses one, drop this half of the \
             test and let the differential property compare the dimension again. \
             Got {os}"
        );
    }
}

/// What both implementations do with a departure in the trust anchor's
/// own certificate, which RFC 5280 §6.1 does not say is examined at all.
///
/// §6.1.1(b) describes the trust anchor as a name, a key and an
/// algorithm. The algorithm never says to check the anchor
/// certificate's validity period, nor to process its extensions, and a
/// trust anchor supplied as bare key material has neither. So there is
/// no ground truth here to assert, and the strategies in
/// `chaingen::strategy` deliberately state no expected verdict for
/// these cases.
///
/// What there is instead is a measurement: `pkix-path` and OpenSSL
/// treat the anchor's certificate as a certificate, and reject all five
/// of these. That is a fact about two implementations and not about the
/// specification, and it is recorded here so that a change in either is
/// noticed deliberately. It is also the reason the differential
/// property can generate anchor-position departures without a special
/// case: both ends already agree.
///
/// The sixth case, a present-but-empty `permittedSubtrees` on the
/// anchor, is the one that does not agree. See
/// `an_empty_permitted_subtree_set_is_refused`.
#[test]
fn the_anchors_own_certificate_is_checked_the_same_way_by_both() {
    let keys = KeyPool::new();
    let now = DEFAULT_VALIDATION_TIME;

    for depth in [1usize, 2] {
        /// One departure, as a name and the edit that makes it.
        ///
        /// A boxed closure rather than a `fn` pointer because two of
        /// these capture `now`, and a named type rather than the
        /// inline tuple because clippy counts the inline one as too
        /// complex -- rightly: it is three nested generics in a `let`.
        type AnchorCase = (&'static str, Box<dyn Fn(&mut ChainSpec)>);

        let cases: Vec<AnchorCase> = vec![
            (
                "anchor notAfter in the past",
                Box::new(move |s: &mut ChainSpec| s.certs[0].not_after = now - 1),
            ),
            (
                "anchor notBefore in the future",
                Box::new(move |s: &mut ChainSpec| s.certs[0].not_before = now + 1),
            ),
            (
                "anchor carries an unrecognised critical extension",
                Box::new(|s: &mut ChainSpec| {
                    s.certs[0].raw_extensions = vec![RawExtensionSpec {
                        oid: ObjectIdentifier::new_unwrap("1.3.6.1.4.1.99999.77"),
                        critical: true,
                        value: vec![0x05, 0x00],
                    }];
                }),
            ),
            (
                "anchor permits a dNSName subtree the leaf is not under",
                Box::new(|s: &mut ChainSpec| {
                    s.certs[0].name_constraints =
                        Some(NameConstraintsSpec::permitting(vec![SubtreeSpec::Dns(
                            "other.test".to_owned(),
                        )]));
                }),
            ),
            (
                "anchor excludes a dNSName subtree covering the leaf",
                Box::new(|s: &mut ChainSpec| {
                    s.certs[0].name_constraints =
                        Some(NameConstraintsSpec::excluding(vec![SubtreeSpec::Dns(
                            "example.com".to_owned(),
                        )]));
                }),
            ),
        ];

        for (what, mutate) in cases {
            let mut spec = path_only(depth);
            mutate(&mut spec);
            both(&spec, &keys, false, &format!("depth {depth}: {what}"));
        }
    }
}

/// An emptied `permittedSubtrees` set cannot be resurrected by a later CA.
///
/// Found by the property test in `chaingen_properties.rs` on 2026-12-05,
/// in CI rather than locally, and it was a `pkix-path` fail-open: a
/// dNSName the trust anchor forbade was certified anyway.
///
/// The chain is anchor(permit `other.test`) -> ca1(permit `example.com`)
/// -> ca2(permit `example.com`) -> leaf(`leaf.example.com`). RFC 5280
/// §6.1.4(b) intersects permitted subtrees down the path, and
/// `{other.test}` intersected with `{example.com}` is empty, so by the
/// time the leaf is reached no dNSName may be certified at all.
///
/// What went wrong is the thing `chain_walk`'s own invariant comment
/// warns about: `current` holding no entry of a type means either "never
/// constrained" or "constrained, and an earlier intersection emptied it",
/// and the two have opposite consequences. `update_name_constraints_state`
/// read the live `nc_constrained_types` mask to tell them apart -- but the
/// loop that folds in the certificate's own types runs FIRST, so the bit
/// was already set and the test could never fail. ca2's `example.com` took
/// the "fresh constraint" branch and went back into a set the intersection
/// had correctly emptied.
///
/// Three CAs are needed to reach it, which is why no corpus has it: two
/// is enough to empty the set but not enough to re-fill it.
///
/// The fix captures the mask before folding the new types in. The
/// assertion here is on `pkix-path` specifically, and OpenSSL is asserted
/// alongside because it had this right all along -- it is what disagreed.
#[test]
fn an_emptied_permitted_set_cannot_be_refilled_by_a_later_ca() {
    let keys = KeyPool::new();
    let mut spec = path_only(3);
    spec.certs[0].name_constraints = Some(NameConstraintsSpec::permitting(vec![SubtreeSpec::Dns(
        "other.test".to_owned(),
    )]));
    for index in [1usize, 2] {
        spec.certs[index].name_constraints =
            Some(NameConstraintsSpec::permitting(vec![SubtreeSpec::Dns(
                "example.com".to_owned(),
            )]));
    }
    both(
        &spec,
        &keys,
        false,
        "anchor permits other.test; two CAs below permit example.com, so the \
         intersection is empty and the leaf's dNSName is not certifiable",
    );

    // The two-CA case the intersection already handled, kept beside it so
    // that a regression in either is distinguishable from the other.
    let mut two = path_only(2);
    two.certs[0].name_constraints = Some(NameConstraintsSpec::permitting(vec![SubtreeSpec::Dns(
        "other.test".to_owned(),
    )]));
    two.certs[1].name_constraints = Some(NameConstraintsSpec::permitting(vec![SubtreeSpec::Dns(
        "example.com".to_owned(),
    )]));
    both(
        &two,
        &keys,
        false,
        "one CA below an anchor permitting a disjoint subtree",
    );
}

// ---------------------------------------------------------------------------
// Extensions
// ---------------------------------------------------------------------------

#[test]
fn an_unrecognised_critical_extension_fails_the_chain() {
    let keys = KeyPool::new();
    let unknown = RawExtensionSpec {
        oid: ObjectIdentifier::new_unwrap("1.3.6.1.4.1.99999.77"),
        critical: true,
        value: vec![0x05, 0x00],
    };
    for position in [0usize, 1] {
        let mut spec = path_only(2);
        let index = spec.certs.len() - 1 - position;
        spec.certs[index].raw_extensions = vec![unknown.clone()];
        both(
            &spec,
            &keys,
            false,
            &format!("unrecognised critical extension at position {position} from the leaf"),
        );
    }
}

/// RFC 5280 §4.2: "A certificate MUST NOT include more than one instance
/// of a particular extension."
///
/// The copy is byte-identical to the original, which is the harder case:
/// a verifier that takes the first match and stops reaches the same
/// verdict as one that refuses the duplicate, so this only tests the rule
/// if the chain is refused.
#[test]
fn a_duplicated_extension_fails_the_chain() {
    let keys = KeyPool::new();
    for (oid, name) in [
        ("2.5.29.19", "basicConstraints"),
        ("2.5.29.17", "subjectAltName"),
        ("2.5.29.15", "keyUsage"),
    ] {
        let mut spec = path_only(2);
        spec.leaf_mut().duplicate = vec![ObjectIdentifier::new_unwrap(oid)];
        both(&spec, &keys, false, &format!("duplicated {name}"));
    }
}

// ---------------------------------------------------------------------------
// Key usage
// ---------------------------------------------------------------------------

#[test]
fn a_ca_without_key_cert_sign_cannot_issue() {
    let keys = KeyPool::new();
    let mut spec = path_only(2);
    // digitalSignature only.
    spec.certs[1].key_usage_bits = Some(vec![0]);
    both(&spec, &keys, false, "intermediate without keyCertSign");
}

// ---------------------------------------------------------------------------
// Policies
// ---------------------------------------------------------------------------

/// Policy processing is checked against `pkix-path` alone: OpenSSL takes
/// no `user-initial-policy-set`, so `OracleName::honours_policy_inputs`
/// has it abstain on any chain stating one, and the harness would not
/// compare it. Asking it anyway would score it on a question it was never
/// put.
#[test]
fn an_initial_policy_set_the_chain_does_not_assert_is_refused() {
    let keys = KeyPool::new();

    let mut asserts_a = path_only(2);
    for cert in &mut asserts_a.certs {
        cert.policies = vec![POLICY_A];
    }
    asserts_a.policy_inputs = InitialPolicyInputs {
        policy_set: vec![POLICY_A],
        explicit_policy: true,
        ..InitialPolicyInputs::default()
    };
    let chain = build(&asserts_a, &keys).expect("build");
    assert!(
        pkix_path(&chain).is_pass(),
        "every certificate asserts policy A and A was demanded"
    );

    let mut wrong_policy = asserts_a.clone();
    wrong_policy.policy_inputs.policy_set = vec![POLICY_B];
    let chain = build(&wrong_policy, &keys).expect("build");
    let verdict = pkix_path(&chain);
    assert!(
        !verdict.is_pass(),
        "policy B was demanded and the chain asserts only A. Got {verdict}"
    );
}

/// RFC 5280 §6.1.4(a)/(b): a mapping rewrites the policy below it, and
/// `initial-policy-mapping-inhibit` turns that off.
#[test]
fn a_policy_mapping_is_applied_unless_inhibited() {
    let keys = KeyPool::new();
    let mut spec = path_only(2);
    spec.certs[0].policies = vec![POLICY_A];
    spec.certs[1].policies = vec![POLICY_A];
    spec.certs[1].policy_mappings = vec![(POLICY_A, POLICY_B)];
    spec.certs[2].policies = vec![POLICY_B];
    spec.policy_inputs = InitialPolicyInputs {
        policy_set: vec![POLICY_A],
        explicit_policy: true,
        ..InitialPolicyInputs::default()
    };
    let chain = build(&spec, &keys).expect("build");
    assert!(
        pkix_path(&chain).is_pass(),
        "A maps to B at the intermediate and the leaf asserts B, so A is satisfied"
    );

    spec.policy_inputs.policy_mapping_inhibit = true;
    let chain = build(&spec, &keys).expect("build");
    let verdict = pkix_path(&chain);
    assert!(
        !verdict.is_pass(),
        "with mapping inhibited the leaf's B no longer satisfies A. Got {verdict}"
    );
}

#[test]
fn require_explicit_policy_from_a_certificate_is_honoured() {
    let keys = KeyPool::new();
    // The root demands an explicit policy immediately; nothing below it
    // asserts one.
    let mut spec = path_only(2);
    spec.certs[1].policy_constraints = Some(PolicyConstraintsSpec {
        require_explicit_policy: Some(0),
        inhibit_policy_mapping: None,
    });
    let chain = build(&spec, &keys).expect("build");
    let verdict = pkix_path(&chain);
    assert!(
        !verdict.is_pass(),
        "requireExplicitPolicy 0 with no certificatePolicies below must fail. Got {verdict}"
    );
}

// ---------------------------------------------------------------------------
// Peer identity and purpose
// ---------------------------------------------------------------------------

/// Identity is checked against `pkix-path` alone for the same reason as
/// policy: `OracleName::honours_peer_identity` has OpenSSL abstain,
/// because nothing wires `-verify_hostname` up (PKIX-rnsv).
#[test]
fn a_peer_name_the_leaf_does_not_present_is_refused() {
    let keys = KeyPool::new();

    let matching = ChainSpec::conforming(2);
    let chain = build(&matching, &keys).expect("build");
    assert!(
        pkix_path(&chain).is_pass(),
        "the conforming leaf presents the name the spec asks for"
    );

    let mut wrong = ChainSpec::conforming(2);
    wrong.peer_names = vec!["wrong.example.com".to_owned()];
    let chain = build(&wrong, &keys).expect("build");
    assert!(
        !pkix_path(&chain).is_pass(),
        "a name absent from the leaf's SAN must be refused"
    );

    let mut no_san = ChainSpec::conforming(2);
    no_san.leaf_mut().dns_names.clear();
    let chain = build(&no_san, &keys).expect("build");
    assert!(
        !pkix_path(&chain).is_pass(),
        "a leaf with no SAN at all cannot present any name"
    );
}

#[test]
fn a_required_eku_the_leaf_does_not_assert_is_refused() {
    let keys = KeyPool::new();
    let mut spec = ChainSpec::conforming(2);
    spec.required_leaf_ekus = vec!["clientAuth".to_owned()];
    let chain = build(&spec, &keys).expect("build");
    assert!(
        !pkix_path(&chain).is_pass(),
        "the conforming leaf asserts serverAuth only, so clientAuth must be refused"
    );
}

// ---------------------------------------------------------------------------
// Cross-signing
// ---------------------------------------------------------------------------

/// A cross-signed alternative goes in the bundle rather than the chain,
/// which is where the corpus loaders put a bundle member that is not a
/// link. The chain still validates, and the extra certificate is carried
/// rather than dropped.
#[test]
fn a_cross_signed_alternative_lands_beside_the_chain() {
    let keys = KeyPool::new();
    let mut spec = path_only(2);
    spec.cross_signed = vec![CrossSignSpec {
        cert: CertSpec {
            serial: 42,
            ..CertSpec::ca("ca1", 1)
        },
        issuer: 0,
    }];
    let chain = build(&spec, &keys).expect("build");
    assert_eq!(chain.certs_der.len(), 3, "the chain itself is unchanged");
    assert_eq!(
        chain.aux_certs_der.len(),
        1,
        "the cross-signed certificate is carried as an aux certificate"
    );
    both(&spec, &keys, true, "chain with a cross-signed alternative");
}

// ---------------------------------------------------------------------------
// Spec errors
// ---------------------------------------------------------------------------

#[test]
fn spec_errors_are_reported_rather_than_panicking() {
    let keys = KeyPool::new();

    let mut empty = ChainSpec::conforming(1);
    empty.certs.clear();
    assert!(
        build(&empty, &keys).is_err(),
        "an empty chain is a spec error"
    );

    let mut bad_issuer = ChainSpec::conforming(1);
    bad_issuer.cross_signed = vec![CrossSignSpec {
        cert: CertSpec::ca("orphan", 1),
        issuer: 99,
    }];
    assert!(
        build(&bad_issuer, &keys).is_err(),
        "a cross-sign naming a nonexistent issuer is a spec error"
    );
}

/// A `cn` carrying RFC 4514 metacharacters must be escaped into the DN
/// rather than changing its structure. A strategy will produce one
/// eventually, and a `cn` of `"x,O=evil"` silently becoming two RDNs
/// would make the generated chain not the chain the spec described.
#[test]
fn a_cn_with_rfc4514_metacharacters_stays_one_attribute() {
    let keys = KeyPool::new();
    let mut spec = path_only(1);
    spec.leaf_mut().cn = "leaf,O=somewhere else".to_owned();
    let chain = build(&spec, &keys).expect("a cn with metacharacters must still build");
    let leaf = x509_cert::Certificate::from_der(&chain.certs_der[0]).expect("parse");
    // `Name`'s inner Vec is private in x509-cert 0.3, so count the RDNs
    // through the RFC 4514 rendering, where each is separated by a comma
    // and a comma inside an attribute value comes back escaped.
    let rendered = leaf.tbs_certificate().subject().to_string();
    let unescaped_commas = rendered
        .char_indices()
        .filter(|&(i, c)| c == ',' && (i == 0 || !rendered[..i].ends_with('\\')))
        .count();
    assert_eq!(
        unescaped_commas, 1,
        "the subject must be CN=... plus O=..., not split by the cn's comma: {rendered}"
    );
}
