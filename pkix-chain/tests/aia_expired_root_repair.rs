//! The repair an expired anchor could have, and what it would cost.
//!
//! `is_aia_recoverable` admits `NoTrustedPath` but not
//! `TrustAnchorRejected`. PKIX-2mof.3 tried admitting the latter, on the
//! reasoning already written for the former: the matching anchor is
//! unusable at this time, but a parent fetched for the topmost
//! certificate may chain to a *different* anchor in the set that is
//! usable. That is what a CA's cross-signed replacement for an expiring
//! root looks like, and it is ordinary rather than exotic.
//!
//! The change was reverted, and the reason was not that the reasoning
//! was wrong. It was that the repair could not be demonstrated: the only
//! fixture to hand, `intermediate.der`, carries no `id-ad-caIssuers`
//! URI, so there was nothing above the intermediate to fetch and zero
//! fetches was the correct outcome. The change cost the directness of
//! every expired-root diagnosis — wrapping it in
//! `PathBuild(NoValidPath { last_error })`, below where a caller looks —
//! and bought nothing measurable.
//!
//! PKIX-2mof.7 is the prerequisite: build the fixture set and show the
//! repair working before revisiting the decision. This file is that
//! measurement, and it deliberately does **not** change the decision.
//!
//! What it establishes:
//!
//! 1. The current behaviour is intact — an unusable anchor surfaces
//!    directly, with no fetch, even when the topmost certificate *does*
//!    carry a `caIssuers` URI. The old test could not distinguish "we
//!    decided not to fetch" from "there was nothing to fetch".
//! 2. The repair is real and is exactly one fetch away: supply the
//!    cross-certificate in the pool instead of behind the URI, and the
//!    chain validates against the live root.
//!
//! So the cost side of the trade is now measured against something, and
//! whoever revisits PKIX-2mof.3 can change `is_aia_recoverable` and
//! watch assertion 1 flip while assertion 2 stays put.
//!
//! Fixtures and their rationale: `fixtures/aia-expired-root-repair/gen.py`.

use std::collections::HashMap;
use std::sync::Mutex;

use pkix_aia::{AiaFetcher, Error as AiaError};
use pkix_chain::{DefaultVerifier, NoRevocation, Verifier};
use pkix_path::{TrustAnchor, ValidationPolicy};
use x509_cert::Certificate;
use x509_cert::der::Decode as _;

const DIR: &str = "fixtures/aia-expired-root-repair";

const OLD_ROOT: &[u8] = include_bytes!("fixtures/aia-expired-root-repair/old-root.der");
const NEW_ROOT: &[u8] = include_bytes!("fixtures/aia-expired-root-repair/new-root.der");
const INT: &[u8] = include_bytes!("fixtures/aia-expired-root-repair/int.der");
const INT_CROSS: &[u8] = include_bytes!("fixtures/aia-expired-root-repair/int-cross.der");
const LEAF: &[u8] = include_bytes!("fixtures/aia-expired-root-repair/leaf.der");

/// The URI `int.der` carries. Not resolvable; the fetcher maps it.
const CROSS_URI: &str = "http://aia.invalid/aia-repair/int-cross.cer";

/// 2026-06-01, after `old-root`'s 2024-01-01 expiry and inside every
/// other fixture's window.
const NOW: u64 = 1_780_272_000;

fn load(der: &[u8]) -> Certificate {
    Certificate::from_der(der).expect("fixture is valid DER")
}

/// Records what was asked for, so "did not fetch" is distinguishable
/// from "fetched and got nothing".
#[derive(Debug, Default)]
struct RecordingFetcher {
    responses: HashMap<String, Vec<u8>>,
    asked: Mutex<Vec<String>>,
}

impl RecordingFetcher {
    fn new<I: IntoIterator<Item = (String, Vec<u8>)>>(responses: I) -> Self {
        Self {
            responses: responses.into_iter().collect(),
            asked: Mutex::new(Vec::new()),
        }
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().expect("not poisoned").clone()
    }
}

impl AiaFetcher for RecordingFetcher {
    fn fetch(&self, uri: &str) -> Result<Vec<u8>, AiaError> {
        self.asked
            .lock()
            .expect("not poisoned")
            .push(uri.to_owned());
        self.responses
            .get(uri)
            .cloned()
            .ok_or(AiaError::HttpStatus(404))
    }
}

/// The fixture set is what the old test could not have: the topmost
/// certificate carries a `caIssuers` URI, and the URI resolves to a
/// cross-certificate under a *second* anchor with a different DN.
///
/// Asserted here so the two tests below cannot pass for the wrong
/// reason. If `int.der` lost its AIA extension, "no fetch happened"
/// would become uninformative again, which is precisely the state
/// PKIX-2mof.7 exists to leave behind.
#[test]
fn the_fixture_set_has_the_shape_the_measurement_needs() {
    let int = load(INT);
    let cross = load(INT_CROSS);
    let old_root = load(OLD_ROOT);
    let new_root = load(NEW_ROOT);

    assert_ne!(
        old_root.tbs_certificate().subject(),
        new_root.tbs_certificate().subject(),
        "the two roots must differ by DN, or the builder reaches the second \
         by name and the fetch repairs nothing"
    );
    assert_eq!(
        int.tbs_certificate().subject(),
        cross.tbs_certificate().subject(),
        "the cross-certificate must be the same intermediate"
    );
    assert_eq!(
        int.tbs_certificate().subject_public_key_info(),
        cross.tbs_certificate().subject_public_key_info(),
        "and carry the same key, or the leaf's signature would not verify \
         under it"
    );

    // The AIA URI is present. Read from the DER rather than trusted.
    let der = std::fs::read(format!("tests/{DIR}/int.der")).expect("fixture readable");
    assert!(
        String::from_utf8_lossy(&der).contains("aia.invalid"),
        "int.der must carry the caIssuers URI the measurement turns on"
    );
}

/// CURRENT BEHAVIOUR, now measured against a fixture that could have
/// been repaired.
///
/// The anchor set holds only the expired root. `int.der` carries a
/// `caIssuers` URI and the fetcher would answer it. No fetch is
/// attempted, because `is_aia_recoverable` does not admit
/// `TrustAnchorRejected`, and the error reaches the caller unwrapped.
///
/// This is the assertion that flips if PKIX-2mof.3 is revisited. The old
/// test asserted the same outcome but could not attribute it: with no
/// URI in the fixture, "no fetch" was forced either way.
#[test]
fn an_expired_anchor_surfaces_directly_even_when_a_repair_is_fetchable() {
    let chain = [load(LEAF), load(INT)];
    let anchors = [TrustAnchor::from_cert(load(OLD_ROOT)).expect("a usable anchor shape")];
    let policy = ValidationPolicy::new(NOW);
    let fetcher = RecordingFetcher::new([(CROSS_URI.to_owned(), INT_CROSS.to_vec())]);

    let verifier = Verifier::new(&anchors, &DefaultVerifier, &NoRevocation, &policy, &fetcher);
    let err = verifier
        .verify_one(&chain)
        .expect_err("the only anchor expired in 2024 and the clock is 2026");

    assert!(
        matches!(
            err,
            pkix_chain::Error::Path(pkix_path::Error::TrustAnchorRejected {
                defect: pkix_path::AnchorDefect::Expired
            })
        ),
        "an expired anchor must reach the caller unwrapped, not buried in \
         PathBuild(NoValidPath {{ .. }}); got {err:?}"
    );
    assert!(
        fetcher.asked().is_empty(),
        "and must spend no fetches, even though {CROSS_URI} would have \
         answered; got {:?}",
        fetcher.asked()
    );
}

/// THE REPAIR IS REAL, and this is what the earlier attempt could not
/// show.
///
/// Same clock, same expired root in the anchor set — plus the live root,
/// under a different DN, which is the case that makes a fetch worth
/// anything. With the cross-certificate supplied in the pool rather than
/// behind the URI, the chain validates.
///
/// So the repair is exactly one fetch away. Whoever revisits
/// PKIX-2mof.3 is trading the directness of the diagnosis above for
/// this, and now has both numbers.
#[test]
fn the_cross_certificate_repairs_the_chain_when_it_is_in_the_pool() {
    let chain = [load(LEAF), load(INT_CROSS)];
    let anchors = [
        TrustAnchor::from_cert(load(OLD_ROOT)).expect("a usable anchor shape"),
        TrustAnchor::from_cert(load(NEW_ROOT)).expect("a usable anchor shape"),
    ];
    let policy = ValidationPolicy::new(NOW);
    let fetcher = RecordingFetcher::new([]);

    let verifier = Verifier::new(&anchors, &DefaultVerifier, &NoRevocation, &policy, &fetcher);
    let validated = verifier
        .verify_one(&chain)
        .expect("the cross-certificate chains to the live root");

    assert_eq!(
        validated.anchor_index, 1,
        "it must validate against the SECOND anchor -- the live one -- or \
         the fixture is not testing what it claims"
    );
    assert!(
        fetcher.asked().is_empty(),
        "nothing to fetch: the repair was supplied in the pool"
    );
}

/// And the same chain does *not* validate against the expired root
/// alone, so the success above is attributable to the live anchor rather
/// than to anything else about the cross-certificate.
#[test]
fn the_cross_certificate_alone_does_not_rescue_an_expired_anchor_set() {
    let chain = [load(LEAF), load(INT_CROSS)];
    let anchors = [TrustAnchor::from_cert(load(OLD_ROOT)).expect("a usable anchor shape")];
    let policy = ValidationPolicy::new(NOW);
    let fetcher = RecordingFetcher::new([]);

    let verifier = Verifier::new(&anchors, &DefaultVerifier, &NoRevocation, &policy, &fetcher);
    assert!(
        verifier.verify_one(&chain).is_err(),
        "int-cross is issued by the live root, which is not in this anchor set"
    );
}
