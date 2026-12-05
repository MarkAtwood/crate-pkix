//! A self-issued certificate of the real issuer must not suppress the AIA fetch.
//!
//! Reported by Carl Wallace, author of the `certval` library, against an
//! Entrust/FPKI chain: `certval` found a path where `pkix-path` found
//! none, and only when an HTTP AIA fetch had to supply an intermediate.
//! The same certificates fed from a folder built fine. PKIX-aeog.
//!
//! # The shape
//!
//! The end-entity certificate's own `caIssuers` bundle,
//! `CertsIssuedToNFIMediumSSPCA.p7c`, delivers four certificates: two
//! copies of CA3, and two self-issued certificates bearing CA2's
//! subject name. One of those two carries **CA2's actual public key** —
//! CA2 having issued a certificate to itself, which RFC 5280 §3.2 calls
//! self-issued and which is not the same thing as self-signed.
//!
//! That certificate passes every test `orphans_on_paths` applies: the
//! name matches, it is a CA, and its key really does verify CA3's
//! signature, because it is the same key. So CA3 stopped looking like an
//! orphan, the fetch that would have retrieved the CA2 that leads
//! somewhere never happened, and the build failed having asked the
//! network for nothing.
//!
//! # Why the obvious fix would have been wrong
//!
//! Refusing to let any self-issued certificate stand in as the issuer
//! fixes this and breaks key rollover. `DECOY1` here is *also*
//! self-issued and carries a different key, with a self-signature that
//! does not verify — a link certificate, X-under-the-new-key issued by
//! X-under-the-old-key. Those are legitimate path members, and this
//! workspace vendors a store built on them
//! (`third_party/trust-stores/de-csca`). The same Entrust bundle happens
//! to carry one of each, which is what makes it a good fixture.
//!
//! So the test is reachability: an issuer only counts if an anchor can be
//! reached from it.
//!
//! # Fixtures
//!
//! `TA`, `CA1`, `CA2`, `CA3` are from the zip Carl supplied (sha256
//! 33c6f756f6b31095150f78cd9d314b5cc507447d6fc45ebfe151e1a3586ff85c,
//! verified against his mail). `DECOY1` and `DECOY2` were extracted from
//! the live bundle, committed here because he noted /data/tmp is not
//! permanent. The end-entity certificate is deliberately absent: it
//! belongs to a real person and he could not share it, so the test
//! reconstructs the round-two state his EE produces, which needs only
//! these.
//!
//! No network. The reproduction that found this did fetch the live
//! bundles; this test seeds the pool instead and asserts on what the
//! builder ASKS FOR, which is where the defect was.

use std::cell::RefCell;

use pkix_aia::{AiaFetcher, Error as AiaError};
use pkix_chain::{DefaultVerifier, NoRevocation, verify_chain};
use pkix_path::{TrustAnchor, ValidationPolicy};
use x509_cert::Certificate;
use x509_cert::der::Decode as _;

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/aia-self-issued-decoy"
);

/// Inside the fixtures' validity: CA3 expires 2030, DECOY1 2027.
const NOW_UNIX: u64 = 1_764_460_800; // 2025-11-30

fn load(name: &str) -> Certificate {
    let path = format!("{DIR}/{name}");
    let der = std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    Certificate::from_der(&der).unwrap_or_else(|e| panic!("parse {path}: {e}"))
}

/// Records what the builder asks for and answers nothing useful.
///
/// The assertion is on the REQUESTS, not on a built path: whether the
/// fetch happens at all is the defect. Answering nothing keeps the test
/// offline.
struct Recorder {
    asked: RefCell<Vec<String>>,
}

impl AiaFetcher for Recorder {
    fn fetch(&self, uri: &str) -> Result<Vec<u8>, AiaError> {
        self.asked.borrow_mut().push(uri.to_owned());
        Err(AiaError::FetchingDisabled)
    }
}

/// CA3's `caIssuers` URI is requested even though a self-issued
/// certificate holding CA2's key is sitting in the pool.
#[test]
fn a_self_issued_certificate_of_the_issuer_does_not_suppress_the_fetch() {
    let anchors = [TrustAnchor::from_cert(load("TA.der")).expect("TA is a usable anchor")];
    let policy = ValidationPolicy::new(NOW_UNIX);
    let fetcher = Recorder {
        asked: RefCell::new(Vec::new()),
    };

    // The round-two state the EE produces: CA3, plus the two self-issued
    // certificates its bundle delivers alongside it.
    let chain = [load("CA3.der"), load("DECOY1.der"), load("DECOY2.der")];
    let _ = verify_chain(
        &chain,
        &anchors,
        &policy,
        &DefaultVerifier,
        &NoRevocation,
        &fetcher,
    );

    let asked = fetcher.asked.borrow();
    assert!(
        !asked.is_empty(),
        "CA3's issuer is absent, so its caIssuers URI must be requested; \
         a self-issued certificate carrying CA2's key is not a path to an anchor"
    );
    assert!(
        asked
            .iter()
            .any(|u| u.contains("CertsIssuedToNFIRootCA.p7c")),
        "the URI asked for should be CA3's own caIssuers, got {asked:?}"
    );
}

/// Without the decoys the same chain asks for the same URI, so the
/// assertion above is about the decoys and not about the chain.
#[test]
fn the_same_chain_without_the_decoys_asks_for_the_same_uri() {
    let anchors = [TrustAnchor::from_cert(load("TA.der")).expect("TA is a usable anchor")];
    let policy = ValidationPolicy::new(NOW_UNIX);
    let fetcher = Recorder {
        asked: RefCell::new(Vec::new()),
    };

    let chain = [load("CA3.der")];
    let _ = verify_chain(
        &chain,
        &anchors,
        &policy,
        &DefaultVerifier,
        &NoRevocation,
        &fetcher,
    );

    assert!(
        fetcher
            .asked
            .borrow()
            .iter()
            .any(|u| u.contains("CertsIssuedToNFIRootCA.p7c")),
        "the undecoyed case must ask too, got {:?}",
        fetcher.asked.borrow()
    );
}

/// The fixtures are what this test claims they are.
///
/// Pins the property the whole case rests on — that one decoy holds the
/// real issuer's key and the other does not — so a fixture swap cannot
/// quietly turn this into a test of nothing.
#[test]
fn one_decoy_carries_the_real_issuers_key_and_the_other_does_not() {
    let ca2 = load("CA2.der");
    let d1 = load("DECOY1.der");
    let d2 = load("DECOY2.der");

    let spki = |c: &Certificate| {
        c.tbs_certificate()
            .subject_public_key_info()
            .subject_public_key
            .raw_bytes()
            .to_vec()
    };

    assert_eq!(
        spki(&d2),
        spki(&ca2),
        "DECOY2 must carry CA2's key: that is what let it pass the signature \
         check and suppress the fetch"
    );
    assert_ne!(
        spki(&d1),
        spki(&ca2),
        "DECOY1 must NOT carry CA2's key: it is the rollover-shaped one, and \
         the fix must not depend on excluding self-issued certificates"
    );

    for (name, c) in [("DECOY1", &d1), ("DECOY2", &d2)] {
        assert_eq!(
            c.tbs_certificate().subject(),
            c.tbs_certificate().issuer(),
            "{name} must be self-issued (RFC 5280 §3.2), or it is not this fixture"
        );
    }
}
