//! Generate signed certificate chains from a declarative spec
//! (PKIX-mg8u).
//!
//! The fixed corpora this harness runs -- PKITS and x509-limbo -- are
//! finite and now largely agreed on, so their marginal yield is near
//! zero: running them again finds what it found last time. A generator
//! has an unbounded supply of inputs and produces topologies no corpus
//! author sat down and thought of.
//!
//! # What this is not
//!
//! It is not a source of truth. Every generated chain has three or more
//! oracle verdicts and no expected result, so the only signal is
//! disagreement. Agreement is not correctness -- all the oracles can be
//! wrong together, and on x509-limbo's `BetterTLS` `nameconstraints` family
//! two of them are. So a run records disagreements for classification and
//! never treats agreement as a pass. `PKIX-hbzo.3` makes the same point
//! from the other side: the corpus gates pin disagreement as expected and
//! therefore cannot notice being wrong about it.
//!
//! The first run demonstrated both halves at once. The defect it found --
//! an empty `permittedSubtrees` read as no constraint -- showed up as
//! AGREEMENT: `pkix-path` and OpenSSL both accepted the chain, and
//! `webpki` accepts it still. And x509-limbo already had the chain, with
//! the old verdict recorded in `baseline-limbo.json` as a ground-truth
//! disagreement that the ledger justified as deliberate scope. So the
//! corpus held the evidence and the rationale explained it away. What a
//! generated chain adds is a copy of the question with no rationale
//! attached to it.
//!
//! # The second use
//!
//! Every generated chain needs signatures that verify, so the generator
//! signs as it builds -- which makes it a fixture factory as well. Tests
//! across this workspace have needed a certificate no corpus hands you
//! as a fixture (an OID-valued `commonName`, a duplicated extension, a
//! non-conforming `GeneralSubtree`) and each was hand-rolled DER.
//! [`spec::CertSpec`] can say all three.
//!
//! # Shape
//!
//! [`spec`] holds the description, [`keys`] the deterministic key
//! material, and [`build`] turns one into a [`Chain`] the existing
//! oracles take unchanged. The module is `builder` and the function is
//! `build`: naming both `build` made every doc link to either of them
//! ambiguous, which the doc gate refuses.
//!
//! [`strategy`] is the unbounded-supply half: proptest strategies that
//! produce a [`spec::ChainSpec`] as a conforming chain plus named
//! departures from it, so a disagreement shrinks to the one departure
//! that caused it. It also carries the only ground truth a generated
//! chain can have -- what RFC 5280 says a *stated* departure does --
//! which is the one check that survives every oracle being wrong
//! together.
//!
//! ```no_run
//! use pkix_difftest::chaingen::{build, keys::KeyPool, spec::ChainSpec};
//!
//! let keys = KeyPool::new();
//! let chain = build(&ChainSpec::conforming(2), &keys)?;
//! let verdict = pkix_difftest::oracles::pkix_path::verify(&chain)?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! [`Chain`]: crate::Chain

pub mod builder;
pub mod keys;
pub mod spec;
pub mod strategy;

pub use builder::{GenError, build};
