//! A safe surface over the Windows `CryptoAPI` certificate chain engine.
//!
//! Exactly enough of `crypt32` to ask one question: given a leaf, some
//! intermediates and a set of trust anchors, what does Windows think of
//! the chain at a stated instant? That is what a differential oracle
//! wants, and it is all this crate does.
//!
//! # Why this is a crate rather than a module
//!
//! Thirty-five crates in this workspace carry
//! `#![forbid(unsafe_code)]`, and `forbid` cannot be relaxed by a
//! module-level `allow`. The pattern that posture rests on is that
//! unsafe lives in third-party crates -- `schannel`,
//! `security-framework` -- while ours forbid it. A `CryptoAPI` chain
//! engine is irreducibly unsafe FFI and no safe wrapper exists;
//! `schannel` does stores and TLS, not chain building. So the unsafe
//! goes in a crate whose whole job is unsafe, and every other crate
//! keeps the stronger claim.
//!
//! # What it deliberately does not do
//!
//! **No revocation.** No `CERT_CHAIN_REVOCATION_CHECK_*` flag is
//! passed, so the engine performs no network retrieval. Nothing else in
//! the harness this serves has network access, and an oracle that did
//! would not be comparable with the rest.
//!
//! **No policy or usage inputs.** `CERT_CHAIN_PARA` can carry a
//! `RequestedUsage` and a `RequestedIssuancePolicy`; neither is set.
//! Deciding what a coarse usage match means as a vote on an RFC 5280
//! §6.1.1 input is a separate question from running the engine, and
//! answering it here would make the oracle vote on questions it was
//! never asked.
//!
//! **No machine trust.** The engine is built with `hExclusiveRoot`, so
//! the only roots it trusts are the ones handed to it. Without that it
//! would answer about whatever the host happens to trust, which is a
//! different question from the one a corpus asks -- and the numbers
//! would still look like results.

#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(clippy::pedantic)]

#[cfg(windows)]
mod windows_impl;

#[cfg(windows)]
pub use windows_impl::{
    ChainOutcome, ChainProbe, ChainReport, RevocationProbe, describe_revocation_error,
    probe_revocation, probe_revocation_as_chain, verify_chain,
};

/// On a non-Windows target this crate is empty.
///
/// It stays a workspace member rather than a conditional one so the
/// per-package build gate has something to build, and so a Linux
/// developer reading the tree sees why the Windows oracle exists.
#[cfg(not(windows))]
pub const NOT_WINDOWS: () = ();
