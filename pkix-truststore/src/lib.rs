#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![warn(missing_docs, rust_2018_idioms)]

//! PEM/DER trust anchor loading for [`pkix-path`](https://docs.rs/pkix-path).
//!
//! This crate is the canonical place to turn bytes-on-disk (or bytes from any
//! adapter) into [`TrustAnchor`] values that [`pkix_path::validate_path`] will
//! accept. It is intentionally a small Tier 1 building block: bytes-in,
//! anchors-out.
//!
//! # Project stance: no baked-in trust data, no baked-in trust source
//!
//! `pkix-truststore` deliberately ships **no compiled-in CA certificates** and
//! **no built-in knowledge of any platform trust store**. Trust data is
//! deployment configuration, not library content. The set of trust anchors a
//! validator uses is the most security-critical decision a deployment makes,
//! and bundling a snapshot of the Mozilla CA list (or any other vendor's list)
//! into a library version pins that decision to the library's release cadence.
//! That is the wrong coupling.
//!
//! Instead, this crate exposes loaders that accept caller-supplied bytes or
//! paths, plus a generic [`from_der_iter`] entry point that adapter crates
//! (system stores, HSMs, cloud KMS) can feed.
//!
//! # API
//!
//! ```no_run
//! use pkix_truststore::{from_pem_file, LoadedAnchors, TrustAnchor};
//!
//! let loaded: LoadedAnchors = from_pem_file("/etc/ssl/certs/ca-certificates.crt")?;
//! // A real bundle holds roots that cannot be trust anchors: at the time
//! // of writing, three of Debian's 147 state a `BasicConstraints` that
//! // is not marked critical. Each is named here rather than taking the
//! // whole load down with it, so a caller that cares can say which.
//! for refusal in &loaded.rejected {
//!     eprintln!("certificate {} is not a usable anchor: {}", refusal.index, refusal.source);
//! }
//! let anchors: Vec<TrustAnchor> = loaded.into_anchors();
//! eprintln!("{} trust anchors loaded", anchors.len());
//! # Ok::<(), pkix_truststore::Error>(())
//! ```
//!
//! All loaders return `Result<_, Error>`. PEM bundles are expected to contain
//! one or more concatenated `-----BEGIN CERTIFICATE-----` blocks; comments
//! between blocks (the OpenSSL "Subject / Issuer / Serial" form used by Debian
//! `ca-certificates.crt`) are tolerated. A leading UTF-8 BOM is stripped.
//!
//! # Source coverage
//!
//! Tier 1 (this crate) covers raw PEM/DER from memory or files. Other sources
//! are provided by opt-in adapter crates that produce DER bytes and feed them
//! to [`from_der_iter`]:
//!
//! - `pkix-truststore-system` — OS-native trust stores: PEM bundles and
//!   certificate directories on any target, plus macOS Keychain and
//!   Windows CryptoAPI on those targets (`PKIX-8h87`).
//! - `pkix-truststore-pkcs11` — HSMs, smart cards, TPM 2.0 via PKCS#11.
//!   Still a stub; substantive content lands via `PKIX-p8vz`.
//!
//! Plausible future adapters (file when concrete demand): cloud KMS
//! (AWS / Azure / GCP), Vault PKI, NSS, EST, SCEP, CMP.
//!
//! # Stability
//!
//! [`Error`] is `#[non_exhaustive]`. New error variants may be added in minor
//! releases; do not match it exhaustively.
//!
//! # Contract guarantees
//!
//! - **Iteration order is preserved.** Both vectors of the
//!   [`LoadedAnchors`] returned by [`from_pem`], `from_pem_file`,
//!   `from_pem_file_with_cap`, [`from_der_iter`], and any future bulk
//!   loader are in the same order as the input (PEM block order for
//!   `from_pem`, iterator order for `from_der_iter`). A
//!   [`RejectedAnchor`] also carries the input index it came from, so a
//!   refusal can be traced to a block even after the order is lost.
//! - **Duplicates are preserved, not deduplicated.** If the input contains
//!   the same certificate N times, the output contains N [`TrustAnchor`]
//!   values. Bundles in the wild sometimes ship a root multiple times
//!   (e.g., distros that pull the same CA from two upstream packages).
//!   A caller who wants them collapsed calls
//!   [`LoadedAnchors::collapse_equal_anchors`], which keeps the first of
//!   each set of wholly equal anchors and reports how many it removed.
//!
//!   Use that rather than a key of your own. This documentation used to
//!   recommend `(subject, subject_public_key_info)` as "the canonical
//!   approach", and that key is wrong: it collapses anchors differing in
//!   `name_constraints` or `extended_key_usage`, which are two of the
//!   things that decide what validates. Whole-anchor equality is safe
//!   for the opposite reason -- every field a `TrustAnchor` carries is
//!   covered by its derived `PartialEq`, and path validation reads
//!   nothing else from one.
//! - **No signature verification.** These loaders extract
//!   `(subject, subject_public_key_info, NameConstraints)` from each
//!   certificate and do **not** verify any signature on the certificate
//!   itself — not the self-signature on a root, not the signature from
//!   an offline parent. Trust in the loaded anchors derives entirely from
//!   trust in the input bytes. This is RFC-conformant (RFC 5280 §6.1
//!   models trust anchors as `(name, key, optional constraints)` tuples)
//!   but means deployment authors must ensure trust-anchor files are
//!   sourced from a trusted channel (signed distro packages, internal
//!   CMDB, etc.).
//! - **Send + Sync.** [`Error`], [`IoFailure`], and the re-exported
//!   [`TrustAnchor`] / [`DerError`] all implement `Send + Sync`. Compile-
//!   time assertions in this crate and in `pkix-path` pin the guarantee
//!   across future refactors. The natural use pattern (load anchors at
//!   startup, share `&[TrustAnchor]` across worker threads, surface
//!   `Error` from any thread) is supported.
//! - **No panics on valid Rust input.** All loader entry points return
//!   [`Result`] for every error category, and no panic mode is known in
//!   the dependency stack. There used to be one — an x509-cert 0.2.x
//!   subtract-with-overflow on PEM input that was empty after its
//!   internal whitespace strip (RustCrypto/formats#1965) — fixed
//!   upstream and gone since the workspace moved to x509-cert 0.3.
//!   Allocation failure can panic in `alloc::vec::Vec` and is not
//!   specially handled (consistent with std behaviour).
//!
//! # Features
//!
//! - **`fs`** (off by default) — the four path-taking constructors:
//!   `from_pem_file`, `from_der_file` and their `_with_cap` forms. With
//!   the feature off they do not exist and the crate contains no
//!   filesystem call at all.
//!
//!   Off by default because "we do not want pkix to depend on the OS or
//!   on the filesystem" is a standing constraint for this workspace,
//!   and this crate is the one place a caller could hand it a
//!   filesystem — every other entry point takes bytes. The gate turns
//!   that from a request not to call something into a property of the
//!   build, which `scripts/os-surface.py` can check.
//!
//!   The alternative to opting in is one line: read the file and call
//!   [`from_pem`] or [`from_der`] with the bytes. What the feature buys
//!   is `read_file_capped`'s care, which is not nothing — it rejects on
//!   `metadata().len()` for the fast path, then reads through
//!   `Read::take(cap + 1)` so a file that grows between the two cannot
//!   beat the cap, and so an unsized stream (`/dev/zero`, a FIFO, whose
//!   `metadata().len()` is 0) does not stream forever.
//!
//!   [`Error::Io`] and [`IoFailure`] are *not* behind this feature.
//!   They carry an `io::Error`, which is not inherently a filesystem
//!   thing, and gating a variant of a serde-derived public enum would
//!   make the wire form depend on the feature set: an [`Error`]
//!   serialized by an fs-enabled producer would fail to deserialize in
//!   an fs-disabled consumer, which is what the `serde` feature's
//!   cross-process use rules out. So a caller can still construct and
//!   match the variant in an fs-free build. (PKIX-raox)
//!
//! - **`serde`** (off by default) — adds `serde::Serialize` and
//!   `serde::Deserialize` derives to [`Error`], [`IoFailure`] and
//!   [`RejectedAnchor`], and propagates `pkix-path/serde` so the
//!   re-exported [`DerError`] **and [`TrustAnchor`]** gain the matching
//!   wire form. `TrustAnchor` is the one a caller is most likely to
//!   want and this list used to omit it.
//!
//!   What it does NOT cover, measured rather than assumed:
//!   [`LoadedAnchors`] and [`DeviantAnchor`] carry no derives, so the
//!   type this crate actually returns cannot be serialized even though
//!   `TrustAnchor` can. A caller caching a load therefore takes
//!   `loaded.anchors` — a `Vec<TrustAnchor>`, which does serialize —
//!   and keeps or discards `rejected` and `deviations` by hand.
//!
//!   That asymmetry is worth flagging rather than papering over:
//!   AGENTS.md non-negotiable #6 is about cache-friendly *result*
//!   types, and `LoadedAnchors` is the result type. Closing it looks
//!   additive — `RejectedAnchor` already derives, and `AnchorDefect`
//!   gains serde through `pkix-path` — but it commits a wire format for
//!   two more public types, which is a decision rather than an
//!   oversight to tidy. Useful for caching load failures across
//!   processes or persisting them for later replay (AGENTS.md
//!   non-negotiable #6, PKIX-2l0v.1). Round-trip notes: the [`DerError`]
//!   inner `der::Error` is dropped on deserialize (its `Display` message
//!   survives); [`IoFailure::kind`] round-trips via the `Debug` form of
//!   `io::ErrorKind` and falls back to `io::ErrorKind::Other` on
//!   variants the consumer does not know.
//!
//! # Limitations
//!
//! - **No compiled-in CA bundle.** See "Project stance" above. Callers
//!   needing the Mozilla CA list download it (e.g., from
//!   curl.se/docs/caextract.html) and load it with [`from_pem`], or
//!   with `from_pem_file` if the `fs` feature is on.
//! - **No platform integration in this crate.** OS-native trust stores
//!   and PKCS#11 tokens are the adapter crates' job — see "Source
//!   coverage" above. Both feed [`from_der_iter`], stay outside the 1.0
//!   release, and ship at their own 0.x cadence.
//! - **No constraint metadata beyond DER.** This crate loads certificates
//!   as [`TrustAnchor`] values and does not surface per-anchor policy
//!   constraints (Mozilla's "websites trust bit", root-program-specific
//!   EKU restrictions, etc.). Callers needing that machinery layer it on
//!   top via `pkix-path::ValidationPolicy` and per-anchor filtering.

#[cfg(feature = "fs")]
use std::fs;
use std::io;
#[cfg(feature = "fs")]
use std::io::Read as _;
#[cfg(feature = "fs")]
use std::path::Path;

use der::Decode;
use x509_cert::Certificate;

/// Default upper bound for [`from_pem_file`] and [`from_der_file`].
///
/// Real-world trust bundles top out at a few hundred KB (Debian
/// `ca-certificates.crt` is ~200 KB; the full Mozilla CA list is
/// ~250 KB; minimal Alpine and Fedora bundles are smaller still).
/// 64 MiB is a forgiving cap: it admits any plausible trust store
/// while bounding the memory and time the loader will spend on a
/// pathological input (`/dev/zero`, an accidentally-symlinked log
/// file, an attacker-influenced env-var path).
///
/// Use [`from_pem_file_with_cap`] or [`from_der_file_with_cap`] to
/// pass a different limit explicitly.
#[cfg(feature = "fs")]
pub const DEFAULT_FILE_SIZE_CAP: u64 = 64 * 1024 * 1024;

/// Open `path`, refuse files larger than `cap`, and read up to `cap`
/// bytes into a `Vec`.
///
/// Two-stage check: (1) `metadata().len()` short-circuits when the file
/// system already knows the size (fast rejection of multi-GB bundles);
/// (2) `Read::take(cap).read_to_end(...)` defends against TOCTOU on the
/// metadata (the file grows between metadata and read) and against
/// special files like `/dev/zero` (which report 0 bytes in metadata
/// but stream forever).
///
/// `cap + 1` is requested from `take` so the read fills exactly when
/// the file is at the limit and overshoots by one byte when it is
/// over — distinguishing "exactly cap bytes" (accepted) from "more
/// than cap bytes" (rejected).
#[cfg(feature = "fs")]
fn read_file_capped(path: &Path, cap: u64) -> Result<Vec<u8>> {
    // `io::ErrorKind::FileTooLarge` (stabilised 1.83) is the kind this
    // means, and the workspace MSRV is 1.88, so use it. It used to be
    // `InvalidData` with an explicit "exceeds N-byte cap" message,
    // because the MSRV was 1.73 when this was written -- and
    // `InvalidData` was always a slight lie: the data is not invalid,
    // there is too much of it. A caller can now branch on the kind
    // instead of matching on the message, which is what the message was
    // standing in for.
    let file = fs::File::open(path)?;
    // Fast-path rejection on metadata. `metadata().len()` is 0 for
    // unsized streams (FIFOs, /dev/zero) so do not treat 0 as a
    // pre-passing signal — fall through to the take-bounded read.
    if let Ok(meta) = file.metadata()
        && meta.len() > cap
    {
        return Err(io::Error::new(
            io::ErrorKind::FileTooLarge,
            format!(
                "trust-anchor file is {} bytes; exceeds {cap}-byte cap",
                meta.len(),
            ),
        )
        .into());
    }
    let mut bytes = Vec::new();
    let mut limited = file.take(cap.saturating_add(1));
    limited.read_to_end(&mut bytes)?;
    if bytes.len() as u64 > cap {
        return Err(io::Error::new(
            io::ErrorKind::FileTooLarge,
            format!("trust-anchor file exceeds {cap}-byte cap during read"),
        )
        .into());
    }
    Ok(bytes)
}

/// Re-exported so that a caller can read [`RejectedAnchor::source`]
/// without depending on `pkix-path` directly and keeping its version in
/// step: the field's type is `pkix_path::Error`, and matching on
/// [`AnchorDefect`] is the whole point of reporting a refusal.
///
/// [`RejectedAnchor::source`]: RejectedAnchor::source
pub use pkix_path::{AnchorDefect, DerError, Error as AnchorError, TrustAnchor};

/// Boundary representation of a [`std::io::Error`] suitable for
/// inclusion in cache-friendly result types.
///
/// `std::io::Error` is intentionally not `Clone + PartialEq + Eq +
/// Serialize + Deserialize`, which prevents it from appearing in
/// [`Error`] under AGENTS.md non-negotiable #6 (cache-friendly result
/// types). `IoFailure` is the principled boundary: it captures the
/// [`io::ErrorKind`] and a rendered message string, dropping the
/// `os_error` integer code (low-value for callers) but gaining
/// `Clone`, `Eq`, and `Serialize`.
///
/// # Stability
///
/// `IoFailure` is `#[non_exhaustive]`; future minor releases may
/// surface additional context (`std::io::ErrorKind` grows
/// non-breakingly in the standard library).
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct IoFailure {
    /// Kind of I/O error.
    ///
    /// `io::ErrorKind` is `Copy + Eq + Hash` but does not implement
    /// `serde::Serialize` / `Deserialize`: it is `#[non_exhaustive]`
    /// upstream and the standard library deliberately does not pick a
    /// wire form. This crate picks one — the variant name as a string,
    /// from a const table that drives serialization and
    /// deserialization alike, so the two directions cannot disagree.
    ///
    /// One cost remains, and it is version skew rather than anything
    /// about `Debug`. The standard library adds `ErrorKind` variants
    /// non-breakingly, so a producer on a newer Rust can name a kind
    /// this consumer's table does not hold, and that kind arrives as
    /// [`io::ErrorKind::Other`]. The `message` string is preserved in
    /// every case; only the typed `kind` is lossy, and only across
    /// skew.
    ///
    /// Use this field for human display and best-effort programmatic
    /// branching, not as a security-critical input.
    #[cfg_attr(
        feature = "serde",
        serde(
            serialize_with = "io_error_kind_serde::serialize",
            deserialize_with = "io_error_kind_serde::deserialize"
        )
    )]
    pub kind: io::ErrorKind,
    /// Rendered message string from the original [`io::Error`].
    pub message: String,
}

impl IoFailure {
    /// Construct an `IoFailure` from a real [`io::Error`]. The
    /// message is captured via `Display`; the OS error code (if any)
    /// is dropped.
    #[must_use]
    pub fn from_io(e: &io::Error) -> Self {
        Self {
            kind: e.kind(),
            message: e.to_string(),
        }
    }
}

impl core::fmt::Display for IoFailure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for IoFailure {}

#[cfg(feature = "serde")]
mod io_error_kind_serde {
    //! Wire form for [`io::ErrorKind`], which the standard library
    //! deliberately leaves without one: the type is `#[non_exhaustive]`
    //! upstream and no `Serialize`/`Deserialize` is offered.
    //!
    //! # One table, both directions
    //!
    //! [`KINDS`] is the single source of truth. `serialize` looks a kind
    //! up in it and `deserialize` looks a name up in it, so the two
    //! halves agree by construction and
    //! `every_table_entry_round_trips` proves it over every entry.
    //!
    //! That is the point of the table. The previous implementation wrote
    //! `format!("{kind:?}")` on the way out and matched a hand-written
    //! list of 20 names on the way back, which agreed only because
    //! `Debug` on `ErrorKind` happens to emit the variant name. Nothing
    //! guarantees that: had it ever changed, this crate would have
    //! emitted strings its own `deserialize` did not recognise and
    //! degraded every kind to `Other` within a single version of itself.
    //! The asymmetry was worse than the version skew the rustdoc warned
    //! about, because it needed no version skew to bite.

    use serde::{Deserialize as _, Deserializer, Serializer};
    use std::io;

    /// Every [`io::ErrorKind`] this crate names on the wire.
    ///
    /// Adding a stdlib variant here is a deliberate maintenance step on
    /// a stdlib bump, and the cost of not taking it is bounded: an
    /// absent kind travels as its `Debug` name (see `serialize`) and
    /// arrives as [`io::ErrorKind::Other`], with `IoFailure::message`
    /// intact either way.
    const KINDS: [(io::ErrorKind, &str); 20] = [
        (io::ErrorKind::NotFound, "NotFound"),
        (io::ErrorKind::PermissionDenied, "PermissionDenied"),
        (io::ErrorKind::ConnectionRefused, "ConnectionRefused"),
        (io::ErrorKind::ConnectionReset, "ConnectionReset"),
        (io::ErrorKind::ConnectionAborted, "ConnectionAborted"),
        (io::ErrorKind::NotConnected, "NotConnected"),
        (io::ErrorKind::AddrInUse, "AddrInUse"),
        (io::ErrorKind::AddrNotAvailable, "AddrNotAvailable"),
        (io::ErrorKind::BrokenPipe, "BrokenPipe"),
        (io::ErrorKind::AlreadyExists, "AlreadyExists"),
        (io::ErrorKind::WouldBlock, "WouldBlock"),
        (io::ErrorKind::InvalidInput, "InvalidInput"),
        (io::ErrorKind::InvalidData, "InvalidData"),
        (io::ErrorKind::FileTooLarge, "FileTooLarge"),
        (io::ErrorKind::TimedOut, "TimedOut"),
        (io::ErrorKind::WriteZero, "WriteZero"),
        (io::ErrorKind::Interrupted, "Interrupted"),
        (io::ErrorKind::Unsupported, "Unsupported"),
        (io::ErrorKind::UnexpectedEof, "UnexpectedEof"),
        (io::ErrorKind::OutOfMemory, "OutOfMemory"),
    ];

    pub fn serialize<S: Serializer>(kind: &io::ErrorKind, s: S) -> Result<S::Ok, S::Error> {
        match KINDS.iter().find(|(k, _)| k == kind) {
            Some((_, name)) => s.serialize_str(name),
            // A kind this crate does not name: a stdlib variant added
            // since `KINDS` was last reviewed. Its `Debug` name goes out
            // so that a consumer whose table does have the entry can
            // still recover the typed form. This is the one place
            // `Debug` is still load-bearing, and it cannot regress
            // anything: this crate's own `deserialize` does not
            // recognise the string whatever `Debug` emits.
            None => s.serialize_str(&format!("{kind:?}")),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<io::ErrorKind, D::Error> {
        let s = String::deserialize(d)?;
        Ok(KINDS
            .iter()
            .find(|(_, name)| *name == s.as_str())
            .map_or(io::ErrorKind::Other, |(k, _)| *k))
    }

    #[cfg(test)]
    mod tests {
        use super::KINDS;
        use std::io;

        /// The test that makes the two halves agree by construction
        /// rather than by comment: every entry survives
        /// `serialize` -> `deserialize` as itself.
        #[test]
        fn every_table_entry_round_trips() {
            for (kind, name) in KINDS {
                let failure = crate::IoFailure {
                    kind,
                    message: String::from("m"),
                };
                let json = serde_json::to_string(&failure).expect("serialize");
                assert!(
                    json.contains(&format!("\"{name}\"")),
                    "{kind:?} did not serialize as {name}: {json}"
                );
                let back: crate::IoFailure = serde_json::from_str(&json).expect("deserialize");
                assert_eq!(back.kind, kind, "{name} did not round-trip");
                assert_eq!(back.message, "m");
            }
        }

        /// A duplicate name would make one entry unreachable through
        /// `deserialize`, and a duplicate kind would make one
        /// unreachable through `serialize`. Neither is visible by
        /// reading the table.
        #[test]
        fn the_table_has_no_duplicate_kinds_or_names() {
            for (i, (kind, name)) in KINDS.iter().enumerate() {
                for (other_kind, other_name) in &KINDS[i + 1..] {
                    assert_ne!(
                        kind, other_kind,
                        "{name} and {other_name} are the same kind"
                    );
                    assert_ne!(name, other_name, "{name} appears twice");
                }
            }
        }

        /// An unknown name is `Other`, and the accompanying message
        /// survives -- the documented cost of version skew, pinned so
        /// that a change to it is deliberate.
        #[test]
        fn an_unnamed_kind_arrives_as_other_with_its_message() {
            let json = r#"{"kind":"FilesystemQuotaExceeded","message":"disk quota exceeded"}"#;
            let back: crate::IoFailure = serde_json::from_str(json).expect("deserialize");
            assert_eq!(back.kind, io::ErrorKind::Other);
            assert_eq!(back.message, "disk quota exceeded");
        }
    }
}

/// Errors returned by trust anchor loading.
///
/// `#[non_exhaustive]`: new variants may be added in minor releases.
///
/// # Cache-friendliness (AGENTS.md non-negotiable #6)
///
/// All variants are `Clone + PartialEq + Eq + Send + Sync`. The
/// `Pem`/`Der` variants carry an opaque [`DerError`] newtype (rather
/// than the upstream `der::Error`) so a future major-version bump in
/// the `der` crate cannot cascade into a semver break here. The `Io`
/// variant carries an [`IoFailure`] (rather than [`io::Error`]) so the
/// type can derive `Clone + Eq`; this drops the OS error code but
/// preserves [`io::ErrorKind`] and the rendered message.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum Error {
    /// Filesystem I/O failed while reading a trust anchor file.
    Io(IoFailure),
    /// PEM decoding failed. The wrapped [`DerError`] preserves the
    /// underlying `der::pem` failure (missing end boundary, bad base64,
    /// unknown label) as a Display-renderable string.
    ///
    /// **Why `DerError`?** Upstream `x509-cert`'s PEM-framing parser
    /// surfaces all framing failures as `der::Error` values (with
    /// `der::ErrorKind::Pem`). [`DerError`] is the workspace's opaque
    /// newtype that insulates callers from `der` crate version churn
    /// and covers both PEM-framing and DER-body errors. See
    /// [`DerError::new`] for the rationale.
    Pem(DerError),
    /// DER decoding failed for a certificate body: the bytes inside the
    /// PEM framing, or handed to [`from_der`], are not a `Certificate`.
    /// The wrapped [`DerError`] is the same opaque newtype used by
    /// [`Self::Pem`]; see that variant's doc for the type-naming
    /// rationale.
    ///
    /// A certificate that decodes but cannot be a trust anchor —
    /// including one whose critical `NameConstraints` extension has
    /// malformed DER — is not this variant. It is
    /// [`Self::AnchorRejected`] from [`from_der`], and a
    /// [`RejectedAnchor`] in the [`LoadedAnchors`] returned by the bundle
    /// loaders.
    Der(DerError),
    /// The input contained no certificates.
    ///
    /// Returned by [`from_pem`] when no `-----BEGIN CERTIFICATE-----`
    /// marker is found at all (truly empty input, whitespace-only
    /// input, or non-PEM bytes — the loader cannot distinguish), and
    /// by [`from_der_iter`] when the supplied iterator yields zero
    /// items. An empty trust store is almost always a configuration
    /// mistake, so this is a hard error rather than `Ok(vec![])`.
    ///
    /// **Diagnostic limitation:** `from_pem` cannot distinguish "valid
    /// non-cert PEM" (e.g., a `PRIVATE KEY`-only file) from "non-PEM
    /// bytes" (a JPEG, a JSON config) from "empty input" — all three
    /// surface as `NoCertificates`. Callers needing that distinction
    /// must inspect the input themselves before calling.
    NoCertificates,
    /// One entry in a multi-cert input was not a certificate.
    ///
    /// * `index` — 0-based position of the offending entry in the iterator
    ///   passed to [`from_der_iter`].
    /// * `source` — the underlying [`DerError`] from `x509-cert`.
    ///
    /// This is the caller handing the loader bytes that are not a
    /// certificate, which is why it fails the whole call rather than
    /// being reported per-entry. A certificate that decodes but cannot be
    /// an anchor is a [`RejectedAnchor`] instead; see [`Self::Der`].
    ///
    /// `#[non_exhaustive]` on the variant, not only on the enum: the
    /// enum-level attribute admits new *variants* in a minor release and
    /// does nothing for fields inside an existing struct variant. Without
    /// this, adding diagnostic context later -- the offending
    /// certificate's serial, its subject, the raw bytes -- would break
    /// every caller that destructures the variable exhaustively. Match it
    /// as `{ index, source, .. }`.
    #[non_exhaustive]
    MalformedAnchor {
        /// 0-based position of the offending entry in the iterator.
        index: usize,
        /// Underlying DER-decode failure.
        source: DerError,
    },
    /// A certificate decoded, but cannot serve as a trust anchor.
    ///
    /// `pkix-path` checks the CA profile when an anchor is built -- the
    /// certificate must carry a critical `BasicConstraints` with
    /// `cA=TRUE`, must not deny `keyCertSign` if it states `KeyUsage` at
    /// all, and must bear no critical extension the validator cannot
    /// process. RFC 5280 §6.1 does not require any of that of an anchor,
    /// because it never examines one; this workspace refuses such a
    /// certificate at the door instead, so a root that cannot be a CA
    /// never enters a trust store.
    ///
    /// `index` is `None` when the input held a single certificate.
    ///
    /// Carries no position. Only [`from_der`] produces this, and it is
    /// given one certificate, so there is nothing to index. The bundle
    /// loaders never produce it at all: a certificate that decodes and
    /// cannot be an anchor goes into [`LoadedAnchors::rejected`] as a
    /// [`RejectedAnchor`], which has its own `index`, so that the rest of
    /// the bundle still loads.
    ///
    /// It used to carry an `Option<usize>` that nothing ever set to
    /// `Some`, together with a `Display` arm for the indexed form that no
    /// public entry point could reach.
    ///
    /// `#[non_exhaustive]` for the same reason as [`Self::MalformedAnchor`]:
    /// match it as `{ source, .. }`.
    #[non_exhaustive]
    AnchorRejected {
        /// Why `pkix-path` refused it.
        source: pkix_path::Error,
    },
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "i/o error: {e}"),
            Self::Pem(e) => write!(f, "PEM decoding failed: {e}"),
            Self::Der(e) => write!(f, "DER decoding failed: {e}"),
            Self::NoCertificates => f.write_str(
                "input contained no certificates (no `-----BEGIN CERTIFICATE-----` marker; \
                 if the input is non-PEM the loader cannot tell)",
            ),
            Self::MalformedAnchor { index, source } => {
                write!(f, "malformed certificate at position {index}: {source}")
            }
            Self::AnchorRejected { source, .. } => {
                write!(f, "certificate cannot be a trust anchor: {source}")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Pem(e) | Self::Der(e) => Some(e),
            Self::MalformedAnchor { source, .. } => Some(source),
            Self::AnchorRejected { source, .. } => Some(source),
            Self::NoCertificates => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(IoFailure::from_io(&e))
    }
}

/// Result alias for this crate.
pub type Result<T> = core::result::Result<T, Error>;

/// UTF-8 byte order mark.
const UTF8_BOM: &[u8] = b"\xef\xbb\xbf";

/// First-line marker of a PEM-encoded certificate block (RFC 7468).
const BEGIN_BOUNDARY: &[u8] = b"-----BEGIN CERTIFICATE-----";

const END_BOUNDARY: &[u8] = b"-----END CERTIFICATE-----";

/// Strip a leading UTF-8 BOM from `bytes`, if present.
fn strip_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(UTF8_BOM).unwrap_or(bytes)
}

/// Split candidate certificates into usable anchors and refusals.
/// What loading a collection of candidate trust anchors produced.
///
/// A bundle is a collection, so one unusable certificate in it is not a
/// reason to withhold the rest. `pkix-path` refuses a certificate that
/// cannot be a CA when the anchor is built -- no critical
/// `BasicConstraints` with `cA=TRUE`, a `KeyUsage` denying
/// `keyCertSign`, an unprocessable critical extension -- and real
/// bundles contain such certificates: at the time of writing, Debian's,
/// Alpine's and Fedora's each carry at least one root whose
/// `BasicConstraints` is not marked critical. Debian's carries three of
/// the 147 blocks in its `ca-certificates.crt` (the Go Daddy and
/// Starfield Class 2 roots and Chunghwa Telecom's ePKI root); Alpine's
/// and Fedora's have dropped the Class 2 pair and carry only the ePKI
/// root.
///
/// Returning the refusals rather than logging them is deliberate. A
/// caller has to look at a return value; nobody reads a log. And
/// failing the whole load would mean three non-conforming roots make
/// Debian's other 144 unavailable, which is a worse answer than either
/// accepting them or naming them.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct LoadedAnchors {
    /// The anchors that are usable, in input order.
    pub anchors: Vec<TrustAnchor>,
    /// The entries that were refused, in input order.
    ///
    /// Empty for a bundle every entry of which is usable. A caller that
    /// requires a clean load should check this is empty rather than
    /// assume it.
    ///
    /// Under the default [`pkix_path::AnchorAdmission::AsPublished`] this holds
    /// only entries from which no anchor could be formed at all --
    /// unparseable DER, or an empty subject. A certificate that merely
    /// deviates from the CA-certificate profile is admitted and
    /// reported in [`deviations`](Self::deviations) instead.
    pub rejected: Vec<RejectedAnchor>,
    /// Anchors that were admitted and carry a profile deviation, in
    /// input order.
    ///
    /// The thing to log. Each entry names an anchor that is usable and
    /// says what is odd about the certificate that carried it: missing
    /// `basicConstraints`, a non-critical one, `cA=FALSE`, an expired
    /// validity window.
    ///
    /// Empty under [`pkix_path::AnchorAdmission::Strict`], where a deviation is a
    /// refusal and lands in [`rejected`](Self::rejected) instead.
    ///
    /// **This is not a list of problems to fix on someone else's
    /// behalf.** Across the bundles vendored in
    /// `third_party/trust-stores/`, roughly a third of the anchors
    /// published by bodies like DoD, Microsoft and the EU deviate in
    /// some way, and they have been in production for years. The list
    /// is here so a caller *knows*, not so a caller *acts*.
    pub deviations: Vec<DeviantAnchor>,
}

impl LoadedAnchors {
    /// The usable anchors, discarding the refusals.
    ///
    /// For a caller that has already inspected [`rejected`], or has
    /// decided it does not care.
    ///
    /// [`rejected`]: Self::rejected
    #[must_use]
    pub fn into_anchors(self) -> Vec<TrustAnchor> {
        self.anchors
    }

    /// Whether every entry in the input was usable.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.rejected.is_empty()
    }

    /// Collapse anchors that are wholly equal to an earlier one, keeping
    /// the first of each set. Returns how many were removed.
    ///
    /// Opt-in, because this crate does not deduplicate on its own; see
    /// the crate documentation. Nothing else here calls it.
    ///
    /// # This is not a judgement about certificate identity
    ///
    /// A [`TrustAnchor`] is not a certificate. It is the extract RFC
    /// 5280 §6.1.1(d) needs -- subject, `subjectPublicKeyInfo`, name
    /// constraints, validity, EKU, `cRLSign` and path length -- and the
    /// certificate it came from is gone by the time one exists. Every
    /// one of those fields is public and covered by the derived
    /// `PartialEq`, and path validation reads nothing else from an
    /// anchor, so two anchors that compare equal are interchangeable to
    /// every consumer of the type. Collapsing them cannot change whether
    /// a path validates or which anchor value validated it.
    ///
    /// That is why this is equality and not a weaker key. Deduplicating
    /// on `(subject, subject_public_key_info)` would collapse anchors
    /// differing in `name_constraints` or `extended_key_usage`, and
    /// those decide what validates.
    ///
    /// `TrustAnchor` is `#[non_exhaustive]`, so a field added in a later
    /// version joins the derived equality with it and this stays true
    /// without being revisited.
    ///
    /// # What it does change
    ///
    /// Two things a caller can see: the length of
    /// [`anchors`](Self::anchors), and the
    /// [`anchor_index`](pkix_path::ValidatedPath::anchor_index) a
    /// successful validation reports, which is a position in the slice
    /// that was passed in. [`rejected`](Self::rejected) and
    /// [`deviations`](Self::deviations) are untouched: their `index`
    /// fields refer to the input sequence, not to this vector.
    ///
    /// # Why anyone would want it
    ///
    /// Real stores offer the same anchor twice. A root re-signed, or
    /// re-issued differing only in fields an anchor does not keep --
    /// `authorityKeyIdentifier`, `subjectKeyIdentifier`, CRL
    /// distribution points, the signature -- yields two distinct
    /// certificates and one anchor. Five of the 510 roots on a Windows
    /// CI runner are exactly that (PKIX-eou0).
    ///
    /// The cost of keeping them is paid on failure, not on success.
    /// `pkix_path::validate_path` returns as soon as an anchor works, so
    /// a duplicate behind a working anchor is never reached; a duplicate
    /// behind a *failing* one is a second full chain walk, signature
    /// verifications included, on input that may be an attacker's.
    ///
    /// # Cost
    ///
    /// `O(n^2)` comparisons in the number of anchors, because
    /// `TrustAnchor` is `Eq` but not `Hash` or `Ord`. At trust-store
    /// sizes -- hundreds -- that is nothing, and it runs once per load.
    pub fn collapse_equal_anchors(&mut self) -> usize {
        collapse_equal_anchors(&mut self.anchors)
    }
}

/// Collapse anchors that are wholly equal to an earlier one, keeping the
/// first of each set. Returns how many were removed.
///
/// The same operation as
/// [`LoadedAnchors::collapse_equal_anchors`], which delegates here, for
/// a caller holding a bare `Vec`. The platform backends in
/// `pkix-truststore-system` assemble one directly from an OS store
/// rather than through a loader, so they need this shape; everything
/// that matters about when and why to call it is on the method.
pub fn collapse_equal_anchors(anchors: &mut Vec<TrustAnchor>) -> usize {
    let before = anchors.len();
    let mut kept: Vec<TrustAnchor> = Vec::with_capacity(before);
    for anchor in anchors.drain(..) {
        if !kept.contains(&anchor) {
            kept.push(anchor);
        }
    }
    *anchors = kept;
    before - anchors.len()
}

/// One candidate certificate that could not become a trust anchor.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct DeviantAnchor {
    /// 0-based position in the input sequence.
    pub index: usize,
    /// How the certificate deviates from the CA-certificate profile.
    ///
    /// Not why the anchor was refused -- it was not. RFC 5280 §6.1.1(d)
    /// reads only the subject and `subjectPublicKeyInfo` from an
    /// anchor-carrying certificate, so none of these fields decides
    /// whether the anchor exists.
    pub defect: pkix_path::AnchorDefect,
}

/// An entry from which no anchor could be formed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RejectedAnchor {
    /// 0-based position in the input sequence.
    pub index: usize,
    /// Why it was refused.
    pub source: pkix_path::Error,
}

/// Parse one or more PEM-encoded certificates into trust anchors.
///
/// Accepts the common real-world bundle shapes:
///
/// * Multiple concatenated `-----BEGIN CERTIFICATE----- ... -----END
///   CERTIFICATE-----` blocks.
/// * Header text or `Subject/Issuer/Serial` comment lines between blocks
///   (Debian `ca-certificates.crt` format).
/// * A leading UTF-8 BOM.
/// * Mixed CRLF / LF line endings.
/// * Trailing whitespace (spaces, tabs, blank lines) after the last
///   `-----END CERTIFICATE-----`.
///
/// Returns [`Error::NoCertificates`] if the input parsed cleanly but contained
/// zero PEM blocks; returns [`Error::Pem`] or [`Error::Der`] on the first
/// malformed block. A block that decodes as a certificate but cannot be a
/// trust anchor is not a load failure — see "Certificates that cannot be
/// anchors" below.
///
/// # Limitations
///
/// * Trailing **non-whitespace** content after the last
///   `-----END CERTIFICATE-----` (for example, a closing comment line) is
///   rejected with [`Error::Pem`]. This matches the underlying x509-cert
///   `load_pem_chain` behaviour. Real-world distro bundles do not include
///   such trailing content; if your producer does, strip it before calling.
///
/// # Strictness
///
/// PEM decoding is strict per RFC 7468 (RustCrypto's `pem-rfc7468`). Unknown
/// PEM labels (`PRIVATE KEY`, `RSA PRIVATE KEY`, `X509 CRL`, etc.) are an
/// error, not silently skipped. If you need a lenient loader that extracts
/// only `CERTIFICATE` blocks from a mixed PEM file, decode it yourself and
/// feed the DER bytes to [`from_der_iter`].
///
/// # Errors
///
/// * [`Error::Pem`] — a PEM boundary or base64 was malformed, a `BEGIN`
///   had no matching `END`, or non-whitespace followed the last `END`.
/// * [`Error::NoCertificates`] — input contained zero PEM blocks.
///
/// Neither a certificate that fails to decode nor one that decodes and
/// cannot serve as a trust anchor is in that list. Both are reported in
/// [`LoadedAnchors::rejected`] instead; see "One unusable block" below.
///
/// # One unusable block
///
/// A block that cannot be turned into a `Certificate` is recorded as a
/// [`RejectedAnchor`] carrying its block index and
/// [`pkix_path::Error::Der`], and the rest of the bundle loads. That
/// covers a well-formed DER body which is not a certificate, a body
/// which is not DER at all, and base64 the PEM reader refuses -- every
/// case where the `BEGIN`/`END` frame opened, closed, and contained one
/// unusable thing. This used
/// to fail the whole call, because `Certificate::load_pem_chain` stops at
/// the first block it cannot decode — so three malformed certificates in
/// the FIDO Alliance's 267-root metadata bundle yielded no anchors at
/// all, not even a rejection list. That is the argument
/// [`LoadedAnchors`] already makes about profile refusals, applied one
/// step earlier: a bundle is a collection, and one unreadable
/// certificate in it is not a reason to withhold the rest.
///
/// Doubt about the DELIMITATION is still fatal, and that distinction is
/// the point. It is detected directly rather than guessed at from a
/// decode failure, because the two cases leave evidence:
///
/// - **An embedded `BEGIN`.** The `END` that should have closed this
///   block was damaged, so the boundary search ran on to the next
///   block's `END` and swallowed everything between. Recording one
///   rejection would silently discard however many usable certificates
///   are inside it — the caller would see one problem where there were
///   several, and could not tell that a certificate had gone missing.
/// - **No `END` at all.** The file stops mid-block, so entries past the
///   cut were gone before the loader saw them. One rejection would
///   describe a truncated file as a single bad entry.
///
/// Unexpected bytes after the last `END` are fatal for the same reason.
///
/// Anything else is a fact about one certificate and is reported as one.
/// Earlier revisions made every PEM-level failure fatal, on the grounds
/// that truncation leaves "every block after it misaligned". The
/// delimitation here is done by searching for the boundary strings
/// before any body is decoded, so a corrupt body cannot misalign its
/// neighbours; what can is a damaged boundary, which is what the first
/// bullet now tests for by name.
///
/// This matters because losing an anchor is fail-closed. A dropped
/// anchor makes legitimate certificates fail to validate; it can never
/// make a forged one validate. So recovering as much of a damaged
/// bundle as can be delimited unambiguously costs correctness nothing,
/// while refusing the file costs the caller every anchor in it.
///
/// Callers that require a clean bundle check [`LoadedAnchors::is_clean`],
/// which does not distinguish the two kinds of rejection — the `source`
/// on each [`RejectedAnchor`] does.
///
/// [`from_der_iter`] deliberately does not follow this: bytes that are not
/// a certificate stay [`Error::MalformedAnchor`] there. The difference is
/// where the blocks came from. A PEM bundle is one file written by someone
/// else, and this function discovered the blocks in it; a caller of
/// `from_der_iter` assembled the sequence itself, so a member that is not
/// a certificate is that caller's own mistake rather than a fact about a
/// file they were handed.
///
/// # Certificates that cannot be anchors
///
/// Each decoded certificate becomes an anchor via
/// [`TrustAnchor::try_from`], which applies the CA profile: critical
/// `BasicConstraints` with `cA=TRUE` (RFC 5280 §4.2.1.9), no `KeyUsage`
/// denying `keyCertSign` (§4.2.1.3), and no critical extension the
/// validator cannot process (the §6.1.4 rule, applied to the anchor).
/// A certificate failing any of those is reported in
/// [`LoadedAnchors::rejected`] — carrying its block index and
/// `pkix-path`'s [`AnchorDefect`] — and left out of
/// [`LoadedAnchors::anchors`]. The call still succeeds: a bundle is a
/// collection, and real bundles contain such roots (at the time of
/// writing, three of the 147 in Debian's `ca-certificates.crt` state a
/// non-critical `BasicConstraints`), so failing the load would make the
/// other 144 unavailable over one of them. Callers that require a clean
/// bundle check [`LoadedAnchors::is_clean`].
///
/// Expiry is not among these: `notAfter` is clock-dependent and
/// `pkix_path::validate_path` checks it against
/// `ValidationPolicy::current_time_unix`, so a loader cannot decide it.
///
/// # `NameConstraints` strictness
///
/// A `NameConstraints` extension whose DER cannot be parsed makes the
/// certificate a refusal, reported with
/// [`AnchorDefect::MalformedExtension`]; it is never accepted as an
/// anchor with the constraint dropped. RFC 5280 §4.2 requires rejection
/// when a critical extension cannot be processed, and the strongest form
/// of "cannot process" is "cannot parse". For a trust anchor in
/// particular, dropping it would be a fail-open: the deployment asserted
/// "this root may only sign for these names" via that extension, and
/// silently discarding it removes the constraint at validation time.
///
/// [`AnchorDefect`]: pkix_path::AnchorDefect
/// [`AnchorDefect::MalformedExtension`]: pkix_path::AnchorDefect::MalformedExtension
pub fn from_pem(bytes: &[u8]) -> Result<LoadedAnchors> {
    // `load_pem_chain` strips only trailing CR/LF; a trailing space or tab
    // (after the last END line, or on it) makes it report a malformed
    // post-encapsulation boundary. RFC 7468 §2 permits trailing whitespace
    // and the rustdoc above promises to accept it, so trim all trailing
    // ASCII whitespace here.
    let bytes = strip_bom(bytes).trim_ascii_end();
    // This began as a workaround for an x509-cert 0.2.x
    // subtract-with-overflow (RustCrypto/formats#1965) on input that was
    // empty after its internal whitespace strip. That is fixed upstream
    // and the workspace is on 0.3, so the panic is gone — but the guard
    // stays, for the second reason the original comment mentioned
    // almost in passing: it is what makes input carrying no
    // `-----BEGIN CERTIFICATE-----` marker report
    // `Error::NoCertificates` rather than a PEM parse error.
    //
    // Without it, 0.3 answers these three ways: empty input gives
    // `Ok(vec![])`, caught by the `is_empty` check below; whitespace-only
    // and marker-less input give "PEM error in post-encapsulation
    // boundary", which describes the shape of the bytes rather than the
    // thing the caller got wrong. `from_pem_degenerate_input_is_no_certificates`
    // pins all of that.
    if !bytes
        .windows(BEGIN_BOUNDARY.len())
        .any(|w| w == BEGIN_BOUNDARY)
    {
        return Err(Error::NoCertificates);
    }
    load_blocks(bytes)
}

/// Decode each PEM block independently, recording the ones whose DER is
/// not a certificate instead of failing the whole bundle.
///
/// `Certificate::load_pem_chain` cannot be used here: it stops at the
/// first block it cannot decode and returns an error for the entire
/// input, which is the behaviour this function exists to replace. See
/// the "One unusable block" section on [`from_pem`].
///
/// The split is on the boundary strings rather than by re-parsing, so a
/// block's own base64 problems stay that block's. A `BEGIN` with no
/// matching `END` is the one structural failure that is still fatal:
/// without a closing boundary the remaining blocks cannot be delimited
/// at all, so there is nothing to report per block.
fn load_blocks(bytes: &[u8]) -> Result<LoadedAnchors> {
    let mut anchors = Vec::new();
    let mut rejected = Vec::new();
    let mut deviations = Vec::new();
    let mut rest = bytes;
    let mut index = 0usize;

    while let Some(begin) = find(rest, BEGIN_BOUNDARY) {
        rest = &rest[begin..];
        // Delimit this block. A `BEGIN` with no matching `END` leaves the
        // remainder as the block and lets the PEM reader below report
        // what is wrong with it: synthesising an error here would mean
        // choosing which `der::ErrorKind::Pem` to claim, and the reader
        // knows.
        let mut unterminated = false;
        let block = match find(rest, END_BOUNDARY) {
            Some(end) => {
                let (block, tail) = rest.split_at(end + END_BOUNDARY.len());
                rest = tail;
                block
            }
            None => {
                let block = rest;
                rest = &[];
                unterminated = true;
                block
            }
        };

        // A PEM-level failure in a single block is still fatal, unlike a
        // DER-level one. Corrupt base64 or a missing boundary means the
        // file may be truncated mid-block and every block after it may be
        // misaligned, so the doubt is about the delimitation itself. A
        // well-formed block whose body simply is not a certificate casts
        // no such doubt: the envelope delimited it correctly.
        //
        // `from_utf8_lossy` borrows when the bytes are already UTF-8, so
        // the common path does not allocate; non-UTF-8 becomes
        // replacement characters that the reader then rejects as PEM.
        let text = String::from_utf8_lossy(block);
        let doc = match der::Document::from_pem(&text) {
            Ok((_, doc)) => doc,
            // A block this reader refuses is only safe to record on its
            // own when the block really is one block. Two things say it
            // may not be, and both are TESTED for rather than inferred
            // from the decode failure:
            //
            //  - an embedded `BEGIN`. The `END` that should have closed
            //    this block was damaged, so the search above ran on to
            //    the NEXT block's `END` and swallowed everything
            //    between. Recording one rejection here would silently
            //    discard however many usable certificates are inside,
            //    and a caller counting `rejected` would see one problem
            //    where there were two or ten.
            //
            //  - no `END` at all. The file stops mid-block, so entries
            //    past the cut were gone before this loop could see them.
            //    One rejection would describe a truncated file as a
            //    single bad entry.
            //
            // Anything else leaves the delimitation unambiguous: the
            // frame opened, closed, and contained one unusable thing.
            // That is a fact about one certificate, so it is reported as
            // one, which is the distinction the "One unusable block"
            // section on `from_pem` draws.
            Err(e) => {
                let swallowed_a_begin = find(&block[BEGIN_BOUNDARY.len()..], BEGIN_BOUNDARY);
                if unterminated || swallowed_a_begin.is_some() {
                    return Err(map_pem_chain_error(e));
                }
                rejected.push(RejectedAnchor {
                    index,
                    source: pkix_path::Error::Der(DerError::new(e)),
                });
                index += 1;
                continue;
            }
        };

        match Certificate::from_der(doc.as_bytes()) {
            // `AsPublished`: a certificate that deviates from the
            // CA-certificate profile still carries a usable §6.1.1(d)
            // tuple, so it is admitted and the deviation reported. See
            // `pkix_path::AnchorAdmission`.
            Ok(cert) => match TrustAnchor::from_cert_ref_admitting(
                &cert,
                pkix_path::AnchorAdmission::AsPublished,
            ) {
                Ok((a, deviation)) => {
                    anchors.push(a);
                    if let Some(defect) = deviation {
                        deviations.push(DeviantAnchor { index, defect });
                    }
                }
                Err(source) => rejected.push(RejectedAnchor { index, source }),
            },
            // The fix: a block that decoded as PEM but whose body is not
            // a `Certificate` is reported at its index rather than
            // failing the bundle.
            Err(e) => rejected.push(RejectedAnchor {
                index,
                source: pkix_path::Error::Der(DerError::new(e)),
            }),
        }
        index += 1;
    }

    if index == 0 {
        return Err(Error::NoCertificates);
    }
    // Trailing content after the last `END` is rejected, which
    // `load_pem_chain` did and a boundary split would not.
    // `trailing_non_whitespace_after_last_end_is_rejected` pins it, and
    // the reason is the same one that keeps a PEM-level failure fatal:
    // unexpected bytes where the file should have ended cast doubt on
    // the delimitation, not on one certificate. Whitespace is permitted
    // per RFC 7468 §2, as the rustdoc promises.
    if !rest.trim_ascii().is_empty() {
        // Let the PEM reader name the problem rather than asserting a
        // kind: hand it the last block plus the trailing bytes, which is
        // the input `load_pem_chain` would have choked on.
        let tail = String::from_utf8_lossy(rest);
        if let Err(e) = der::Document::from_pem(&tail) {
            return Err(map_pem_chain_error(e));
        }
    }
    Ok(LoadedAnchors {
        anchors,
        rejected,
        deviations,
    })
}

/// First index of `needle` in `haystack`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Parse a single DER-encoded certificate into a trust anchor.
///
/// DER is a binary, length-prefixed encoding: unlike PEM, multiple
/// certificates do not concatenate cleanly into a single buffer. Use
/// [`from_der_iter`] when you have multiple DER blobs.
///
/// # Errors
///
/// * [`Error::Der`] — the bytes do not decode as a single `Certificate`.
/// * [`Error::AnchorRejected`] — the certificate decoded but cannot be a
///   trust anchor, `source` carrying `pkix-path`'s verdict. `index` is
///   `None`: there is no sequence to index into.
///
/// Unlike the bundle loaders, a single-certificate loader has nothing to
/// return but the refusal, so this is an `Err` rather than an entry in
/// [`LoadedAnchors::rejected`]. See "Certificates that cannot be anchors"
/// on [`from_pem`] for which certificates are refused and why, including
/// the fail-closed handling of `NameConstraints`.
pub fn from_der(bytes: &[u8]) -> Result<TrustAnchor> {
    let cert = Certificate::from_der(bytes).map_err(|e| Error::Der(DerError::new(e)))?;
    TrustAnchor::try_from(cert).map_err(|source| Error::AnchorRejected { source })
}

/// Parse an iterator of DER-encoded certificates into trust anchors.
///
/// This is the canonical adapter entry point. Adapter crates that obtain DER
/// bytes from a source (file read, HSM API, OS keychain API, cloud KMS,
/// network protocol) feed those bytes through this function. Centralising the
/// parsing here means every adapter inherits the same validation behaviour and
/// the same error reporting.
///
/// The iterator is consumed eagerly (not lazy) and decoded **fail-fast**:
/// on the first entry that is not a certificate at all the function returns
/// `Err(Error::MalformedAnchor { index, source })` where `index` is the
/// 0-based position of the failing item, and the rest of the iterator
/// is not polled. Callers wrapping a stream-backed iterator that needs
/// full draining for resource cleanup must drain it themselves.
///
/// An entry that decodes as a certificate but cannot be a trust anchor is
/// not fail-fast and not an error: it is reported in
/// [`LoadedAnchors::rejected`] at its iterator index, and the remaining
/// entries are still loaded. The two are different failures — bytes that
/// are not a certificate mean the adapter handed us the wrong thing,
/// while a certificate that cannot be an anchor is a judgement about a
/// real certificate, which the caller may want to see alongside the ones
/// that were usable. See "Certificates that cannot be anchors" on
/// [`from_pem`] for the rules applied, including the fail-closed handling
/// of `NameConstraints`.
///
/// # Errors
///
/// * [`Error::MalformedAnchor`] — carries the 0-based `index` of the entry
///   whose bytes did not decode as a `Certificate`, plus a [`DerError`]
///   `source` describing the `x509-cert` decode failure.
/// * [`Error::NoCertificates`] — the iterator yielded zero items.
pub fn from_der_iter<I, B>(iter: I) -> Result<LoadedAnchors>
where
    I: IntoIterator<Item = B>,
    B: AsRef<[u8]>,
{
    let mut anchors = Vec::new();
    let mut rejected = Vec::new();
    let mut deviations = Vec::new();
    let mut saw_any = false;
    for (index, bytes) in iter.into_iter().enumerate() {
        saw_any = true;
        // Bytes that are not a certificate at all stay a hard error:
        // that is the caller handing us something that is not a
        // certificate, not a certificate that cannot be an anchor.
        let cert = Certificate::from_der(bytes.as_ref()).map_err(|e| Error::MalformedAnchor {
            index,
            source: DerError::new(e),
        })?;
        match TrustAnchor::from_cert_ref_admitting(&cert, pkix_path::AnchorAdmission::AsPublished) {
            Ok((a, deviation)) => {
                anchors.push(a);
                if let Some(defect) = deviation {
                    deviations.push(DeviantAnchor { index, defect });
                }
            }
            Err(source) => rejected.push(RejectedAnchor { index, source }),
        }
    }
    if !saw_any {
        return Err(Error::NoCertificates);
    }
    Ok(LoadedAnchors {
        anchors,
        rejected,
        deviations,
    })
}

/// Load PEM-encoded trust anchors from a file.
///
/// Convenience wrapper around [`from_pem`]. The whole file is read
/// into memory; the read is bounded by [`DEFAULT_FILE_SIZE_CAP`]
/// (64 MiB) so a pathological path (`/dev/zero`, an
/// accidentally-symlinked log file, an oversized junk file) cannot
/// hang or OOM the process. Callers needing a different limit should
/// call [`from_pem_file_with_cap`].
///
/// # Errors
///
/// * [`Error::Io`] — the file could not be opened or read, or its
///   contents exceed [`DEFAULT_FILE_SIZE_CAP`] bytes (the wrapped
///   [`IoFailure::kind`] is [`io::ErrorKind::FileTooLarge`] in the
///   cap-exceeded case, and the message starts with "trust-anchor
///   file ... exceeds ...-byte cap").
/// * Any error returned by [`from_pem`].
#[cfg(feature = "fs")]
pub fn from_pem_file(path: impl AsRef<Path>) -> Result<LoadedAnchors> {
    from_pem_file_with_cap(path, DEFAULT_FILE_SIZE_CAP)
}

/// Load PEM-encoded trust anchors from a file with an explicit size cap.
///
/// Same shape as [`from_pem_file`] but accepts an explicit byte cap.
/// Pass [`u64::MAX`] to disable the cap entirely; doing so is the
/// caller's responsibility — see [`DEFAULT_FILE_SIZE_CAP`] for the
/// rationale behind the default.
///
///
/// # `cap` is a byte count, not a sentinel
///
/// Measured, because 0 means "no limit" in enough other APIs to be a
/// trap here:
///
/// | `cap` | a 1094-byte PEM file | an empty file |
/// |---|---|---|
/// | `0` | `Error::Io`, `FileTooLarge` | `Error::NoCertificates` |
/// | `1` | `Error::Io`, `FileTooLarge` | `Error::NoCertificates` |
/// | `u64::MAX` | loads | `Error::NoCertificates` |
///
/// So `cap = 0` admits only a zero-length file, which then fails for
/// holding no certificates. It is "reject everything", not "no limit".
/// [`u64::MAX`] is how a caller disables the bound.
///
/// One wrinkle worth knowing if `path` is not a regular file:
/// `metadata().len()` reports 0 for FIFOs and character devices, so the
/// fast-path size check cannot reject them and the `take`-bounded read
/// decides. The outcome is the same, by a different route.
/// # Errors
///
/// Same as [`from_pem_file`], substituting `cap` for the default.
#[cfg(feature = "fs")]
pub fn from_pem_file_with_cap(path: impl AsRef<Path>, cap: u64) -> Result<LoadedAnchors> {
    let bytes = read_file_capped(path.as_ref(), cap)?;
    from_pem(&bytes)
}

/// Load a single DER-encoded trust anchor from a file.
///
/// Convenience wrapper around [`from_der`]. The read is bounded by
/// [`DEFAULT_FILE_SIZE_CAP`]; pass an explicit cap via
/// [`from_der_file_with_cap`] for unusual deployments.
///
/// # Errors
///
/// * [`Error::Io`] — the file could not be opened or read, or its
///   contents exceed [`DEFAULT_FILE_SIZE_CAP`] bytes (the wrapped
///   [`IoFailure::kind`] is [`io::ErrorKind::FileTooLarge`] in the
///   cap-exceeded case; see [`from_pem_file`] for the MSRV
///   rationale).
/// * Any error returned by [`from_der`].
#[cfg(feature = "fs")]
pub fn from_der_file(path: impl AsRef<Path>) -> Result<TrustAnchor> {
    from_der_file_with_cap(path, DEFAULT_FILE_SIZE_CAP)
}

/// Load a single DER-encoded trust anchor from a file with an
/// explicit size cap.
///
/// Same shape as [`from_der_file`] but accepts an explicit byte cap.
/// Pass [`u64::MAX`] to disable the cap entirely.
///
///
/// # `cap` is a byte count, not a sentinel
///
/// Measured, because 0 means "no limit" in enough other APIs to be a
/// trap here:
///
/// | `cap` | a 1094-byte PEM file | an empty file |
/// |---|---|---|
/// | `0` | `Error::Io`, `FileTooLarge` | `Error::NoCertificates` |
/// | `1` | `Error::Io`, `FileTooLarge` | `Error::NoCertificates` |
/// | `u64::MAX` | loads | `Error::NoCertificates` |
///
/// So `cap = 0` admits only a zero-length file, which then fails for
/// holding no certificates. It is "reject everything", not "no limit".
/// [`u64::MAX`] is how a caller disables the bound.
///
/// One wrinkle worth knowing if `path` is not a regular file:
/// `metadata().len()` reports 0 for FIFOs and character devices, so the
/// fast-path size check cannot reject them and the `take`-bounded read
/// decides. The outcome is the same, by a different route.
/// # Errors
///
/// Same as [`from_der_file`], substituting `cap` for the default.
#[cfg(feature = "fs")]
pub fn from_der_file_with_cap(path: impl AsRef<Path>, cap: u64) -> Result<TrustAnchor> {
    let bytes = read_file_capped(path.as_ref(), cap)?;
    from_der(&bytes)
}

/// Best-effort split of a `der::Error` returned by PEM chain decoding into
/// [`Error::Pem`] vs [`Error::Der`].
///
/// `x509_cert::Certificate::load_pem_chain` returns `der::Error` directly. We
/// distinguish PEM-framing failures from DER-body failures by inspecting the
/// inner `der::ErrorKind`: anything in the `Pem` family maps to
/// [`Error::Pem`], everything else to [`Error::Der`].
fn map_pem_chain_error(e: der::Error) -> Error {
    use der::ErrorKind;
    match e.kind() {
        ErrorKind::Pem(_) => Error::Pem(DerError::new(e)),
        _ => Error::Der(DerError::new(e)),
    }
}

// ---------------------------------------------------------------------------
// Send + Sync compile-time assertions (AGENTS.md non-negotiable #6, PKIX-2l0v.2)
// ---------------------------------------------------------------------------
//
// `TrustAnchor` is re-exported from `pkix-path`; the assertion in `pkix-path`
// covers it. Here we only need to pin `pkix_truststore::Error` itself.

const _: fn() = || {
    fn _assert_send_sync<T: Send + Sync>() {}
    _assert_send_sync::<Error>();
};

#[cfg(test)]
mod tests {
    //! Internal smoke tests.
    //!
    //! The bulk of testing — real-world distro bundles, BOM/CRLF quirks, and
    //! the negative cases catalogued in PKIX-lhm4 — lives in `tests/`, where
    //! the fixtures are full files rather than `include_bytes!` blobs. These
    //! in-source tests cover only the unit-level behaviours that do not
    //! benefit from on-disk fixtures.

    /// Degenerate PEM input is `NoCertificates`, not a PEM parse error.
    ///
    /// This pins both halves of the guard in [`from_pem`]. It began as a
    /// workaround for an x509-cert 0.2.x panic
    /// (RustCrypto/formats#1965), which 0.3 fixed — so the test also
    /// records what upstream now does, since that is the only reason
    /// keeping the guard is still justified rather than cargo-culted.
    ///
    /// Oracle: `x509_cert::Certificate::load_pem_chain` on 0.3.1
    /// answers empty input with `Ok(vec![])`, and whitespace-only or
    /// marker-less input with "PEM error in post-encapsulation
    /// boundary". None of the three panics. The first is caught by the
    /// `is_empty` check; the other two would otherwise surface a PEM
    /// error describing the shape of the bytes rather than what the
    /// caller got wrong.
    #[test]
    fn from_pem_degenerate_input_is_no_certificates() {
        for input in [
            &b""[..],
            b"   \n\t ",
            b"hello",
            b"-----BEGIN SOMETHING ELSE-----\nAAAA\n-----END SOMETHING ELSE-----\n",
        ] {
            assert!(
                matches!(from_pem(input), Err(Error::NoCertificates)),
                "input {:?} must be NoCertificates, got {:?}",
                core::str::from_utf8(input).unwrap_or("<non-utf8>"),
                from_pem(input)
            );
        }
    }
    use super::*;

    #[test]
    fn strip_bom_present() {
        let mut v = UTF8_BOM.to_vec();
        v.extend_from_slice(b"hello");
        assert_eq!(strip_bom(&v), b"hello");
    }

    #[test]
    fn strip_bom_absent() {
        assert_eq!(strip_bom(b"hello"), b"hello");
    }

    #[test]
    fn empty_pem_input_is_no_certificates() {
        assert!(matches!(from_pem(b""), Err(Error::NoCertificates)));
    }

    #[test]
    fn empty_der_iter_is_no_certificates() {
        let empty: [&[u8]; 0] = [];
        assert!(matches!(from_der_iter(empty), Err(Error::NoCertificates)));
    }

    #[test]
    fn from_der_rejects_garbage() {
        let bad = [0xff_u8; 64];
        assert!(matches!(from_der(&bad), Err(Error::Der(_))));
    }

    #[test]
    fn from_der_iter_reports_index_of_bad_entry() {
        // First entry will be a syntactically-invalid DER blob.
        let bad: &[&[u8]] = &[&[0xff_u8; 16]];
        match from_der_iter(bad.iter().copied()) {
            Err(Error::MalformedAnchor { index, source: _ }) => assert_eq!(index, 0),
            other => panic!("expected MalformedAnchor {{ index: 0, .. }}, got {other:?}"),
        }
    }
}
