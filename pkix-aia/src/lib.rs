#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![warn(missing_docs, rust_2018_idioms)]

//! Authority Information Access (AIA) fetcher trait and types for
//! `pkix-chain`, per
//! [RFC 5280 §4.2.2.1](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.2.1).
//!
//! AIA is the extension that carries `caIssuers` URIs pointing at the
//! certificate's issuer. Chain-build code can follow these URIs to
//! fetch missing intermediate certificates when the caller-supplied
//! chain is incomplete.
//!
//! This crate ships only the *trait surface*: the [`AiaError`] type, the
//! [`AiaFetcher`] trait (`PKIX-zkjb.3`) and the [`NoAiaFetcher`] zero-cost
//! default (`PKIX-zkjb.4`). Real HTTP fetching lives in a separate adapter
//! crate, `pkix-aia-http` (`PKIX-zkjb.5`), which `pkix-chain::Verifier`
//! accepts through the same trait (`PKIX-zkjb.9`).
//!
//! ## Architectural placement
//!
//! ```text
//! pkix-chain  ----+------>  pkix-aia          (trait + error + no-op default)
//!                 |
//!                 +------>  pkix-aia-http     (real HTTP fetcher adapter)
//! ```
//!
//! `pkix-chain`'s `Verifier` struct holds an `A: AiaFetcher` generic
//! parameter that defaults to `NoAiaFetcher`. Callers who do not
//! need AIA fetching see no API change; callers who do can plug in
//! any `AiaFetcher` implementation, including HTTP adapters shipped
//! by separate crates or in-process caching wrappers.
//!
//! ## `no_std` and feature flags
//!
//! The build is `no_std + alloc`; there is no `std` feature. [`AiaError`]
//! implements [`core::error::Error`] unconditionally, and every variant is
//! `core`-only — the variant that previously needed `std` carried a
//! `std::io::ErrorKind` that has since been folded into its message, for
//! the reasons recorded on [`AiaError::IoFailure`]. Enabling `serde`
//! derives `serde::Serialize` / `serde::Deserialize` on [`AiaError`].
//!
//! Per AGENTS.md non-negotiable #6, [`AiaError`] is
//! `Clone + Debug + PartialEq + Eq + Send + Sync` (compile-time
//! asserted) and is `#[non_exhaustive]`.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

// ---------------------------------------------------------------------------
// AiaError
// ---------------------------------------------------------------------------

/// Failure modes for `AiaFetcher` implementations.
///
/// The trait surface returns `Result<Vec<u8>, AiaError>` for both the
/// single-URI `fetch` path and the per-URI entries of a `batch_fetch`
/// call (both methods land in `PKIX-zkjb.3`). A caller's chain-build
/// layer translates a non-fatal `AiaError` into a chain-build
/// failure — typically "could not retrieve missing intermediate" —
/// and continues to the next candidate path if one is available.
///
/// The variant set is `#[non_exhaustive]` so future adapters can
/// surface additional error categories (DNS resolution, TLS
/// validation of the AIA endpoint itself, etc.) without breaking
/// downstream pattern matches.
///
/// # Invariants (AGENTS.md non-negotiable #6)
///
/// - `Clone + Debug + PartialEq + Eq` — `derive`d.
/// - `Send + Sync` — auto-derived; compile-time asserted at the
///   bottom of this module.
/// - No embedded `std::io::Error`. Transport-level I/O failures
///   surface through the [`AiaError::IoFailure`] variant, whose owned
///   `String` captures the relevant information in a
///   `Clone + Eq + Serialize` shape.
/// - `#[non_exhaustive]`.
/// - Behind the `serde` feature: `Serialize + Deserialize`.
///
/// # Variants and adapter semantics
///
/// | Variant | When |
/// |---------|------|
/// | [`FetchingDisabled`](Self::FetchingDisabled) | `NoAiaFetcher` (PKIX-zkjb.4) and any fetcher that has been wired in but is intentionally off. |
/// | [`HttpStatus`](Self::HttpStatus) | Any non-2xx final status. Carries the numeric status. Adapters that do not follow redirects (e.g. `pkix-aia-http`'s default) surface 3xx here. |
/// | [`ResponseTooLarge`](Self::ResponseTooLarge) | Caller-side size cap exceeded. Carries the configured `limit` and the observed `actual` byte count. |
/// | [`MalformedCertificate`](Self::MalformedCertificate) | Fetched bytes did not parse as a DER X.509 [`Certificate`] or a certs-only CMS message. Caller-provided diagnostic in the inner `String`. |
/// | [`Timeout`](Self::Timeout) | Fetch did not complete within the adapter's configured deadline. |
/// | [`UriUnsupported`](Self::UriUnsupported) | A `caIssuers` URI used a scheme the fetcher does not handle (e.g. `ldap://` against an HTTP-only fetcher). Carries the full offending URI. |
/// | [`DestinationNotAllowed`](Self::DestinationNotAllowed) | The fetcher's destination policy refused the target (e.g. it resolves to a loopback / private / link-local address). Adapter diagnostic in the inner `String`. |
/// | [`IoFailure`](Self::IoFailure) | Lower-level transport error from the I/O substrate. Carries a human-readable diagnostic. |
///
/// [`Certificate`]: https://docs.rs/x509-cert/latest/x509_cert/struct.Certificate.html
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum AiaError {
    /// Fetching is intentionally disabled at this layer.
    ///
    /// Emitted by `NoAiaFetcher` (PKIX-zkjb.4) and by any fetcher
    /// that has been wired in but is intentionally off (for example,
    /// a kill-switch configuration). The chain-build layer treats
    /// this as "no AIA available; rely on the caller-supplied
    /// chain".
    FetchingDisabled,

    /// Every fetch in a round succeeded and none of them produced a new
    /// candidate issuer.
    ///
    /// Distinct from [`FetchingDisabled`](Self::FetchingDisabled), which
    /// means no request was made. Here requests were made and answered;
    /// the answers just did not advance the chain build. Three ways that
    /// happens, all reported the same because all three mean "AIA cannot
    /// help from here":
    ///
    /// - the response held no CA certificate, so nothing in it could be
    ///   an issuer — usually a misconfigured AIA pointing at a leaf;
    /// - every certificate in it was already pooled, which is what a
    ///   repository still publishing a stale CA generation looks like;
    /// - the response parsed to no certificates at all.
    ///
    /// This variant exists because the chain builder used to report all
    /// of the above as `FetchingDisabled`, which was untrue in a way that
    /// misdirects: an operator reads it as "my fetcher is switched off"
    /// and goes looking at configuration, when the fetcher is working and
    /// the repository is the problem.
    NoNewIssuer,

    /// The remote endpoint responded with a non-success HTTP status.
    ///
    /// Carries the numeric status code (e.g. `404`, `503`). Fired for
    /// 4xx and 5xx responses; 3xx redirects are followed transparently
    /// by the HTTP backend (e.g. `ureq`) and never surface here. A 2xx
    /// response is treated as success regardless of `Content-Type` —
    /// the raw body bytes are returned without MIME validation.
    ///
    /// Tuple variant for ergonomic pattern matching:
    ///
    /// ```
    /// # use pkix_aia::AiaError;
    /// let e = AiaError::HttpStatus(404);
    /// matches!(e, AiaError::HttpStatus(404));
    /// ```
    ///
    /// # The `Display` message does not say what class the code is in
    ///
    /// It renders "AIA fetch returned HTTP status 301" and nothing more,
    /// which a reader of a log line at 2am will reasonably wish said
    /// whether the redirect was followed. It cannot say so. Following
    /// redirects is each [`AiaFetcher`]'s own policy, and this is a
    /// trait anyone may implement: `pkix-aia-http`'s default does not
    /// follow and therefore surfaces 3xx here, but a different adapter
    /// may follow some and surface others for an unrelated reason. A
    /// message asserting "not followed" would be a guess about the
    /// caller's own code.
    ///
    /// What the code class means here is a property of the adapter, so
    /// it is documented per-adapter — the table above records
    /// `pkix-aia-http`'s behaviour — and the numeric status is passed
    /// through unembellished for a caller that wants to branch on it.
    HttpStatus(u16),

    /// The fetcher refused to load a response that exceeded its
    /// configured size cap.
    ///
    /// Adapters MUST cap response size — accepting arbitrary-size
    /// bytes from an untrusted endpoint is a denial-of-service
    /// vector. The cap is adapter-side configuration; this variant
    /// surfaces both the cap and the actual observed size so callers
    /// can decide whether to raise the cap or treat the response as
    /// hostile.
    ResponseTooLarge {
        /// Caller-side size limit, in bytes.
        limit: usize,
        /// Observed response size at the point the limit was
        /// exceeded, in bytes.
        actual: usize,
    },

    /// Fetched bytes did not parse as a DER-encoded X.509 certificate.
    ///
    /// The inner `String` is an adapter-side diagnostic suitable for
    /// logging. Parsing the bytes is the chain-build layer's job;
    /// when it fails, the adapter wraps the parse error into this
    /// variant so the chain-build layer can either skip this URI or
    /// surface a "no usable intermediate retrieved" failure.
    MalformedCertificate(String),

    /// The fetcher did not complete within its configured deadline.
    ///
    /// Unit variant — no diagnostic data beyond the variant tag.
    /// Adapters that need to surface per-URI timing details can
    /// extend the error type in their own adapter-specific result
    /// shape; the workspace trait surface keeps the timeout
    /// signal opaque.
    Timeout,

    /// A `caIssuers` URI used a scheme this fetcher cannot handle.
    ///
    /// The inner `String` contains the full offending URI as received
    /// (e.g. `"ldap://ca.example.com/cn=ca"`), not just the scheme.
    UriUnsupported(String),

    /// The fetcher refused to contact the destination named by a
    /// `caIssuers` URI under its destination policy (e.g. the host
    /// resolved to a loopback, private, or link-local address).
    ///
    /// caIssuers URIs are read from certificates that have not been
    /// validated yet, so a fetcher reachable by untrusted peers should
    /// refuse internal destinations (server-side request forgery). The
    /// inner `String` is an adapter-side diagnostic suitable for logging.
    DestinationNotAllowed(String),

    /// Lower-level transport I/O failure.
    ///
    /// Carries a free-form diagnostic for logs.
    ///
    /// # Why there is no error-kind field
    ///
    /// This variant previously carried a `kind: std::io::ErrorKind`
    /// alongside the message. That field was the only reason this `no_std`
    /// crate had a `std` feature at all, and the only reason it shipped a
    /// 170-line serde helper — `io::ErrorKind` does not derive `Serialize`
    /// upstream, and is `#[non_exhaustive]`, so round-tripping it needed a
    /// hand-written label table.
    ///
    /// It bought very little. Of the five places `pkix-aia-http` built this
    /// variant, four passed `ErrorKind::Other` — no information — and the
    /// fifth had a real kind that was already being rendered into the
    /// message. Nothing in the workspace matched on it. A field that is
    /// `Other` four times in five is not something a caller can act on, and
    /// this enum already carries two other diagnostics as plain strings:
    /// [`MalformedCertificate`](Self::MalformedCertificate) and
    /// [`DestinationNotAllowed`](Self::DestinationNotAllowed).
    ///
    /// An adapter holding a real error kind should render it into the
    /// message, which is where it was headed anyway.
    ///
    /// # There is no `From<std::io::Error>`, and there cannot be
    ///
    /// An adapter author will reach for `?` on an
    /// `io::Result` and find it does not work. The reason is
    /// structural rather than a judgement: this crate is `#![no_std]`
    /// with **no `std` feature** — see the crate-level "`no_std` and
    /// feature flags" section — so `std::io::Error` is not a type it
    /// can name, let alone implement a trait for. Adding the impl means
    /// adding a `std` feature, which is the thing removing this
    /// variant's `ErrorKind` field was done to avoid.
    ///
    /// What an adapter writes instead:
    ///
    /// ```ignore
    /// let bytes = read_it(uri).map_err(|e| AiaError::IoFailure(e.to_string()))?;
    /// ```
    ///
    /// `e.to_string()` is the right conversion and not a lossy
    /// shortcut: for an OS error it carries the kind's own text
    /// ("No such file or directory (os error 2)"), which is exactly
    /// what the removed field held in the one case out of five where it
    /// held anything.
    IoFailure(String),
}

// ---------------------------------------------------------------------------
// Display
// ---------------------------------------------------------------------------

impl core::fmt::Display for AiaError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::FetchingDisabled => f.write_str("AIA fetching is disabled"),
            Self::NoNewIssuer => f.write_str(
                "AIA fetch succeeded but produced no new candidate issuer \
                 (no CA certificate in the response, or all of them already known)",
            ),
            Self::HttpStatus(code) => write!(f, "AIA fetch returned HTTP status {code}"),
            Self::ResponseTooLarge { limit, actual } => write!(
                f,
                "AIA response exceeded size cap: limit {limit} bytes, observed {actual} bytes",
            ),
            Self::MalformedCertificate(msg) => {
                write!(f, "AIA-fetched bytes did not parse as a certificate: {msg}")
            }
            Self::Timeout => f.write_str("AIA fetch timed out"),
            Self::UriUnsupported(uri) => write!(f, "AIA URI scheme not supported: {uri}"),
            Self::DestinationNotAllowed(msg) => {
                write!(f, "AIA fetch destination not allowed: {msg}")
            }
            Self::IoFailure(diagnostic) => {
                write!(f, "AIA fetch I/O failure: {diagnostic}")
            }
        }
    }
}

impl core::error::Error for AiaError {}

// ---------------------------------------------------------------------------
// AiaFetcher trait
// ---------------------------------------------------------------------------

/// Trait for fetching certificate DER bytes by URI.
///
/// `AiaFetcher` is the seam where chain-build code asks an adapter to
/// resolve a `caIssuers` URI from
/// [RFC 5280 §4.2.2.1](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.2.1)
/// into the DER-encoded bytes of the referenced certificate.
///
/// # Contract
///
/// The trait is intentionally minimal: a single required method,
/// [`fetch`](Self::fetch), and a default-impl batch entry point,
/// [`batch_fetch`](Self::batch_fetch), that loops to `fetch`.
///
/// - **`&self` receiver.** Fetchers take `&self`, not `&mut self`.
///   This admits caching wrappers using interior mutability (e.g.
///   `core::cell::RefCell` for single-threaded scenarios,
///   `std::sync::Mutex` or `std::sync::RwLock` for shared concurrent
///   access) without the trait surface having to acknowledge them.
///   See the doctest below for a worked example.
///
/// - **Synchronous.** The core trait is synchronous. Async adapters
///   live in separate crates (e.g. a future async variant in
///   `pkix-aia-async`) and expose their own trait shape. Keeping
///   the core trait sync means the workspace stays runtime-agnostic
///   and avoids forcing every `pkix-chain` consumer to choose a
///   runtime.
///
/// - **Raw bytes, not parsed certificates.** Returns
///   `Result<Vec<u8>, AiaError>` of certificate DER. Parsing the
///   bytes into an `x509_cert::Certificate` is the chain-build
///   layer's job. The fetcher is a dumb-bytes-fetch surface; an
///   adapter that knows how to parse can still parse internally,
///   but the trait surface deliberately stays at the byte level so
///   parser failures can be classified one way (the consumer's
///   parse step) and transport failures another (this trait).
///
/// - **No timeout parameter.** Per-request timeouts are an adapter
///   concern, configured at construction time on the concrete
///   fetcher. The trait surface does not expose a deadline argument;
///   adapters that need one set it via their own builder API.
///
/// - **`batch_fetch` may pipeline.** The default-impl is a sequential
///   loop over `fetch`. Implementers MAY override `batch_fetch` to
///   pipeline requests (HTTP/2 multiplexing, connection-pool
///   parallelism, etc.) when doing so produces a real speedup.
///   The return shape is `Vec<Result<_, _>>` aligned by index with
///   `uris`: per-URI success/failure is preserved even when some
///   subset of the batch fails.
///
/// # Thread-safety expectation
///
/// `AiaFetcher` does not require `Send + Sync` as super-traits; that
/// would prevent legitimate single-threaded impls (e.g. `RefCell`-
/// backed caches). Implementers SHOULD be `Send + Sync` whenever
/// they can — chain-build code in `pkix-chain` calls fetchers
/// through `&dyn AiaFetcher`, and trait objects stored in a
/// `Verifier` shared across threads require `Send + Sync` to be
/// useful in concurrent server code. When this is the intent,
/// declare the bound at the use site (e.g. `&'a dyn AiaFetcher`
/// with an inner type that is auto-`Send + Sync`, or
/// `Arc<dyn AiaFetcher + Send + Sync>` for owned trait objects).
///
/// # Errors
///
/// All failure modes surface through [`AiaError`]. See its
/// per-variant rustdoc for adapter semantics.
///
/// # Example: caching wrapper
///
/// The `&self` receiver admits cache layering without any change
/// to the trait surface. The example below wraps any
/// [`AiaFetcher`] in a memoizing cache keyed by URI. It uses
/// `alloc::collections::BTreeMap` and `core::cell::RefCell` for
/// portability across `no_std + alloc` targets; production code
/// targeting `std` should prefer `std::sync::Mutex<HashMap<_, _>>`
/// (which is `Sync`) for shared concurrent access.
///
/// ```
/// extern crate alloc;
///
/// use alloc::collections::BTreeMap;
/// use alloc::string::{String, ToString};
/// use alloc::vec::Vec;
/// use core::cell::RefCell;
///
/// use pkix_aia::{AiaError, AiaFetcher};
///
/// /// Caching wrapper over any [`AiaFetcher`]. URIs already in the
/// /// cache return the stored result without delegating to the
/// /// inner fetcher. The inner result — success or failure — is
/// /// what gets cached; the wrapper treats every `AiaError` as
/// /// "the inner fetcher said no for this URI" and records it,
/// /// which is appropriate for callers who don't want to retry
/// /// fast-failing URIs.
/// ///
/// /// Caching EVERY error is what makes this an example rather than
/// /// a recommendation. [`AiaError::FetchingDisabled`] is the one to
/// /// think about: it does not describe the URI at all, it describes
/// /// the fetcher's own state. A deployment that turns fetching off
/// /// behind a kill switch and later turns it back on would find
/// /// every URI tried while it was off still answering
/// /// `FetchingDisabled` from the cache, with nothing to invalidate
/// /// against — the URIs never changed. The same argument applies
/// /// more weakly to [`AiaError::Timeout`], which describes a moment
/// /// rather than a URI.
/// ///
/// /// A real cache usually wants to store successes and a narrow set
/// /// of durable failures — a 404 or an unsupported scheme will not
/// /// change on retry — and let the rest fall through.
/// pub struct CachingFetcher<F: AiaFetcher> {
///     inner: F,
///     cache: RefCell<BTreeMap<String, Result<Vec<u8>, AiaError>>>,
/// }
///
/// impl<F: AiaFetcher> CachingFetcher<F> {
///     pub fn new(inner: F) -> Self {
///         Self { inner, cache: RefCell::new(BTreeMap::new()) }
///     }
/// }
///
/// impl<F: AiaFetcher> AiaFetcher for CachingFetcher<F> {
///     fn fetch(&self, uri: &str) -> Result<Vec<u8>, AiaError> {
///         // Interior mutability via `RefCell` keeps `fetch` on
///         // `&self`. The trait surface never sees the borrow.
///         if let Some(cached) = self.cache.borrow().get(uri) {
///             return cached.clone();
///         }
///         let fresh = self.inner.fetch(uri);
///         self.cache.borrow_mut().insert(uri.to_string(), fresh.clone());
///         fresh
///     }
/// }
///
/// // Demonstration: a stub inner fetcher and a single cached call.
/// struct AlwaysDisabled;
/// impl AiaFetcher for AlwaysDisabled {
///     fn fetch(&self, _uri: &str) -> Result<Vec<u8>, AiaError> {
///         Err(AiaError::FetchingDisabled)
///     }
/// }
///
/// let cache = CachingFetcher::new(AlwaysDisabled);
/// // First call: delegates to the inner fetcher and records the result.
/// assert_eq!(cache.fetch("http://ca.example/ca.crt"),
///            Err(AiaError::FetchingDisabled));
/// // Second call: returns the cached failure, no inner delegation.
/// assert_eq!(cache.fetch("http://ca.example/ca.crt"),
///            Err(AiaError::FetchingDisabled));
/// ```
pub trait AiaFetcher {
    /// Fetch the certificate object at `uri`.
    ///
    /// Returns the raw response bytes on success. Per RFC 5280
    /// §4.2.2.1 these are either a single DER certificate or a
    /// certs-only CMS message; parsing them is the caller's job
    /// (`pkix-chain` accepts both).
    ///
    /// # Security
    ///
    /// `uri` comes from a certificate that has not been validated yet,
    /// so any party able to present a certificate chooses it. Network
    /// implementations should apply a destination policy (refuse
    /// loopback, private and link-local targets; do not follow
    /// redirects) and per-request timeouts; `pkix-aia-http`'s default
    /// fetcher does both.
    ///
    /// An implementation must not validate with an AIA-enabled
    /// verifier. A `caIssuers` URI may be `https`, which makes the
    /// fetch a TLS handshake and therefore a second path validation
    /// with fetches of its own. `pkix-chain`'s `AiaConfig` bounds the
    /// fetch rounds within one validation and not across that nesting,
    /// so its default of `AIA_MAX_DEPTH` composes to that many levels
    /// raised to the nesting depth, and nothing in this workspace sees
    /// the levels. The cap exists because unbounded AIA chasing is
    /// ours to refuse rather than the certificate author's to be
    /// trusted about; routing a fetcher's own TLS through an
    /// AIA-enabled verifier hands that decision back. Public CAs
    /// publish `caIssuers` over plain `http` so the question does not
    /// arise in the web PKI, but the URI comes from the unvalidated
    /// certificate and nothing here refuses `https`.
    ///
    /// # Errors
    ///
    /// All failure modes surface through [`AiaError`]:
    ///
    /// - [`AiaError::FetchingDisabled`] for fetchers that are
    ///   intentionally off (e.g. `NoAiaFetcher`, planned at
    ///   PKIX-zkjb.4).
    /// - [`AiaError::UriUnsupported`] for URIs whose scheme this
    ///   fetcher does not handle.
    /// - [`AiaError::DestinationNotAllowed`] for URIs whose target the
    ///   fetcher's destination policy refuses.
    /// - [`AiaError::HttpStatus`], [`AiaError::Timeout`],
    ///   [`AiaError::ResponseTooLarge`], or
    ///   [`AiaError::IoFailure`] for transport-level
    ///   issues.
    /// - [`AiaError::MalformedCertificate`] if the adapter
    ///   pre-parsed the response and the bytes do not look like a
    ///   DER certificate. Adapters that return the bytes verbatim
    ///   leave that classification to the caller.
    ///
    /// # This is the place to log a failure
    ///
    /// An implementation sees every failure, and sees `uri` alongside
    /// the error. A consumer of the result does not: a chain build that
    /// tries several URIs reduces them to one error by the time it
    /// returns, and that error carries no URI at all. `pkix-chain`'s
    /// `Error::Aia` holds whichever attempt happened to fail last,
    /// which is neither the most severe nor the most diagnostic.
    ///
    /// So a deployment that wants to know why AIA did not complete
    /// should record it here, where the pairing is still intact, rather
    /// than expect it back from the error. A fetcher that wraps another
    /// one and logs on the way through is a few lines; the caching
    /// example above has the shape.
    ///
    /// # `Vec<u8>` means a caching wrapper copies on every hit
    ///
    /// The return type is owned, so a wrapper holding responses cannot
    /// hand out a borrow: it clones, and a multi-KiB certificate
    /// response is memcpy'd once per cache hit. Storing `Rc<Vec<u8>>`
    /// internally does not avoid it — the trait still demands a
    /// `Vec<u8>`, so the copy happens at this boundary rather than in
    /// the map.
    ///
    /// Left as it is on purpose. Changing the signature — to
    /// `Arc<[u8]>`, to a `Cow`, or to an associated type — breaks every
    /// implementor of a public trait, and the cost it would buy is a
    /// memcpy of a few kilobytes against the signature verification
    /// that same response exists to enable. If a profile ever shows
    /// this mattering, the number to compare it against is one RSA
    /// verification, not zero.
    fn fetch(&self, uri: &str) -> Result<Vec<u8>, AiaError>;

    /// Fetch multiple URIs in a single call.
    ///
    /// Returns a `Vec` aligned with `uris` by index: the `i`-th
    /// entry is the result for `uris[i]`. Per-URI success or
    /// failure is preserved.
    ///
    /// The default-impl is a sequential loop over [`fetch`](Self::fetch).
    /// Implementers MAY override this to pipeline requests
    /// (HTTP/2 multiplexing, connection-pool parallelism, etc.)
    /// when their transport supports it; the loop is the floor,
    /// not the ceiling.
    ///
    /// Adapters that fail the entire batch on the first error
    /// SHOULD instead return `Err(...)` in the relevant slot and
    /// continue processing remaining URIs. Whole-batch atomic
    /// failure is not a contract anyone relies on; per-URI errors
    /// are what callers act on.
    fn batch_fetch(&self, uris: &[&str]) -> Vec<Result<Vec<u8>, AiaError>> {
        uris.iter().map(|uri| self.fetch(uri)).collect()
    }
}

// ---------------------------------------------------------------------------
// NoAiaFetcher — zero-cost default
// ---------------------------------------------------------------------------

/// Zero-cost [`AiaFetcher`] default that never fetches.
///
/// Every call to [`fetch`](Self::fetch) returns
/// [`AiaError::FetchingDisabled`]; [`batch_fetch`](AiaFetcher::batch_fetch)
/// returns a `Vec` of the same error, one per input URI. Never
/// panics; performs no I/O; performs no allocation beyond what the
/// `Err` discriminant requires (the [`AiaError::FetchingDisabled`]
/// variant carries no payload).
///
/// `NoAiaFetcher` is the default placeholder in
/// `pkix-chain::Verifier<'a, V, R, A = NoAiaFetcher>` (PKIX-zkjb.9,
/// planned). Callers who do not want AIA fetching wired up — the
/// historical "caller supplies the complete chain" semantics — can
/// use it directly, and consumers who later opt into real fetching
/// simply pass a different `A: AiaFetcher` impl.
///
/// # Example
///
/// ```
/// use pkix_aia::{AiaError, AiaFetcher, NoAiaFetcher};
///
/// let fetcher = NoAiaFetcher;
///
/// // Single fetch returns `FetchingDisabled` regardless of URI.
/// assert_eq!(
///     fetcher.fetch("http://ca.example/intermediate.crt"),
///     Err(AiaError::FetchingDisabled),
/// );
///
/// // Batch returns one `FetchingDisabled` per URI in input order.
/// let batch = fetcher.batch_fetch(&[
///     "http://ca.example/a.crt",
///     "http://ca.example/b.crt",
/// ]);
/// assert_eq!(batch.len(), 2);
/// assert!(batch.iter().all(|r| matches!(r, Err(AiaError::FetchingDisabled))));
/// ```
///
/// # Why `Copy` is intentional
///
/// `NoAiaFetcher` is a zero-sized type with a `Copy + Clone` derive.
/// Callers can pass it by value to APIs that take ownership without
/// thinking about ownership semantics. The zero-sized struct
/// compiles down to nothing; there is no monomorphization or
/// runtime cost beyond the `Err` discriminant write.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct NoAiaFetcher;

impl AiaFetcher for NoAiaFetcher {
    fn fetch(&self, _uri: &str) -> Result<Vec<u8>, AiaError> {
        Err(AiaError::FetchingDisabled)
    }
    // `batch_fetch` deliberately uses the trait's default-impl.
    // Overriding to short-circuit (return a single allocation of N
    // identical `FetchingDisabled` errors without N function calls)
    // is not worth the extra surface area: the default-impl already
    // produces the correct shape and the cost is one tiny Err per
    // URI, not a real workload.
}

// ---------------------------------------------------------------------------
// Send + Sync invariant (AGENTS.md non-negotiable #6 / PKIX-2l0v.2)
// ---------------------------------------------------------------------------

// Compile-time assertion that the public types are `Send + Sync`.
// A future field that breaks this invariant (e.g. an `Rc<T>` or
// raw-pointer field on `AiaError`) fails the workspace build
// immediately, not a runtime test. Pattern is the workspace
// standard recorded in memory
// `send-sync-invariant-in-pkix-workspace-pkix-2l0v`.
const _: fn() = || {
    fn _assert_send_sync<T: Send + Sync>() {}
    _assert_send_sync::<AiaError>();

    // Unconditional via core::error::Error. This used to read "the `std`
    // feature still gates the IoFailure variant, but no longer the Error
    // impl", which has been wrong since the feature was removed: there is
    // no `std` feature, and `IoFailure` carries no cfg. Both halves of
    // the enum are unconditional now.
    fn _assert_error<E: core::error::Error>() {}
    _assert_error::<AiaError>();
    _assert_send_sync::<NoAiaFetcher>();
};

// ---------------------------------------------------------------------------
// Inline tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn display_fetching_disabled() {
        assert_eq!(
            AiaError::FetchingDisabled.to_string(),
            "AIA fetching is disabled"
        );
    }

    #[test]
    fn display_http_status() {
        assert_eq!(
            AiaError::HttpStatus(503).to_string(),
            "AIA fetch returned HTTP status 503"
        );
    }

    #[test]
    fn display_response_too_large() {
        assert_eq!(
            AiaError::ResponseTooLarge {
                limit: 65_536,
                actual: 131_072,
            }
            .to_string(),
            "AIA response exceeded size cap: limit 65536 bytes, observed 131072 bytes",
        );
    }

    #[test]
    fn display_malformed_certificate() {
        assert_eq!(
            AiaError::MalformedCertificate("expected SEQUENCE got SET".into()).to_string(),
            "AIA-fetched bytes did not parse as a certificate: expected SEQUENCE got SET",
        );
    }

    #[test]
    fn display_timeout() {
        assert_eq!(AiaError::Timeout.to_string(), "AIA fetch timed out");
    }

    #[test]
    fn display_uri_unsupported() {
        assert_eq!(
            AiaError::UriUnsupported("ldap://ca.example.com".into()).to_string(),
            "AIA URI scheme not supported: ldap://ca.example.com",
        );
    }

    #[test]
    fn display_io_failure() {
        let e = AiaError::IoFailure("connection refused by 10.0.0.1:443".into());
        assert_eq!(
            e.to_string(),
            "AIA fetch I/O failure: connection refused by 10.0.0.1:443"
        );
    }

    #[test]
    fn clone_and_eq_unit_variants() {
        assert_eq!(
            AiaError::FetchingDisabled,
            AiaError::FetchingDisabled.clone()
        );
        assert_eq!(AiaError::Timeout, AiaError::Timeout.clone());
    }

    #[test]
    fn clone_and_eq_carrying_variants() {
        let a = AiaError::HttpStatus(404);
        assert_eq!(a, a.clone());
        let b = AiaError::ResponseTooLarge {
            limit: 1024,
            actual: 2048,
        };
        assert_eq!(b, b.clone());
        let c = AiaError::MalformedCertificate("parse error at offset 7".into());
        assert_eq!(c, c.clone());
        let d = AiaError::UriUnsupported("ldap".into());
        assert_eq!(d, d.clone());
    }

    #[test]
    fn distinct_variants_are_not_equal() {
        assert_ne!(AiaError::FetchingDisabled, AiaError::Timeout);
        assert_ne!(AiaError::HttpStatus(404), AiaError::HttpStatus(503));
        assert_ne!(
            AiaError::UriUnsupported("ldap".into()),
            AiaError::UriUnsupported("file".into()),
        );
    }

    #[test]
    fn io_failure_clone_and_eq() {
        let a = AiaError::IoFailure("deadline exceeded".into());
        assert_eq!(a, a.clone());
        let b = AiaError::IoFailure("different message".into());
        assert_ne!(a, b);
    }

    // -----------------------------------------------------------------------
    // AiaFetcher trait
    // -----------------------------------------------------------------------

    use alloc::vec;
    use core::cell::Cell;

    /// Test-only fetcher that records every URI it is asked about
    /// and returns a deterministic per-URI result. Demonstrates
    /// that `&self` is sufficient for non-trivial impls.
    struct RecordingFetcher {
        /// Increments on every call to `fetch`. Demonstrates &self
        /// interior mutability via `Cell` without a Mutex.
        call_count: Cell<usize>,
    }

    impl RecordingFetcher {
        fn new() -> Self {
            Self {
                call_count: Cell::new(0),
            }
        }
    }

    impl AiaFetcher for RecordingFetcher {
        fn fetch(&self, uri: &str) -> Result<Vec<u8>, AiaError> {
            self.call_count.set(self.call_count.get() + 1);
            // Echo the URI bytes back as the "DER" — not a real
            // certificate, but the trait surface is byte-level so
            // any deterministic mapping is sufficient for behavioural
            // tests.
            if uri.starts_with("http://") || uri.starts_with("https://") {
                Ok(uri.as_bytes().to_vec())
            } else {
                Err(AiaError::UriUnsupported(uri.into()))
            }
        }
    }

    #[test]
    fn fetch_records_each_call() {
        let f = RecordingFetcher::new();
        let r = f.fetch("http://ca.example/ca.crt").expect("ok");
        assert_eq!(r, b"http://ca.example/ca.crt".to_vec());
        assert_eq!(f.call_count.get(), 1);

        let _ = f.fetch("http://ca.example/ca.crt");
        let _ = f.fetch("http://ca.example/ca.crt");
        assert_eq!(f.call_count.get(), 3);
    }

    #[test]
    fn fetch_classifies_unsupported_scheme() {
        let f = RecordingFetcher::new();
        let r = f.fetch("ldap://ca.example/cn=ca");
        assert_eq!(
            r,
            Err(AiaError::UriUnsupported("ldap://ca.example/cn=ca".into())),
        );
        assert_eq!(f.call_count.get(), 1);
    }

    #[test]
    fn batch_fetch_default_impl_iterates_each_uri() {
        let f = RecordingFetcher::new();
        let uris: &[&str] = &[
            "http://ca.example/a.crt",
            "ldap://ca.example/b",
            "https://ca.example/c.crt",
        ];
        let results = f.batch_fetch(uris);
        assert_eq!(results.len(), 3);
        assert_eq!(results[0], Ok(b"http://ca.example/a.crt".to_vec()));
        assert_eq!(
            results[1],
            Err(AiaError::UriUnsupported("ldap://ca.example/b".into())),
        );
        assert_eq!(results[2], Ok(b"https://ca.example/c.crt".to_vec()));
        // Default-impl is sequential: one call per URI.
        assert_eq!(f.call_count.get(), 3);
    }

    #[test]
    fn batch_fetch_empty_input_returns_empty_output() {
        let f = RecordingFetcher::new();
        let empty: &[&str] = &[];
        let results = f.batch_fetch(empty);
        assert!(results.is_empty());
        // No calls should have happened.
        assert_eq!(f.call_count.get(), 0);
    }

    #[test]
    fn batch_fetch_preserves_order() {
        // Per-index alignment is part of the trait contract. A
        // pipelining override MUST preserve this ordering.
        let f = RecordingFetcher::new();
        let uris: &[&str] = &["http://a", "http://b", "http://c"];
        let results = f.batch_fetch(uris);
        let expected = vec![
            Ok(b"http://a".to_vec()),
            Ok(b"http://b".to_vec()),
            Ok(b"http://c".to_vec()),
        ];
        assert_eq!(results, expected);
    }

    /// A trivially-overridden `batch_fetch` that records its
    /// invocation count. Verifies overrides take precedence over
    /// the default-impl.
    struct OverriddenBatchFetcher {
        batch_calls: Cell<usize>,
    }

    impl AiaFetcher for OverriddenBatchFetcher {
        fn fetch(&self, _uri: &str) -> Result<Vec<u8>, AiaError> {
            // Should never be called by tests below; if it is, the
            // override didn't dispatch.
            unreachable!("override should not delegate to fetch")
        }

        fn batch_fetch(&self, uris: &[&str]) -> Vec<Result<Vec<u8>, AiaError>> {
            self.batch_calls.set(self.batch_calls.get() + 1);
            uris.iter().map(|_| Err(AiaError::Timeout)).collect()
        }
    }

    #[test]
    fn batch_fetch_override_takes_precedence() {
        let f = OverriddenBatchFetcher {
            batch_calls: Cell::new(0),
        };
        let results = f.batch_fetch(&["http://a", "http://b"]);
        assert_eq!(results.len(), 2);
        assert_eq!(results[0], Err(AiaError::Timeout));
        assert_eq!(results[1], Err(AiaError::Timeout));
        assert_eq!(f.batch_calls.get(), 1);
    }

    // -----------------------------------------------------------------------
    // NoAiaFetcher
    // -----------------------------------------------------------------------

    #[test]
    fn no_aia_fetcher_fetch_returns_fetching_disabled_for_any_uri() {
        let f = NoAiaFetcher;
        // Every URI shape resolves to the same FetchingDisabled
        // error: HTTP, HTTPS, schemes the trait understands, schemes
        // it doesn't, and the empty string.
        for uri in [
            "http://ca.example/ca.crt",
            "https://ca.example/ca.crt",
            "ldap://ca.example/cn=ca",
            "file:///etc/ssl/ca.pem",
            "",
        ] {
            assert_eq!(
                f.fetch(uri),
                Err(AiaError::FetchingDisabled),
                "fetch({uri:?})",
            );
        }
    }

    #[test]
    fn no_aia_fetcher_batch_fetch_returns_fetching_disabled_per_uri() {
        let f = NoAiaFetcher;
        let uris: &[&str] = &[
            "http://ca.example/a.crt",
            "http://ca.example/b.crt",
            "http://ca.example/c.crt",
        ];
        let results = f.batch_fetch(uris);
        assert_eq!(results.len(), 3);
        for (i, result) in results.iter().enumerate() {
            assert_eq!(
                *result,
                Err(AiaError::FetchingDisabled),
                "batch_fetch index {i}",
            );
        }
    }

    #[test]
    fn no_aia_fetcher_batch_fetch_empty_input() {
        let f = NoAiaFetcher;
        let empty: &[&str] = &[];
        let results = f.batch_fetch(empty);
        assert!(results.is_empty());
    }

    #[test]
    fn no_aia_fetcher_is_zero_sized() {
        // Zero-sized type contract is part of the rustdoc; pin it
        // as a compile-time invariant. Any future field added to
        // `NoAiaFetcher` (even a `PhantomData`-with-bound) fails
        // this test.
        assert_eq!(core::mem::size_of::<NoAiaFetcher>(), 0);
    }

    #[test]
    fn no_aia_fetcher_derives_default() {
        // `Default` is part of the surface — callers using
        // `Default::default()` in generic contexts (e.g. an
        // `A: AiaFetcher + Default` bound) get the same zero-cost
        // unit value.
        let f: NoAiaFetcher = Default::default();
        assert_eq!(f.fetch("http://x"), Err(AiaError::FetchingDisabled));
    }

    #[test]
    fn no_aia_fetcher_is_copy() {
        // `Copy`: callers can pass `NoAiaFetcher` by value without
        // ownership friction. `Copy` implies `Clone`, so both
        // derives are exercised here. Both produce identical
        // behaviour because the type is zero-sized.
        let a = NoAiaFetcher;
        let b = a;
        // After the move-by-copy above, `a` is still usable —
        // that's the Copy semantics this test pins.
        assert_eq!(a.fetch("http://x"), Err(AiaError::FetchingDisabled));
        assert_eq!(b.fetch("http://x"), Err(AiaError::FetchingDisabled));
    }
}
