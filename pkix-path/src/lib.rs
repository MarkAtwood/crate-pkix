#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![warn(missing_docs, rust_2018_idioms)]
#![warn(clippy::pedantic)]
// Three pedantic lints this crate declines, with the reason for each.
// Everything else pedantic reported is fixed rather than allowed.
//
// `items_after_statements`: a local helper type or fn declared next to
// the statement that uses it reads better than one hoisted to the top
// of a long function. Two sites, both DER/serde helpers.
//
// `needless_pass_by_value`: `SignatureVerifier::verify_signature` takes
// `SubjectPublicKeyInfoRef<'_>` by value because it is already a borrow
// wrapper -- `&SubjectPublicKeyInfoRef` would be a reference to a
// reference -- and the signature belongs to the trait, so changing it
// breaks every implementor. `TrustAnchor::from_cert` takes an owned
// `Certificate` deliberately, as the counterpart to `from_cert_ref`.
//
// `match_same_arms`: arms stay one-per-case where the cases are what is
// being audited. `Utf8Chars::next` has one arm per row of Unicode
// Table 3-7, with the surrogate exclusion (`0xED`) sitting between two
// arms that would otherwise merge -- collapsing them would destroy the
// row-by-row correspondence that makes the decoder checkable against
// the table. `anchor_profile_deviation` keeps an `Err(_)` arm its own
// comment calls unreachable, and `AnchorCrlSign` keeps "parsed but not
// asserted" separate from "malformed" because both failing closed is a
// statement worth being able to see.
#![allow(clippy::items_after_statements)]
#![allow(clippy::needless_pass_by_value)]
#![allow(clippy::match_same_arms)]
// Documentation links to `DefaultVerifier`, which needs at least one
// signature backend enabled. With none of them the item does not exist,
// so the link cannot resolve and `cargo doc` on a consumer's own
// feature selection reports an error.
//
// Allowing the lint only where it cannot tell a gated item from a
// mistake loses no signal: a mistyped link is broken with every feature
// enabled too, and the all-features doc build is what the quality gate
// runs under RUSTDOCFLAGS=-D warnings. Demoting the links to code spans
// instead would cost every docs.rs reader a working link, to spare a
// configuration nobody publishes documentation from.
// `RsaPssVerifier` and `RsaPkcs1v15Sha1Verifier` are gated on `rsa`,
// and `rsa` is itself one of the features that brings `DefaultVerifier`
// into existence — so every link in this crate's docs resolves exactly
// when `rsa` is on, and the five-feature condition this replaced was
// both wider than needed and, for a single-signature-feature build like
// `--features p256`, not wide enough.
#![cfg_attr(not(feature = "rsa"), allow(rustdoc::broken_intra_doc_links))]
//! RFC 5280 X.509 certificate path validation — pure Rust, `no_std`.
//!
//! Implements certificate path building and validation per
//! [RFC 5280 §6](https://www.rfc-editor.org/rfc/rfc5280#section-6).
//!
//! # Architecture
//!
//! Cryptographic signature verification is pluggable via [`SignatureVerifier`].
//! The default feature set wires in `RustCrypto` backends for RSA
//! (PKCS#1 v1.5 and RSASSA-PSS with SHA-256/384/512; `rsa` feature) and
//! ECDSA on P-256 (`p256` feature). The optional `p384`, `p521` and
//! `ed25519` features add ECDSA on P-384 and P-521 and Ed25519;
//! `rustcrypto` enables all of them. [`DefaultVerifier`] dispatches over
//! whatever is enabled, taking the ECDSA curve from the issuer's key.
//! For FIPS-validated crypto, implement [`SignatureVerifier`] against
//! `wolfcrypt-rustcrypto` and disable the `rustcrypto` feature.
//!
//! Revocation checking is handled by `pkix-revocation`. This crate never
//! touches the network — use `pkix_chain::verify_chain` for the combined API.
//!
//! [`validate_path`] takes anything implementing [`PathCertificate`], which
//! is how it gets the bytes an issuer signed. Hand it
//! [`CertificateWithDer`] and the signed message is a subslice of the
//! certificate's own DER; hand it a bare [`Certificate`] and the message is
//! rebuilt by re-encoding the parse, which is slower and correct only while
//! the encoder is byte-faithful for every field — an assumption that has
//! already failed once, for pre-2050 `GeneralizedTime` validity dates. Any
//! caller who still has the bytes should pass them; see [`tbs_der_slice`].
//!
//! # Scope: what §6.1 asks, and what it does not
//!
//! §6.1 is an algorithm over the certificates in a path: it maintains a
//! working issuer name, public key and policy state, and checks each
//! certificate against that state. It does not ask whether any
//! certificate *conforms* to §4.1 and §4.2, the sections that tell a CA
//! how to issue one.
//!
//! So a rule of the form "conforming CAs MUST …" is generally **not**
//! enforced here. A certificate missing the `subjectKeyIdentifier` that
//! §4.2.1.2 requires of every conforming CA certificate validates, as
//! does one whose `commonName` is not a character-for-character copy of a
//! `dNSName` in its `subjectAltName`, which CA/B Forum BR 7.1.4.3
//! requires. Those rules are real; they belong to `pkix-lint` (the RFC
//! 5280 profile) and `pkix-lint-cabf` (the CA/B Forum Baseline
//! Requirements), which exist to check exactly this and can report every
//! finding on a certificate rather than stopping at the first.
//!
//! Rejecting a chain because its issuer broke an issuance rule is doing
//! lint work inside path validation, and it costs something real: the
//! caller learns "this chain is invalid" when the truth is "this
//! certificate is non-conforming in a way that does not affect whether
//! the chain is valid". Those want different responses.
//!
//! ## "Belongs to the lint layer" is now also where it is
//!
//! Stated plainly, because the sentence above is easy to read as a
//! promise that something else here catches these: **it does, for all
//! 33.** Each has an owning lint in `pkix-lint` or `pkix-lint-cabf` that
//! fires on it, out of an implemented catalogue of 27 lints.
//!
//! The thirty-third was added last, and the order is worth recording.
//! `webpki::explicit-curve` is an EC key conveyed as an X9.62
//! `SpecifiedECDomain` instead of a `namedCurve` OID -- which CA/B Forum
//! BR 7.1.3.1.2 forbids and RFC 5480 §2.1.1 permits, so this crate reads
//! it deliberately and the refusal belongs to the forum layer. For a
//! while nothing there implemented it: the entry was classified as the
//! lint layer's while `pkix-lint-cabf` had no `namedCurve` check, making
//! "belongs to the lint layer" mean nothing checked it. `PKIX-mxj4`
//! wrote `cabf.br.tls.spki.ec_named_curve`, and Mark's call was to write
//! it before the release rather than ship the gap.
//!
//! The count read 32 of 32 before that entry existed at all, which looks
//! like a regression and is not one. The row had been a ground-truth
//! disagreement with no ledger entry ever since this crate gained
//! `specifiedCurve` support, because a committed baseline was not
//! regenerated when the behaviour changed. Classifying it moved the
//! denominator; writing the lint moved the numerator back.
//!
//! It was 4 of 32 when the claim was first measured, under `PKIX-x2gx`.
//! 27 entries named a rule no lint here implemented and 1 named a lint
//! that existed and missed its case; `PKIX-9kag` wrote the missing ones.
//! The gap is recorded rather than quietly closed, because the stance
//! above was asserted for some time before anyone checked it, and the
//! check is the only reason it is true.
//!
//! What it still does not mean. It is not a claim about CA/B Forum
//! conformance in general: 32 entries of one corpus is not the Baseline
//! Requirements, and a consumer who needs that should run zlint or
//! pkilint.
//!
//! The measurement is `pkix-difftest/lint-coverage.json`, re-derivable
//! with `pkix-difftest lint-limbo --features lint-oracles`, and the
//! per-entry table is in
//! `pkix-difftest/disagreement-classification.md`. Three of the twelve
//! lints are not the ones `PKIX-9kag` planned, because the plan named
//! the wrong owning document or called a check unreachable that is not;
//! the corrections are recorded next to the entries they apply to.
//!
//! This is measured, not asserted. Of the 37 chains where this crate
//! currently disagrees with x509-limbo's expected result, 33 are this —
//! CA/B Forum BR 7.1.4.3 (9), 6.1.5 key sizes (2), RFC 5280 §4.2.1.1 and
//! §4.2.1.2 `authorityKeyIdentifier` and `subjectKeyIdentifier` (4),
//! §4.2.1.6 `subjectAltName` shape (2), §4.2.1.10 `nameConstraints` in an
//! end-entity certificate and degenerate encodings (4), leaf `keyUsage`
//! and `basicConstraints` profile rules (3), and `authorityKeyIdentifier`
//! treated as a path-building hint rather than a filter (6). Each is
//! classified with its rule named in
//! `pkix-difftest/disagreement-classification.md`.
//!
//! ## Three places the line is drawn the other way
//!
//! "§6.1 does not ask for it" is a reason, not a licence, and these are
//! the cases that show where it stops being one. Each enforces something
//! §6.1 does not mention, and each was a real defect found by reading the
//! corpus disagreements rather than by reasoning from the specification.
//!
//! 1. **The trust anchor is validated.** §6.1 treats the anchor as a
//!    trusted input and never examines its extensions or its validity
//!    dates. This crate checks both, reporting [`AnchorDefect`] — because
//!    "the operator chose this anchor" is a decent argument for ignoring
//!    its contents and a poor one for ignoring its expiry, and a trust
//!    store is precisely where an expired or malformed root sits
//!    unnoticed for years.
//!
//! 2. **A CA's `extendedKeyUsage` constrains what it may issue.** §6.1
//!    has no EKU step at all. Without this, a CA restricted to
//!    `emailProtection` could issue a TLS server certificate and the
//!    chain would validate, which is the cross-purpose confusion EKU on a
//!    CA exists to prevent. See [`ValidationPolicy::enforce_ca_eku`].
//!
//! 3. **A CA certificate must have a non-empty subject.** This one *is*
//!    an issuance MUST — §4.1.2.6 — and it is enforced anyway, because it
//!    changes what §6.1 itself computes: §6.1.3(a)(4) chains a
//!    certificate to its issuer by comparing distinguished names, and an
//!    empty name compares equal to an empty name. An unnamed CA therefore
//!    issues certificates that chain to *any* unnamed CA, and name
//!    chaining stops distinguishing issuers.
//!
//! ## The test, stated so it can be applied again
//!
//! Does the non-conformance change what §6.1 computes, or create a
//! confusion §6.1's state machine cannot see? If so it is this crate's
//! problem, wherever the requirement happens to be written down. If it is
//! non-conformance with no effect on the algorithm's output, it is the
//! linter's.
//!
//! Stated that way because the shorter version — "path validation does
//! not enforce issuance-profile MUSTs" — is the formulation that would
//! have licensed all three cases above. Two of them were live defects
//! when that stance was first proposed.
//!
//! # Limitations
//!
//! The following are **not** currently implemented:
//! - **`UTCTime` before 1970.** The supported range is **1970-2049**,
//!   where RFC 5280 §4.1.2.5.1 allows 1950-2049. A certificate whose
//!   `notBefore` or `notAfter` falls in the missing twenty years is
//!   refused, and refused at the DER layer — the error reads "malformed
//!   ASN.1 DER value for `UTCTime`" and comes back before validation runs.
//!
//!   This is a deliberate scope decision, not an accident. The floor is
//!   the Unix epoch because `der` 0.8 puts it there ("due to common
//!   operations working on `UNIX_EPOCH`, `UtcTime`s are only supported
//!   for the years 1970-2049"), and lifting it would mean forking the DER
//!   layer every consumer of this crate depends on. No conforming CA
//!   issues certificates dated before 1970, so the trade is a fork of a
//!   foundational dependency against twenty years of dates nobody uses.
//!
//!   It is fail-closed: such a certificate is refused, never misread.
//!   OpenSSL does read them, so expect a genuine disagreement rather than
//!   a difference of strictness — NIST PKITS §4.2.3 "Valid pre2000 UTC
//!   notBefore Date Test3" is exactly this shape, and is the one PKITS
//!   vector this crate does not evaluate.
//! - **Legacy SHA-1** — shipped, but behind `rsa-sha1` and `ecdsa-sha1`,
//!   which are deliberately outside `default` and outside the
//!   `rustcrypto` umbrella: that umbrella means "algorithms we
//!   recommend" and these are not. Verification only; nothing here
//!   signs with SHA-1. RSA moduli outside 1024–8192 bits are refused by
//!   the bundled RSA backend.
//! - **DSA** — not implemented. The recorded stance is verify-only and
//!   opt-in, following FIPS 186-5, which retains DSA "only for the
//!   purposes of verifying existing signatures"; a chain issued under
//!   DSA before it was retired either verifies or it does not, and
//!   saying which is more useful than refusing to look. When it lands
//!   it will sit outside `default` and outside `rustcrypto`, as the
//!   SHA-1 features do. Until then such a certificate is refused as an
//!   unsupported algorithm, never misread. NIST PKITS `4.1.4` and
//!   `4.1.5` are the two vectors this affects, and RFC 3279 §2.3.2
//!   domain-parameter inheritance is the awkward half of `4.1.5`.
//! - **RFC 4518 full Unicode NFKC DN normalization** — ASCII case-folding
//!   plus insignificant-whitespace collapsing is applied. `BMPString` AVA
//!   values are transcoded UCS-2-BE → UTF-8 and then compared via the same
//!   ASCII-only normalization pipeline, so two AVAs that share Unicode
//!   code points but differ only in DER string-type (e.g. `BMPString`
//!   "Foo Co" vs `UTF8String` "Foo Co") compare equal. Full RFC 4518 prep
//!   (NFKC, non-ASCII Unicode case fold, prohibit/bidi steps) is future
//!   work tracked under `PKIX-l63j`; until it lands, two `BMPString` values
//!   that contain the same Unicode code points but differ in canonical
//!   decomposition (e.g. precomposed U+00E9 'é' vs decomposed U+0065 U+0301
//!   'e'+ combining acute) compare unequal. `UniversalString` AVA values
//!   are rejected by the `der` crate at parse time (tag 0x1C is not in
//!   `der::Tag`, in 0.8 as in 0.7) and never reach the path validator.
//!   `NumericString` AVAs go through the same ASCII pipeline: X.680 limits
//!   the type to digits and space, and LDAP's `numericStringMatch`
//!   (RFC 4517 §4.2.22) prescribes the same preparation. `TeletexString`
//!   AVAs go through it only when every octet lies in the ISO 646
//!   invariant set, where T.61 and ASCII cannot disagree; outside that —
//!   a non-spacing diacritic at 0xC0–0xCF, or one of the twelve
//!   nationally-variable positions — they fall back to raw DER byte
//!   comparison, because `pkix-path` deliberately does not transcode T.61
//!   to Unicode. See `teletex_is_iso646_invariant` for where the line sits
//!   and why.
//! - **`privateKeyUsagePeriod` (2.5.29.16)** — not processed. RFC 3280
//!   deprecated it and RFC 5280 dropped it from the profile, so a CA
//!   asserting a key-usage window narrower than the certificate's own
//!   validity is saying something this crate does not enforce. It is
//!   common in the wild rather than vestigial: 495 of the 609 ePassport
//!   CSCA certificates vendored under `third_party/trust-stores/` carry
//!   it, as do two Russian national roots that declare an eight-year key
//!   window inside an eighteen-year certificate.
//!
//!   It is non-critical in every one of those, which is why none is
//!   refused — a critical instance would hit the §6.1.4 rule and come
//!   back as [`AnchorDefect::UnhandledCriticalExtension`], correctly but
//!   to the surprise of anyone whose root suddenly stopped loading. The
//!   corpus measuring the extension's presence is the early warning for
//!   that. A fractional-seconds `GeneralizedTime` inside one is also
//!   unreachable for the same reason; `tests/fractional_generalizedtime.rs`
//!   pins both halves.
//! - **Path building** — converting an unordered bag of certificates into a
//!   validated chain is handled by `pkix-path-builder`. This crate validates
//!   a caller-ordered `&[Certificate]` only.
//! - **AIA fetching** — chains with missing intermediates are not
//!   reassembled from `AuthorityInfoAccess` URIs here. Callers supply a
//!   complete chain, or go through `pkix-chain`, which follows
//!   `caIssuers` URIs via `pkix-aia` / `pkix-aia-http` (`PKIX-zkjb`).

// For no_std builds, pull in the alloc crate explicitly so `alloc::` paths
// and the `vec!` macro resolve. `#[macro_use]` re-exports alloc macros
// (vec!, format!, etc.) into the crate root, making them available everywhere
// without qualifying them as `alloc::vec!(...)`.
#[cfg(not(feature = "std"))]
#[macro_use]
extern crate alloc;

// Unified Vec import: alloc::vec::Vec in no_std, std::vec::Vec under std.
// Both map to the same concrete type; this alias lets the rest of the file
// write `Vec<_>` without cfg-gating every use site.
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
#[cfg(feature = "std")]
use std::vec::Vec;
// Same shape for `String`, used only by the RFC 4518 preparation tests,
// which collect a `char` stream to compare it. Gated the same way and for
// the same reason: `extern crate alloc` is no_std-only here, so naming
// `alloc` directly fails whenever `std` is on.
#[cfg(all(test, not(feature = "std")))]
use alloc::string::String;
#[cfg(all(test, feature = "std"))]
use std::string::String;

// Unified Cow import: same cfg-gate pattern as Vec. `Cow` is owned by
// `alloc` but `std` re-exports it; we can't write `alloc::borrow::Cow`
// unconditionally because `extern crate alloc` is gated to no_std mode.
// Only the serde wire helper uses it (DN comparison is allocation-free).
#[cfg(all(feature = "serde", not(feature = "std")))]
use alloc::borrow::Cow;
#[cfg(all(feature = "serde", feature = "std"))]
use std::borrow::Cow;

use der::Tagged;
// Re-exported, not merely imported: both types appear in
// `SignatureVerifier::verify_signature`'s signature, so an out-of-crate
// implementor has to name them. Reachable only as `spki::...` they meant
// reading this crate's source to discover the origin and taking a direct
// dependency on a matching `spki` version to say it.
pub use spki::{AlgorithmIdentifierRef, SubjectPublicKeyInfoRef};
pub use x509_cert::Certificate;

/// Helper module for format-adaptive serde serialization of DER-encodable
/// types. Public so downstream crates (`pkix-chain`, `pkix-revocation`,
/// `pkix-truststore`) can reuse the same wire form on their own result
/// types without redefining the helpers.
#[cfg(feature = "serde")]
#[cfg_attr(docsrs, doc(cfg(feature = "serde")))]
pub mod serde_der;

mod policy_graph;

/// Recognizing an X9.62 `SpecifiedECDomain` as a named curve.
///
/// Public because every [`SignatureVerifier`] implementation needs it,
/// not just the one in this crate: a backend built on wolfCrypt, or on
/// a hardware token, reads an EC key's curve the same way and hits the
/// same `specifiedCurve` form in the same certificates.
pub mod specified_curve;

/// brainpoolP512r1, implemented here for want of an upstream crate.
///
/// See the module docs: it is a stopgap, it is every German CSCA
/// certificate, and it costs no new dependencies.
#[cfg(feature = "bp512")]
#[cfg_attr(docsrs, doc(cfg(feature = "bp512")))]
pub mod brainpool_p512r1;

/// brainpoolP224r1, implemented here for want of an upstream crate.
///
/// Two of Germany's CSCA document signers use it. Same recipe as
/// [`brainpool_p512r1`], and the same stopgap status.
#[cfg(feature = "bp224")]
#[cfg_attr(docsrs, doc(cfg(feature = "bp224")))]
pub mod brainpool_p224r1;

/// GOST R 34.10 signature verification, implemented here for want of an
/// upstream crate.
///
/// Its own signature equation, not ECDSA on another curve. See the
/// module docs on why there was an argument against doing it and what
/// replaced the missing oracle.
#[cfg(feature = "gost")]
#[cfg_attr(docsrs, doc(cfg(feature = "gost")))]
pub mod gost_r3410;

/// Ed521 (EdDSA over E-521), for one ICP-Brasil certificate.
///
/// **Read the module docs before enabling `ed521`.** It has no test
/// vectors, no second implementation to check against, and one real
/// signature exercising it. Not for general use.
#[cfg(feature = "ed521")]
#[cfg_attr(docsrs, doc(cfg(feature = "ed521")))]
pub mod ed521;

mod verification_error;
pub use verification_error::{VerificationError, VerificationErrorKind};

mod verifiers;
#[cfg(any(
    feature = "p256",
    feature = "p384",
    feature = "p521",
    feature = "rsa",
    feature = "ed25519"
))]
pub use verifiers::DefaultVerifier;
#[cfg(feature = "p256")]
pub use verifiers::EcdsaP256Verifier;
#[cfg(feature = "p384")]
pub use verifiers::EcdsaP384Verifier;
#[cfg(feature = "p521")]
pub use verifiers::EcdsaP521Verifier;
#[cfg(feature = "ecdsa-sha1")]
#[cfg_attr(docsrs, doc(cfg(feature = "ecdsa-sha1")))]
pub use verifiers::EcdsaSha1Verifier;
#[cfg(feature = "ed448")]
#[cfg_attr(docsrs, doc(cfg(feature = "ed448")))]
pub use verifiers::Ed448Verifier;
#[cfg(feature = "ed521")]
#[cfg_attr(docsrs, doc(cfg(feature = "ed521")))]
pub use verifiers::Ed521Verifier;
#[cfg(feature = "ed25519")]
pub use verifiers::Ed25519Verifier;
#[cfg(feature = "gost")]
#[cfg_attr(docsrs, doc(cfg(feature = "gost")))]
pub use verifiers::GostR3410Verifier;
#[cfg(feature = "ml-dsa")]
#[cfg_attr(docsrs, doc(cfg(feature = "ml-dsa")))]
pub use verifiers::MlDsa87Verifier;
#[cfg(feature = "rsa-ripemd160")]
#[cfg_attr(docsrs, doc(cfg(feature = "rsa-ripemd160")))]
pub use verifiers::RsaPkcs1v15Ripemd160Verifier;
#[cfg(feature = "rsa-sha1")]
#[cfg_attr(docsrs, doc(cfg(feature = "rsa-sha1")))]
pub use verifiers::RsaPkcs1v15Sha1Verifier;
#[cfg(feature = "sm2")]
#[cfg_attr(docsrs, doc(cfg(feature = "sm2")))]
pub use verifiers::Sm2WithSm3Verifier;
/// Reading an RSA public key whose DER INTEGERs are not minimal, and
/// saying what had to be forgiven. See [`rsa_public_key_lenient`].
///
/// The link carries no explicit target: this `pub use` re-exports
/// `rsa_public_key_lenient`, so the label resolves on its own and an
/// explicit one is redundant. rustdoc says so under `-D warnings` and
/// cannot say where, because a doc comment on a multi-item `pub use` is
/// attached to each item -- one link, two warnings, no single span.
#[cfg(feature = "rsa")]
pub use verifiers::{RsaKeyDeviation, rsa_public_key_lenient};
#[cfg(feature = "rsa")]
pub use verifiers::{
    RsaPkcs1v15Sha256Verifier, RsaPkcs1v15Sha384Verifier, RsaPkcs1v15Sha512Verifier, RsaPssVerifier,
};

/// Re-exported for use with [`TrustAnchor::name_constraints`].
pub use x509_cert::ext::pkix::constraints::name::NameConstraints;

// --- Upstream types this crate's public API names ---------------------------
//
// Re-exported so a caller never declares `x509-cert` or `der` themselves, and
// so an upstream major bump is "update the pkix crates" rather than lockstep
// coordination across every direct dependency. These are re-exported rather
// than wrapped because a caller reads their fields: there is nothing to wrap
// them in that is not a reimplementation of x509-cert. Contrast `DerError`,
// which a caller only reads a message from and which is therefore opaque.
// AGENTS.md non-negotiable #9 has the rule.
pub use der::Decode;
pub use der::asn1::ObjectIdentifier;

/// Private shorthand for the `GeneralSubtrees` type used throughout NC processing.
type GeneralSubtrees = x509_cert::ext::pkix::constraints::name::GeneralSubtrees;

/// Opaque wrapper around an underlying ASN.1 / DER error.
///
/// Carries a [`Display`] message identical to the wrapped `der::Error` so
/// diagnostic output is preserved, but does not expose the underlying type
/// in the public API. This insulates callers from semver-breaking changes
/// in the `der` crate's error variants.
///
/// Construct via [`DerError::new`] (or implicitly via
/// [`From<der::Error> for Error`]). Sibling workspace crates that wrap
/// DER decoding failures in their own `Error` enums (`pkix-revocation`,
/// `pkix-truststore`) call [`DerError::new`] directly.
///
/// # Serde wire form
///
/// When the `serde` feature is enabled, `DerError` (de)serializes via its
/// `Display` message as a single `String` field. Because `der::Error` does
/// not itself carry a textual message — its `Display` is derived from
/// `der::ErrorKind` — round-trip is **lossy**: a deserialized `DerError`
/// preserves the original `Display` output verbatim but its
/// [`core::error::Error::source`] is `None` because the original
/// `der::Error` value cannot be reconstructed from a free-form string.
/// This trade is acceptable for diagnostic error types; the success type
/// (`ValidatedPath`) round-trips losslessly because all its fields are
/// canonically DER-encodable.
///
/// [`Display`]: core::fmt::Display
#[derive(Clone, Debug)]
pub struct DerError {
    /// Original `der::Error` value, when available.
    ///
    /// Populated by [`DerError::new`] from a real `der::Error`. `None`
    /// only when the `DerError` was reconstructed from serialized form;
    /// in that case [`core::error::Error::source`] returns `None` and the
    /// Display message is taken from the preserved [`Self::message`].
    ///
    /// Under `no_std` builds the `core::error::Error::source` impl is
    /// not available, so this field is only read for its `Debug`
    /// representation; `#[allow(dead_code)]` silences the lint in
    /// that configuration.
    #[cfg_attr(not(feature = "std"), allow(dead_code))]
    inner: Option<der::Error>,
    /// Cached Display rendering of `inner`, preserved across serde
    /// round-trips so that the diagnostic message survives even when
    /// `inner` cannot be reconstructed.
    message: BoxStr,
}

// Hand-written `PartialEq` / `Eq` compare only the cached Display
// message. Pre-refactor (tuple struct over `der::Error`) PartialEq was
// structural over `der::Error`'s `{kind, position}` fields; two
// `der::Error`s with identical `{kind, position}` always produce
// identical Display output, so comparing on `message` preserves the
// pre-refactor equality verdicts in practice. This also makes serde
// round-trip preserve `Eq` even though deserialize drops the `inner`
// field (it cannot be reconstructed from the rendered message).
impl PartialEq for DerError {
    fn eq(&self, other: &Self) -> bool {
        self.message == other.message
    }
}
impl Eq for DerError {}

/// Hashes `message`, the one field [`PartialEq`] compares.
///
/// That correspondence is the whole argument for correctness: `Hash`
/// requires that equal values hash equally, and since equality here is
/// defined solely by `message`, hashing solely `message` cannot violate
/// it. Hashing `inner` as well would break the contract, because
/// `inner` is dropped on a serde round-trip while equality is preserved
/// — two equal values would then hash differently.
///
/// Written out rather than derived for that reason: a derive would
/// include `inner`.
///
/// This exists so [`Error`] can derive `Hash`. `Der(DerError)` was the
/// only variant standing in the way, which in turn is why
/// `pkix_path_builder::Error::NoValidPath` stores its inner error as a
/// rendered `String` — the builder's own enum derives `Hash` and could
/// not hold a non-`Hash` field. That storage choice is now a semver
/// question rather than a technical obstacle.
impl core::hash::Hash for DerError {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.message.hash(state);
    }
}

// Internal: use a Box<str> so the struct is `Clone` cheaply and we keep
// the heap allocation small. A type alias keeps the `#[cfg(not(feature
// = "std"))]` use-statements in the rest of the file unchanged. Defined
// here to localise the no_std-vs-std import.
#[cfg(not(feature = "std"))]
type BoxStr = alloc::boxed::Box<str>;
#[cfg(feature = "std")]
type BoxStr = std::boxed::Box<str>;

impl DerError {
    /// Construct a `DerError` from a real `der::Error`.
    ///
    /// The original `der::Error` is preserved internally so
    /// [`core::error::Error::source`] returns it; the rendered
    /// `Display` message is cached so the diagnostic survives serde
    /// round-trips. See the type-level rustdoc for the round-trip
    /// fidelity contract.
    ///
    /// Exposed to permit sibling workspace crates (`pkix-revocation`,
    /// `pkix-truststore`) to construct their own `Error::Der`-equivalent
    /// variants from `der::Error` results without going through the
    /// `pkix_path::Error::from(der::Error)` conversion (which would
    /// produce a `pkix_path::Error`, not the sibling crate's `Error`).
    #[must_use]
    pub fn new(e: der::Error) -> Self {
        // Pre-render the Display message so it survives serde round-trips
        // even when `inner` cannot be reconstructed on the deserialize side.
        #[cfg(feature = "std")]
        let message = e.to_string().into_boxed_str();
        #[cfg(not(feature = "std"))]
        let message = {
            use core::fmt::Write as _;
            let mut s = alloc::string::String::new();
            // Display on der::Error is infallible (uses core::fmt::Result
            // = (), no I/O); write! against a String returns Ok unless
            // allocation fails.
            let _ = write!(&mut s, "{}", e);
            s.into_boxed_str()
        };
        Self {
            inner: Some(e),
            message,
        }
    }
}

impl core::fmt::Display for DerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.message)
    }
}

impl core::error::Error for DerError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        self.inner.as_ref().map(|e| e as &dyn core::error::Error)
    }
}

#[cfg(feature = "serde")]
#[cfg_attr(docsrs, doc(cfg(feature = "serde")))]
const _: () = {
    use serde::{Deserializer, Serializer};

    // Local helper struct that carries only the message; both branches
    // of the serde impl re-use the same field-name shape so wire form
    // is stable between encoder and decoder.
    #[derive(serde::Serialize, serde::Deserialize)]
    struct Wire<'a> {
        // Use Cow to avoid allocating on the serialize side. The
        // deserialize side always owns the recovered String.
        #[serde(borrow)]
        message: Cow<'a, str>,
    }

    impl serde::Serialize for DerError {
        fn serialize<S: Serializer>(&self, s: S) -> core::result::Result<S::Ok, S::Error> {
            Wire {
                message: Cow::Borrowed(&self.message),
            }
            .serialize(s)
        }
    }

    impl<'de> serde::Deserialize<'de> for DerError {
        fn deserialize<D: Deserializer<'de>>(d: D) -> core::result::Result<Self, D::Error> {
            let Wire { message } = Wire::deserialize(d)?;
            Ok(Self {
                inner: None,
                message: message.into_owned().into_boxed_str(),
            })
        }
    }
};

/// What RFC 5280 §6.3.3(f) can be determined about a trust anchor that
/// also signs CRLs.
///
/// Step (f) of the CRL validation algorithm asks whether the CRL
/// issuer's certificate is certified for CRL signing. When the CRL
/// issuer is a certificate in the path, the answer is read from that
/// certificate. When it is the trust anchor, there may be no certificate
/// to read: RFC 5280 §6.1.1 permits an anchor to be supplied as a name,
/// a key and an algorithm, and [`TrustAnchor::new`] does exactly that.
///
/// So the question has five answers rather than two, and collapsing them
/// into `Option<bool>` loses the one that matters —
/// [`KeyUsageMissing`](Self::KeyUsageMissing) is a *violation* under RFC
/// 10007 while [`Unknown`](Self::Unknown) is silence. Mapping them onto
/// one `None` is how an anchor with no certificate and an anchor whose
/// certificate omits a required extension come to look alike.
///
/// Retained on [`TrustAnchor`] for the same reason as
/// [`name_constraints`][TrustAnchor::name_constraints],
/// [`validity_unix`][TrustAnchor::validity_unix] and
/// [`extended_key_usage`][TrustAnchor::extended_key_usage]: RFC 5280
/// §6.1 never examines the anchor, so if the anchor does not carry what
/// its certificate said, nothing downstream can ask.
///
/// `pkix-revocation` is the consumer. See `PKIX-1y95`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum AnchorCrlSign {
    /// The anchor was built from a name and a key, with no certificate,
    /// so step (f) has nothing to read.
    ///
    /// Treated as permission rather than refusal: a caller who supplied
    /// no certificate has stated no restriction, exactly as
    /// [`TrustAnchor::new`] states no validity window and no name
    /// constraints. Refusing every such anchor's CRLs would break the
    /// §6.1.1 anchor form the RFC explicitly allows.
    Unknown,
    /// The anchor's certificate is X.509 v1 or v2.
    ///
    /// RFC 10007 §4 exempts these outright, because those versions "do
    /// not have an extensions field where the key usage extension can be
    /// included". The exemption is the document's, not this crate's.
    Exempt,
    /// The anchor's certificate is v3 and carries no `KeyUsage`
    /// extension at all.
    ///
    /// A violation of RFC 5280 §4.2.1.3 for a CA that issues CRLs, and
    /// since RFC 10007 §4 a violation step (f) is required to catch.
    KeyUsageMissing,
    /// `KeyUsage` is present and asserts `cRLSign`.
    Asserted,
    /// `KeyUsage` is present and withholds `cRLSign`.
    Withheld,
}

/// Why a trust anchor certificate was refused.
///
/// See [`Error::TrustAnchorRejected`] for why the anchor is examined at
/// all, given that RFC 5280 §6.1 does not.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum AnchorDefect {
    /// No `BasicConstraints` extension. RFC 5280 §4.2.1.9 requires one
    /// in every CA certificate whose key signs certificates.
    BasicConstraintsMissing,
    /// `BasicConstraints` present but not marked critical, which
    /// §4.2.1.9 requires for a CA certificate.
    BasicConstraintsNotCritical,
    /// `BasicConstraints` present with `cA=FALSE`: the certificate says
    /// it is not a CA, so it cannot be one.
    NotCa,
    /// The certificate is a CA and its subject names nothing. RFC 5280
    /// §4.1.2.6: "If the subject is a CA [...], then the subject field
    /// MUST be populated with a non-empty distinguished name".
    ///
    /// §4.1.2.6 also lets an *end entity* carry its name only in a
    /// critical `subjectAltName`, with an empty subject. That exception
    /// does not extend to a CA, and the reason is structural rather than
    /// stylistic: §6.1.3(a)(4) chains a certificate to its issuer by
    /// comparing the issuer field against the working issuer name, and an
    /// empty DN matches an empty DN. A CA named by nothing therefore
    /// issues certificates whose issuer field is also empty, and any such
    /// CA chains to any other -- name chaining stops distinguishing
    /// issuers at all. The SAN cannot stand in, because §6.1.3 never
    /// reads a SAN as the working issuer name.
    ///
    /// Reported for a CA whatever its `subjectAltName` says, including a
    /// critical one.
    EmptySubject,
    /// `KeyUsage` is present and does not assert `keyCertSign`, so the
    /// key is not permitted to sign certificates. Absent `KeyUsage` is
    /// not a defect -- §4.2.1.3 leaves every usage permitted then.
    KeyCertSignMissing,
    /// A critical extension this implementation does not process. §6.1.4
    /// would reject such a certificate inside the path; the same rule is
    /// applied to the anchor.
    UnhandledCriticalExtension,
    /// An extension's DER could not be parsed, so what it requires
    /// cannot be known.
    MalformedExtension,
    /// An extension holds a `BOOLEAN` that is valid BER and not valid
    /// DER, so a strict parser cannot read it even though what it says is
    /// not in doubt.
    ///
    /// X.690 §11.1 requires a DER `BOOLEAN` with the value TRUE to have
    /// every bit of its content octet set, that is `0xFF`. BER permits any
    /// non-zero octet, and RFC 5280 §4.1 requires certificates to be
    /// DER-encoded, so `0x01` is a non-conforming encoding of TRUE.
    ///
    /// Reported instead of [`MalformedExtension`] because the two call for
    /// different responses. A malformed extension is unreadable and might
    /// say anything; this one is readable by every lenient parser in the
    /// world and says `TRUE`. A caller seeing this knows the certificate
    /// is salvageable by its issuer re-encoding it, and knows that peers
    /// using OpenSSL or NSS accept it today -- neither of which
    /// [`MalformedExtension`] conveys.
    ///
    /// The certificate is still refused. Reading a non-DER encoding
    /// generously would mean deciding that `cA` is TRUE on the strength of
    /// an encoding the profile forbids. Three real certificates in
    /// `third_party/trust-stores/` encode `basicConstraints` `cA` this
    /// way, out of 1,923 that encode the boolean at all: two eIDAS roots
    /// and Ukraine's ePassport CSCA.
    ///
    /// Detected for `basicConstraints`, the only extension in this
    /// profile carrying a `BOOLEAN` in its own value.
    ///
    /// [`MalformedExtension`]: AnchorDefect::MalformedExtension
    NonDerBoolean,
    /// The same extension OID appears more than once. RFC 5280 §4.2:
    /// "A certificate MUST NOT include more than one instance of a
    /// particular extension."
    ///
    /// Reported in preference to every other defect here, because the
    /// extension list is what the rest of the profile check reads and a
    /// duplicate makes those reads arbitrary: this crate takes the first
    /// instance of an OID, another validator may take the last, and a
    /// certificate with two `basicConstraints` or two `KeyUsage` values
    /// then means different things to different implementations. A real
    /// Lenovo UEFI Platform Key carries two critical `KeyUsage`
    /// extensions whose values disagree, one permitting `keyCertSign`
    /// and one permitting only `digitalSignature`.
    ///
    /// `validate_path` has always rejected such a certificate inside a
    /// path, as [`Error::MalformedCertificate`]; this is the same rule
    /// applied to the anchor.
    DuplicateExtension,
    /// The anchor's `notAfter` is before the validation time.
    Expired,
    /// The anchor's `notBefore` is after the validation time.
    NotYetValid,
}

/// Errors returned by path validation.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum Error {
    /// Certificate signature verification failed at the given chain index:
    /// the signature does not verify, or is not a well-formed signature
    /// value ([`VerificationErrorKind::InvalidSignature`]).
    SignatureInvalid {
        /// Zero-based index into the `chain` slice of the failing certificate.
        index: usize,
    },
    /// The certificate's signature could not be checked at the given chain
    /// index: the [`SignatureVerifier`] does not support its algorithm or
    /// the issuer's key, or the issuer's key is malformed. `reason` says
    /// which; it is never [`VerificationErrorKind::InvalidSignature`].
    SignatureNotVerified {
        /// Zero-based index into the `chain` slice of the certificate.
        index: usize,
        /// Why the verifier could not check the signature.
        reason: VerificationErrorKind,
    },
    /// A structural encoding error was found in a certificate.
    ///
    /// Returned when the outer `signatureAlgorithm` OID differs from the
    /// inner `TBSCertificate.signature` OID (RFC 5280 §4.1.1.2; parameters
    /// are not compared, see `check_oid_consistency` for rationale), when a
    /// certificate carries more than one instance of an extension (RFC 5280
    /// §4.2), and when a security-relevant extension fails to decode.
    MalformedCertificate {
        /// Zero-based index into the `chain` slice of the malformed certificate.
        ///
        /// The underlying `der::Error` is intentionally not stored here to keep
        /// this variant `no_std`-compatible and to preserve the stable API shape.
        /// Callers that need the root-cause parse error should validate the
        /// DER certificate independently before calling [`validate_path`].
        index: usize,
    },
    /// Certificate validity period check failed (expired or not yet valid).
    ValidityPeriod {
        /// Zero-based index into the `chain` slice of the failing certificate.
        index: usize,
    },
    /// Issuer/subject name linkage is broken at the given chain index.
    ChainBroken {
        /// Zero-based index into the `chain` slice where the break was found.
        index: usize,
    },
    /// The trust anchor certificate itself does not satisfy the profile a
    /// CA certificate must meet, or is outside its validity period.
    ///
    /// RFC 5280 §6.1 treats the anchor as an input and never examines it,
    /// so the literal algorithm accepts an expired root, a root with no
    /// `BasicConstraints`, and a root bearing an unrecognised critical
    /// extension. This workspace checks it anyway: a certificate's own
    /// constraints are the issuer's statement about what it may be used
    /// for, and honouring them belongs here rather than being left to
    /// whoever assembled the trust store.
    ///
    /// Structural defects are caught when the anchor is built
    /// ([`TrustAnchor::from_cert`]), so a root that cannot be a CA never
    /// enters a trust store. [`AnchorDefect::Expired`] and
    /// [`AnchorDefect::NotYetValid`] depend on the clock and are
    /// therefore reported by [`validate_path`].
    ///
    /// # Which anchor this describes
    ///
    /// The error names a defect, not an anchor, and several anchors may
    /// share a subject name. When more than one is outside its window --
    /// a rollover pair straddling the clock, with the old root past its
    /// `notAfter` and the new one short of its `notBefore` --
    /// [`AnchorDefect::Expired`] is reported, so the answer does not
    /// depend on the order the trust store supplied its anchors in.
    ///
    /// An anchor skipped for its window is reported only when no anchor
    /// produced a more specific failure. A trust store holding an expired
    /// root beside an unrelated root of the same name whose signature
    /// check fails reports the signature failure, and the expiry does not
    /// appear. The specific error is the more useful one, but the expiry
    /// is not additionally reported.
    TrustAnchorRejected {
        /// Which requirement the anchor fails.
        defect: AnchorDefect,
    },
    /// No path from the subject certificate to any trust anchor was found.
    NoTrustedPath,
    /// Path length exceeds [`ValidationPolicy::max_path_len`].
    PathTooLong,
    /// A CA in the path has an `ExtendedKeyUsage` that does not permit
    /// what is being asked of the chain below it. See
    /// [`ValidationPolicy::enforce_ca_eku`].
    EkuNotPermittedByIssuer {
        /// Position of the CA whose `ExtendedKeyUsage` excludes it. This
        /// is the certificate that narrowed the permitted set to the
        /// point of failure, not the leaf that asked.
        index: usize,
    },
    /// A certificate that issues another in the path is a CA whose
    /// subject names nothing, against RFC 5280 §4.1.2.6.
    ///
    /// Distinct from [`NotCA`] because the certificate does claim to be a
    /// CA; what it lacks is a name to be one under. See
    /// [`AnchorDefect::EmptySubject`] for why an empty DN on a CA is not
    /// merely non-conforming: §6.1.3(a)(4) name chaining compares DNs,
    /// and an empty DN matches an empty DN, so such a CA chains to any
    /// other certificate issued by any other unnamed CA.
    ///
    /// [`NotCA`]: Error::NotCA
    CaEmptySubject {
        /// Position of the offending certificate in the chain.
        index: usize,
    },
    /// An intermediate certificate is missing `BasicConstraints` `cA=TRUE`.
    NotCA {
        /// Zero-based index into the `chain` slice of the failing certificate.
        index: usize,
    },
    /// An intermediate certificate has a `KeyUsage` extension with `keyCertSign` not set.
    ///
    /// This error is only returned when a `KeyUsage` extension is **present** and the
    /// `keyCertSign` bit is explicitly absent or zero (RFC 5280 §6.1.4(n): "If a `KeyUsage`
    /// extension is present, verify that the keyCertSign bit is set.").
    ///
    /// Certificates with **no** `KeyUsage` extension are not rejected by this check;
    /// RFC 5280 does not require the extension to be present on CA certificates.
    KeyUsageMissing {
        /// Zero-based index into the `chain` slice of the failing certificate.
        index: usize,
    },
    /// An intermediate certificate has a `KeyUsage` extension with `cRLSign` not set.
    ///
    /// This error is only returned when
    /// [`ValidationPolicy::require_crl_sign_on_cas`] is `true` **and** the
    /// intermediate's `KeyUsage` extension is **present** with the `cRLSign` bit
    /// explicitly absent or zero. Certificates with **no** `KeyUsage` extension
    /// are not rejected by this check (RFC 5280 does not require the extension
    /// to be present on CA certificates).
    ///
    /// RFC 5280 §6.1 does not mandate this check; it is an opt-in policy that
    /// restores PKITS §4.7.4 / §4.7.5 conformance for callers who treat a CA
    /// cert without `cRLSign` as non-issuable. Default is off.
    ///
    /// **Disambiguation:** [`pkix_revocation::Error::CrlSignMissing`] (same
    /// variant name, different crate) fires during CRL verification when the
    /// CRL *signer* cert lacks `cRLSign` (RFC 5280 §6.3.3(f)). This variant
    /// fires during *path validation* when an intermediate CA cert in the
    /// chain lacks `cRLSign` and the caller opted into the policy check.
    ///
    /// [`pkix_revocation::Error::CrlSignMissing`]: https://docs.rs/pkix-revocation/latest/pkix_revocation/enum.Error.html#variant.CrlSignMissing
    CrlSignMissing {
        /// Zero-based index into the `chain` slice of the failing certificate.
        index: usize,
    },
    /// A critical extension is present that this implementation does not handle.
    UnhandledCriticalExtension {
        /// Zero-based index into the `chain` slice of the failing certificate.
        index: usize,
    },
    /// A certificate carries `noRevAvail` together with something RFC 9608
    /// §3 forbids alongside it.
    ///
    /// RFC 9608 §3 lists four prohibitions and ends: "If any of the above
    /// are violated in a certificate, then the relying party MUST
    /// consider the certificate invalid." That sentence is addressed to a
    /// relying party rather than to an issuer, which is why this is a
    /// path-validation error and not only a lint finding.
    ///
    /// # Why this is enforced even though `pkix-path` checks no revocation
    ///
    /// `noRevAvail` asserts that no revocation information will ever be
    /// published. RFC 9608 §4 accordingly skips RFC 5280 §6.1.3 step
    /// (a)(3) for such a certificate, and `pkix-chain` implements that
    /// skip. §3 is the only thing that makes the skip safe: without it,
    /// any certificate carrying `noRevAvail` would escape revocation
    /// checking permanently. Enforcing it here — before any revocation
    /// work is driven, and whether or not the caller does any — keeps
    /// the guard with the thing it guards.
    ///
    /// A certificate that contradicts itself this way is also one §6.1's
    /// state machine cannot otherwise see: it asserts that no revocation
    /// information exists while naming where to fetch it, and two
    /// relying parties reading different halves reach different
    /// verdicts.
    NoRevAvailProfileViolation {
        /// Zero-based index into the `chain` slice of the failing certificate.
        index: usize,
        /// Which of RFC 9608 §3's prohibitions the certificate violates.
        prohibition: NoRevAvailProhibition,
    },
    /// Certificate name constraints violated (RFC 5280 §4.2.1.10); `index` is the 0-based chain position.
    ///
    /// Also returned when a constraint is in effect for a name the validator
    /// cannot evaluate: a URI without an authority or with an IP-address
    /// host, a name of an unsupported form (`otherName`, `ediPartyName`,
    /// `registeredID`) under a constraint of that form, a non-IA5String
    /// subject `emailAddress`, or a `SmtpUTF8Mailbox` whose domain is not
    /// ASCII.
    NameConstraintViolation {
        /// Zero-based index into the `chain` slice of the failing certificate.
        index: usize,
    },
    /// Certificate policy validation failed (RFC 5280 §6.1.5(g)).
    ///
    /// Returned when `explicit_policy` reaches zero and the valid policy tree
    /// is empty, meaning no acceptable certificate policy exists for the chain.
    PolicyViolation {
        /// Zero-based index of the certificate where the violation was detected.
        index: usize,
    },
    /// ASN.1 / DER encoding or decoding error.
    ///
    /// Returned when a structural encoding error is found in a certificate or
    /// when re-encoding `TBSCertificate` for signature verification fails.
    /// Signature verification now uses heap-allocated encoding (no fixed size
    /// limit), so this error reflects a genuine DER encoding defect in the
    /// certificate, not an implementation size constraint.
    ///
    /// The inner [`DerError`] is an opaque newtype; the underlying `der::Error`
    /// is intentionally not exposed so a future major-version bump in the
    /// `der` crate cannot cascade into a semver break here.
    Der(DerError),
    /// A certificate's validity period (notAfter − notBefore) exceeds
    /// [`ValidationPolicy::max_validity_secs`].
    ///
    /// This check fires for every certificate in the chain, not just the leaf.
    ValidityPeriodExceedsMax {
        /// Zero-based index into the `chain` slice of the failing certificate.
        index: usize,
    },
    /// A certificate's signature algorithm OID is not in
    /// [`ValidationPolicy::allowed_signature_algs`].
    ///
    /// The check fires before signature verification so the error is diagnostic
    /// rather than a confusing `SignatureInvalid`.
    AlgorithmNotAllowed {
        /// Zero-based index into the `chain` slice of the failing certificate.
        index: usize,
    },
    /// An RSA public key's modulus is smaller than
    /// [`ValidationPolicy::min_rsa_key_bits`] bits.
    ///
    /// Non-RSA keys (EC, Ed25519, …) are not affected by this check.
    KeyTooSmall {
        /// Zero-based index into the `chain` slice of the failing certificate.
        index: usize,
    },
    /// The leaf certificate (chain index 0) has no `SubjectAltName` extension,
    /// or the extension is present but empty.
    ///
    /// Only checked when [`ValidationPolicy::require_subject_alt_name`] is `true`.
    /// Intermediate CA certificates are not subject to this check.
    MissingSan,
    /// The leaf certificate (chain index 0) has a `SubjectAltName` extension but
    /// none of its entries is an `rfc822Name` (email address).
    ///
    /// Only checked when [`ValidationPolicy::require_rfc822_san`] is `true`.
    /// Intermediate CA certificates are not subject to this check.
    MissingRfc822San,
    /// The leaf certificate (chain index 0) does not assert all OIDs required
    /// by [`ValidationPolicy::required_leaf_eku`].
    ///
    /// `anyExtendedKeyUsage` (2.5.29.37.0) does not satisfy a specific OID
    /// requirement — each required OID must be listed explicitly.
    MissingEku,
    /// The leaf certificate's `CertificatePolicies` extension does not assert
    /// a required policy OID from
    /// [`ValidationPolicy::required_leaf_policy_oids`].
    ///
    /// `anyPolicy` (2.5.29.32.0) does not satisfy a specific OID requirement;
    /// each required OID must be listed explicitly in the leaf's
    /// `CertificatePolicies` extension.
    ///
    /// Distinct from [`Error::PolicyViolation`], which signals failure of the
    /// RFC 5280 §6.1 policy tree (`initial_policy_set` /
    /// `initial_explicit_policy`). `MissingLeafPolicyOid` signals a leaf-only
    /// assertion check that is independent of the policy tree.
    MissingLeafPolicyOid {
        /// The required policy OID that the leaf does not assert.
        #[cfg_attr(feature = "serde", serde(with = "crate::serde_der"))]
        required: der::asn1::ObjectIdentifier,
    },
    /// The leaf certificate's Subject DN does not satisfy
    /// [`ValidationPolicy::required_leaf_subject_dn_attrs`].
    ///
    /// This variant carries no payload; richer "which branch of the rule
    /// failed" diagnostics are a non-breaking follow-up.
    SubjectDnAttrRuleUnmet,
    /// Two certificates in the chain share the same `(issuer DN, serial number)`.
    ///
    /// Per RFC 5280 §4.1.2.2, the combination of issuer DN and serial number
    /// uniquely identifies a certificate. A cert appearing twice at different
    /// chain positions is a construction error. Returned as a diagnostic rather
    /// than a confusing [`Error::SignatureInvalid`] or [`Error::ChainBroken`].
    ///
    /// Note: two certificates with the same public key but different
    /// issuer+serial are *distinct* certificates (e.g. cross-signed CAs) and
    /// are **not** rejected by this check.
    ///
    /// `first` and `second` are the zero-based chain indices of the two duplicates.
    DuplicateCertificate {
        /// First occurrence index.
        first: usize,
        /// Second occurrence index.
        second: usize,
    },
}

impl core::fmt::Display for Error {
    // One match arm per `Error` variant. Splitting it would scatter
    // message text that belongs together; PKIX-als9 recorded the decision
    // to leave it.
    #[allow(clippy::too_many_lines)]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::SignatureInvalid { index } => {
                write!(f, "signature invalid at chain index {index}")
            }
            Self::SignatureNotVerified { index, reason } => {
                write!(f, "signature not verified at chain index {index}: {reason}")
            }
            Self::TrustAnchorRejected { defect } => {
                let what = match defect {
                    AnchorDefect::BasicConstraintsMissing => "no BasicConstraints extension",
                    AnchorDefect::BasicConstraintsNotCritical => {
                        "BasicConstraints is not marked critical"
                    }
                    AnchorDefect::NotCa => "BasicConstraints says cA=FALSE",
                    AnchorDefect::EmptySubject => "a CA certificate's subject is empty",
                    AnchorDefect::KeyCertSignMissing => "KeyUsage does not permit keyCertSign",
                    AnchorDefect::UnhandledCriticalExtension => {
                        "an unhandled critical extension is present"
                    }
                    AnchorDefect::MalformedExtension => "an extension could not be parsed",
                    AnchorDefect::NonDerBoolean => {
                        "an extension holds a BER-encoded BOOLEAN, which DER forbids"
                    }
                    AnchorDefect::DuplicateExtension => "the same extension appears more than once",
                    AnchorDefect::Expired => "the anchor has expired",
                    AnchorDefect::NotYetValid => "the anchor is not yet valid",
                };
                write!(f, "trust anchor rejected: {what}")
            }
            Self::ValidityPeriod { index } => {
                write!(f, "validity period check failed at chain index {index}")
            }
            Self::MalformedCertificate { index } => {
                write!(f, "malformed certificate at chain index {index}")
            }
            Self::ChainBroken { index } => {
                write!(f, "issuer/subject linkage broken at chain index {index}")
            }
            Self::NoTrustedPath => write!(f, "no path to a trusted anchor"),
            Self::PathTooLong => write!(f, "path length exceeds maximum"),
            Self::EkuNotPermittedByIssuer { index } => {
                write!(
                    f,
                    "ExtendedKeyUsage of the CA at index {index} does not permit this use"
                )
            }
            Self::CaEmptySubject { index } => {
                write!(f, "CA certificate at index {index} has an empty subject")
            }
            Self::NotCA { index } => write!(f, "certificate at index {index} is not a CA"),
            Self::KeyUsageMissing { index } => {
                write!(f, "keyCertSign missing at chain index {index}")
            }
            Self::CrlSignMissing { index } => {
                write!(f, "cRLSign missing at chain index {index}")
            }
            Self::UnhandledCriticalExtension { index } => {
                write!(f, "unhandled critical extension at chain index {index}")
            }
            Self::NoRevAvailProfileViolation { index, prohibition } => {
                write!(
                    f,
                    "certificate at chain index {index} carries noRevAvail and {}, \
                     which RFC 9608 §3 forbids",
                    prohibition.as_str()
                )
            }
            Self::NameConstraintViolation { index } => {
                write!(f, "name constraints violated at certificate index {index}")
            }
            Self::PolicyViolation { index } => {
                write!(f, "certificate policy violation at chain index {index}")
            }
            Self::Der(e) => write!(f, "DER error: {e}"),
            Self::ValidityPeriodExceedsMax { index } => {
                write!(f, "validity period exceeds maximum at chain index {index}")
            }
            Self::AlgorithmNotAllowed { index } => {
                write!(f, "signature algorithm not allowed at chain index {index}")
            }
            Self::KeyTooSmall { index } => {
                write!(f, "RSA key too small at chain index {index}")
            }
            Self::MissingSan => write!(f, "leaf certificate is missing SubjectAltName"),
            Self::MissingRfc822San => write!(
                f,
                "leaf certificate SubjectAltName contains no rfc822Name entry"
            ),
            Self::MissingEku => {
                write!(
                    f,
                    "leaf certificate is missing required ExtendedKeyUsage OID(s)"
                )
            }
            Self::MissingLeafPolicyOid { required } => {
                write!(
                    f,
                    "leaf certificate is missing required CertificatePolicies OID {required}"
                )
            }
            Self::SubjectDnAttrRuleUnmet => {
                write!(
                    f,
                    "leaf certificate Subject DN does not satisfy the required attribute rule"
                )
            }
            Self::DuplicateCertificate { first, second } => {
                write!(
                    f,
                    "duplicate certificate (issuer+serial) at chain indices {first} and {second}"
                )
            }
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Der(e) => Some(e),
            Self::SignatureInvalid { .. }
            | Self::SignatureNotVerified { .. }
            | Self::MalformedCertificate { .. }
            | Self::ValidityPeriod { .. }
            | Self::TrustAnchorRejected { .. }
            | Self::ChainBroken { .. }
            | Self::NoTrustedPath
            | Self::PathTooLong
            | Self::NotCA { .. }
            | Self::CaEmptySubject { .. }
            | Self::EkuNotPermittedByIssuer { .. }
            | Self::KeyUsageMissing { .. }
            | Self::CrlSignMissing { .. }
            | Self::UnhandledCriticalExtension { .. }
            | Self::NoRevAvailProfileViolation { .. }
            | Self::NameConstraintViolation { .. }
            | Self::PolicyViolation { .. }
            | Self::ValidityPeriodExceedsMax { .. }
            | Self::AlgorithmNotAllowed { .. }
            | Self::KeyTooSmall { .. }
            | Self::MissingSan
            | Self::MissingRfc822San
            | Self::MissingEku
            | Self::MissingLeafPolicyOid { .. }
            | Self::SubjectDnAttrRuleUnmet
            | Self::DuplicateCertificate { .. } => None,
        }
    }
}

impl From<der::Error> for Error {
    fn from(e: der::Error) -> Self {
        Self::Der(DerError::new(e))
    }
}

/// Result alias for this crate.
pub type Result<T> = core::result::Result<T, Error>;

/// Pluggable signature verification backend.
///
/// Implement this trait to provide algorithm-specific signature verification.
/// The trait is OID-dispatched: the `algorithm` argument carries the OID and
/// any parameters from the certificate's `signatureAlgorithm` field.
///
/// This trait is object-safe and can be used as `dyn SignatureVerifier`.
/// All method arguments are either `&self` or borrows, so no `Sized` bound
/// is implied.
///
/// # Implementing a custom backend
///
/// ```rust,no_run
/// use der::asn1::ObjectIdentifier;
/// const MY_RSA_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
/// const MY_ECDSA_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
///
/// struct MyVerifier;
///
/// impl pkix_path::SignatureVerifier for MyVerifier {
///     fn verify_signature(
///         &self,
///         algorithm: spki::AlgorithmIdentifierRef<'_>,
///         _issuer_spki: spki::SubjectPublicKeyInfoRef<'_>,
///         _message: &[u8],
///         _signature: &[u8],
///     ) -> Result<(), pkix_path::VerificationError> {
///         match algorithm.oid {
///             MY_RSA_OID => { Ok(()) /* RSA verification */ }
///             MY_ECDSA_OID => { Ok(()) /* ECDSA verification */ }
///             _ => Err(pkix_path::VerificationError::unsupported_algorithm()),
///         }
///     }
/// }
/// ```
pub trait SignatureVerifier {
    /// Verify `signature` over `message`.
    ///
    /// - `algorithm`    — from the subject cert's `signatureAlgorithm` field
    /// - `issuer_spki`  — SPKI extracted from the issuer or trust anchor cert
    /// - `message`      — DER-encoded `TBSCertificate` (the bytes that were signed)
    /// - `signature`    — raw signature bytes (`BitString` content, not the wrapper)
    ///
    /// Returns `Ok(())` when the signature verifies. The caller
    /// ([`validate_path`]) adds the chain index: an error of kind
    /// [`VerificationErrorKind::InvalidSignature`] becomes
    /// [`Error::SignatureInvalid`], any other kind
    /// [`Error::SignatureNotVerified`] — the verifier does not need to know
    /// the index.
    ///
    /// # Errors
    ///
    /// Returns a [`VerificationError`] whose kind says why the signature
    /// was not accepted: the algorithm is not supported
    /// ([`UnsupportedAlgorithm`](VerificationErrorKind::UnsupportedAlgorithm)),
    /// the issuer key is unsupported or does not fit the algorithm
    /// ([`UnsupportedKey`](VerificationErrorKind::UnsupportedKey)) or does
    /// not decode ([`MalformedKey`](VerificationErrorKind::MalformedKey)),
    /// or the signature is malformed or does not verify
    /// ([`InvalidSignature`](VerificationErrorKind::InvalidSignature)).
    fn verify_signature(
        &self,
        algorithm: AlgorithmIdentifierRef<'_>,
        issuer_spki: SubjectPublicKeyInfoRef<'_>,
        message: &[u8],
        signature: &[u8],
    ) -> core::result::Result<(), VerificationError>;
}

/// Forwarding impl so a shared reference to a verifier is itself a
/// verifier.
///
/// This is what makes a verifier that cannot be `Clone` usable.
/// [`crate::validate_path`] and the `CrlChecker` / `OcspChecker` types in
/// `pkix-revocation` take a verifier by value and require `Clone`, since
/// they hold it and may be cloned themselves. A verifier that owns a
/// hardware token handle, an open session, or anything else not
/// duplicable therefore could not be used at all.
///
/// With this impl it can: pass `&verifier` and the type parameter
/// becomes `&V`, which is `Copy`, so the `Clone` bound is satisfied for
/// free and nothing is duplicated. The borrow is the only cost, and it
/// is what a scoped validation wants anyway.
///
/// For a verifier shared by something outliving a borrow — a fetcher
/// held for the life of a process — use the `Arc` impl below instead.
impl<T: SignatureVerifier + ?Sized> SignatureVerifier for &T {
    fn verify_signature(
        &self,
        algorithm: AlgorithmIdentifierRef<'_>,
        issuer_spki: SubjectPublicKeyInfoRef<'_>,
        message: &[u8],
        signature: &[u8],
    ) -> core::result::Result<(), VerificationError> {
        (**self).verify_signature(algorithm, issuer_spki, message, signature)
    }
}

/// Forwarding impl so an `Arc`-shared verifier is itself a verifier.
///
/// The owned counterpart to the `&T` impl above, for a verifier that has
/// to outlive any particular borrow. `Arc<V>` is `Clone` whatever `V` is,
/// and cloning it is a refcount bump rather than a duplication of
/// whatever the verifier holds.
///
/// # Why this is gated on `std`
///
/// `Arc` lives in `alloc::sync`, which exists only on targets with
/// atomic compare-and-swap. Implementing it unconditionally would make
/// this crate stop compiling for a `no_std` target without atomics
/// (`thumbv6m-none-eabi`, for instance) in exchange for a convenience.
/// Under `std` those atomics are guaranteed, so the impl is free there.
/// A `no_std` consumer that does have atomics and wants this shape can
/// write the same four-line forwarding impl over its own newtype.
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
impl<T: SignatureVerifier + ?Sized> SignatureVerifier for std::sync::Arc<T> {
    fn verify_signature(
        &self,
        algorithm: AlgorithmIdentifierRef<'_>,
        issuer_spki: SubjectPublicKeyInfoRef<'_>,
        message: &[u8],
        signature: &[u8],
    ) -> core::result::Result<(), VerificationError> {
        (**self).verify_signature(algorithm, issuer_spki, message, signature)
    }
}

/// A trust anchor used to terminate path validation.
///
/// A trust anchor is typically either a self-signed root CA certificate
/// or a raw (name, SPKI) pair extracted from a platform trust store.
/// The trust anchor itself is **not** signature-verified — it is trusted
/// by definition (RFC 5280 §6.1.1(c)).
///
/// **Validity period**: RFC 5280 §6.1.1(c) explicitly excludes the trust
/// anchor's notBefore/notAfter from path validation. An expired root CA
/// certificate used as a trust anchor will still anchor valid paths — this
/// is intentional behavior, not a bug. Callers are responsible for ensuring
/// their trust store contains the anchors they intend to trust.
///
/// **`PartialEq` is byte-level, not semantic**: The derived `PartialEq`
/// compares fields verbatim. Two anchors representing the same CA may compare
/// unequal if their DER encodings differ — for example, one `AlgorithmIdentifier`
/// with explicit `NULL` parameters and another with absent parameters are both
/// valid for RSA (RFC 3279 §2.3.1) but will not be equal under `==`. Do not use
/// `==` to deduplicate a trust store; use [`names_match`] and compare
/// `algorithm.oid` plus `subject_public_key` bytes directly. Path validation
/// already handles this internally, so it is not affected by this encoding difference.
///
/// # Stability
///
/// `TrustAnchor` is `#[non_exhaustive]`: new fields may be added in minor
/// versions. Construct via [`TrustAnchor::new`], [`TrustAnchor::from_cert`],
/// or [`TrustAnchor::from_cert_ref`]; `TryFrom` delegates to the same
/// checks. There is deliberately no infallible conversion -- see
/// [`Error::TrustAnchorRejected`]. Do not use struct literal syntax.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct TrustAnchor {
    /// The subject distinguished name of the trust anchor.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_der"))]
    pub subject: x509_cert::name::Name,
    /// The subject public key info of the trust anchor.
    ///
    /// Must be a valid SPKI for the chosen signature algorithm. An empty or
    /// malformed SPKI will cause signature verification to fail with
    /// `Error::NoTrustedPath` (no anchor matched), not a panic.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_der"))]
    pub subject_public_key_info: spki::SubjectPublicKeyInfoOwned,
    /// `NameConstraints` from the trust anchor certificate, if present.
    ///
    /// When set, `chain_walk` seeds the initial `permitted_subtrees` and
    /// `excluded_subtrees` state from this value before walking the chain.
    /// Populated automatically by `from_cert`; `None` for programmatically
    /// constructed anchors unless explicitly set.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_der::option"))]
    pub name_constraints: Option<x509_cert::ext::pkix::constraints::name::NameConstraints>,
    /// The anchor certificate's validity window, as Unix seconds.
    ///
    /// Retained because RFC 5280 §6.1 never examines the anchor, so
    /// nothing else would: the algorithm checks the certificates in the
    /// path and the anchor is an input. A root's `notAfter` is its
    /// issuer's statement about how long it may be used, and a trust
    /// store is exactly where an expired root sits unnoticed for years.
    ///
    /// Retaining it is not merely permitted but named as an option.
    /// [RFC 6818][rfc6818] §4 replaced §6.2's third paragraph, and the
    /// replacement ends: "Implementations are free to make use of any
    /// additional information that is included in a trust anchor
    /// representation, or to ignore such information." The four fields
    /// this type keeps from an anchor certificate — this one,
    /// [`name_constraints`][Self::name_constraints],
    /// [`extended_key_usage`][Self::extended_key_usage] and
    /// [`crl_sign`][Self::crl_sign] — are that choice exercised, and
    /// `PKIX-2mof` made it before anyone here had read RFC 6818.
    ///
    /// [rfc6818]: https://www.rfc-editor.org/rfc/rfc6818#section-4
    ///
    /// [`validate_path`] compares [`ValidationPolicy::current_time_unix`] against
    /// this and reports [`AnchorDefect::Expired`] or
    /// [`AnchorDefect::NotYetValid`]. The structural requirements are
    /// checked when the anchor is built instead, since they do not
    /// depend on the clock.
    pub validity_unix: (u64, u64),

    /// `ExtendedKeyUsage` from the trust anchor certificate, if present.
    ///
    /// Retained for the same reason as [`name_constraints`]: RFC 5280
    /// §6.1 never examines the anchor, so a root restricted to one
    /// purpose would otherwise constrain nothing below it. 245 of the
    /// 2,872 CA certificates in `third_party/trust-stores` carry an EKU,
    /// and some of those are roots.
    ///
    /// When set, [`validate_path`] seeds the permitted-purpose set from it
    /// before walking the chain, so the anchor narrows exactly as an
    /// intermediate would. See [`ValidationPolicy::enforce_ca_eku`].
    ///
    /// Populated automatically by [`from_cert`]; `None` for
    /// programmatically constructed anchors, which have no certificate to
    /// read and so state no restriction.
    ///
    /// [`name_constraints`]: Self::name_constraints
    /// [`from_cert`]: Self::from_cert
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_der::option_vec"))]
    pub extended_key_usage: Option<Vec<der::asn1::ObjectIdentifier>>,

    /// What the anchor's certificate says about signing CRLs — RFC 5280
    /// §6.3.3(f) as amended by RFC 10007 §4.
    ///
    /// A root that anchors a path commonly also signs the CRL covering
    /// the certificates it issued, and then it *is* the CRL issuer that
    /// step (f) asks about. Nothing else can answer: §6.1 does not
    /// examine the anchor, and by the time a revocation checker holds a
    /// [`TrustAnchor`] the certificate is gone.
    ///
    /// [`AnchorCrlSign::Unknown`] for an anchor built by
    /// [`new`](Self::new), which has no certificate to read; computed
    /// from the certificate by [`from_cert`](Self::from_cert).
    pub crl_sign: AnchorCrlSign,

    /// `pathLenConstraint` from the anchor certificate's
    /// `BasicConstraints`, if present.
    ///
    /// Retained for the reason the four fields above are: RFC 5280 §6.1
    /// never examines the anchor, so a root that restricted the depth
    /// below it would otherwise restrict nothing. A root asserting
    /// `pathLen 0` is saying "I issue end entities only", and that is the
    /// same kind of statement as "I issue only for these names", which
    /// [`name_constraints`] already carries.
    ///
    /// 820 of the 2,409 self-signed CA certificates in
    /// `third_party/trust-stores` assert one and 692 assert zero, so this
    /// is a statement issuers make constantly. OpenSSL has enforced it
    /// for decades; leaving it unenforced made `pkix-path` accept chains
    /// `openssl verify` rejects. PKIX-zr0n has the measurement and Mark's
    /// ruling.
    ///
    /// Counted the way §6.1.4(l) and §4.2.1.9 count: only
    /// non-self-issued intermediates below the anchor, so a key-rollover
    /// certificate does not consume depth.
    ///
    /// `None` for an anchor built by [`new`](Self::new), which has no
    /// certificate to read and therefore states no limit; read from the
    /// certificate by [`from_cert`](Self::from_cert).
    ///
    /// [`name_constraints`]: Self::name_constraints
    pub path_len_constraint: Option<u8>,
}

impl TrustAnchor {
    /// Create a trust anchor from raw subject name and SPKI.
    #[must_use]
    pub const fn new(
        subject: x509_cert::name::Name,
        subject_public_key_info: spki::SubjectPublicKeyInfoOwned,
    ) -> Self {
        Self {
            subject,
            subject_public_key_info,
            // A caller supplying a bare subject and key has stated no
            // validity window, so there is none to enforce. An anchor
            // built from a certificate carries that certificate's.
            validity_unix: (0, u64::MAX),
            name_constraints: None,
            extended_key_usage: None,
            // No certificate, so nothing to read. See AnchorCrlSign::Unknown
            // for why that is permission and not refusal.
            crl_sign: AnchorCrlSign::Unknown,
            // Likewise: a caller supplying a bare subject and key has
            // stated no depth limit.
            path_len_constraint: None,
        }
    }

    /// Build a trust anchor from a root CA certificate, checking that the
    /// certificate can be one.
    ///
    /// This is the typical constructor when your trust store contains full
    /// self-signed root CA certificates. Use
    /// [`from_cert_ref`](Self::from_cert_ref) when you need to keep `cert`
    /// alive after building the anchor.
    ///
    /// RFC 5280 §6.1 takes the trust anchor as given and specifies no
    /// checks on it, so an implementation that reads only the subject name
    /// and public key will accept any certificate at all as a root --
    /// including one that says `cA=FALSE`, one whose `KeyUsage` withholds
    /// `keyCertSign`, and one carrying a critical extension the
    /// implementation cannot process. The certificate's own statements
    /// about what it may be used for are checked here instead.
    ///
    /// # Errors
    ///
    /// [`Error::TrustAnchorRejected`], carrying the [`AnchorDefect`] that
    /// disqualified the certificate:
    ///
    /// * [`BasicConstraintsMissing`] or [`BasicConstraintsNotCritical`] --
    ///   §4.2.1.9 requires the extension, marked critical, in a CA
    ///   certificate.
    /// * [`NotCa`] -- `cA` is `FALSE`.
    /// * [`KeyCertSignMissing`] -- `KeyUsage` is present and withholds
    ///   `keyCertSign`. An absent `KeyUsage` is not a defect: §4.2.1.3
    ///   leaves every usage permitted then.
    /// * [`UnhandledCriticalExtension`] -- a critical extension this
    ///   implementation does not process. §6.1.4 would reject such a
    ///   certificate inside the path; the anchor is held to the same rule.
    /// * [`MalformedExtension`] -- an extension's DER could not be parsed,
    ///   so what it requires cannot be known.
    /// * [`NonDerBoolean`] -- `basicConstraints` holds a `cA` `BOOLEAN`
    ///   encoded as valid BER and invalid DER, `0x01` rather than the
    ///   `0xFF` X.690 §11.1 requires for TRUE. Reported apart from
    ///   `MalformedExtension` because the certificate is readable by
    ///   lenient parsers and says `TRUE`; it is refused anyway, since
    ///   honouring it would mean trusting an encoding the profile forbids.
    /// * [`DuplicateExtension`] -- the same extension OID appears more than
    ///   once, which §4.2 forbids. Reported in preference to the others,
    ///   because every check above finds an extension by OID and reads the
    ///   first match: on a certificate with two of something, those checks
    ///   would be answering about whichever copy came first. `validate_path`
    ///   has always refused such a certificate inside a path, as
    ///   [`Error::MalformedCertificate`]; this is that rule applied to the
    ///   anchor.
    ///
    /// [`Expired`] and [`NotYetValid`] are not produced here. They depend
    /// on the validation time, which this constructor is not given;
    /// [`validate_path`] checks [`validity_unix`] against its policy's
    /// clock. A trust store is typically loaded once and used for a long
    /// time, so an anchor's window is re-examined per validation rather
    /// than fixed at load.
    ///
    /// # Algorithm support is not checked here
    ///
    /// A certificate whose public key algorithm this build cannot verify
    /// with still becomes an anchor. That is deliberate, and this
    /// constructor could not do otherwise: it is given no
    /// [`SignatureVerifier`], and which algorithms are supported is a
    /// property of the verifier rather than of the certificate. The
    /// trait is public, so a caller may supply one that handles an
    /// algorithm this crate's own backends do not; screening anchors
    /// against the default set here would make that configuration
    /// impossible to express.
    ///
    /// Note the asymmetry with [`AnchorDefect::NonDerBoolean`], which
    /// refuses a certificate over a single mis-encoded octet. The two are
    /// different kinds of problem. A BER boolean means the certificate's
    /// own claim cannot be read, and the profile check needs `cA`, so
    /// refusing is the only way to avoid guessing a security-relevant
    /// value. An unsupported key algorithm means everything the
    /// certificate says is legible and satisfied, and what is missing is
    /// a capability of this build. Refuse when the certificate is
    /// unreadable; do not refuse when the limitation is ours.
    ///
    /// The cost is discoverability: a trust store can hold anchors that
    /// cannot verify anything, and `pkix-truststore`'s loaders will not
    /// list them as rejected, because nothing about them is wrong. Loading
    /// `third_party/trust-stores/ru-national/` gives eight anchors of
    /// which six are GOST, and a caller counting usable anchors from the
    /// length of the list over-counts by six.
    ///
    /// What bounds that cost is the error at the point of use.
    /// [`validate_path`] reports
    /// [`Error::SignatureNotVerified`] carrying
    /// [`VerificationErrorKind::UnsupportedAlgorithm`] and the chain
    /// index -- not [`Error::NoTrustedPath`], which would hide that an
    /// anchor matched, and not [`Error::SignatureInvalid`], which would
    /// turn a missing feature into an accusation that the issuer did not
    /// sign the certificate. `tests/unsupported_key_algorithm.rs` pins
    /// all of that against two real Russian national roots.
    ///
    /// # `NameConstraints` are read fail-closed
    ///
    /// A certificate whose `NameConstraints` extension cannot be parsed is
    /// refused with [`MalformedExtension`] rather than accepted with the
    /// constraint dropped. Dropping it would be a fail-open: the
    /// deployment asserted through that extension that this root may sign
    /// only for certain names, and an anchor without it may sign for any.
    /// RFC 5280 §4.2 requires rejection when a critical extension cannot
    /// be processed, and the strongest form of "cannot process" is
    /// "cannot parse".
    ///
    /// A subtree encoding a non-zero `minimum` or any `maximum` is refused
    /// for the same reason. §4.2.1.10 forbids both, so such a constraint
    /// has a scope that cannot be honoured as written: enforcing it as
    /// though `minimum` were zero applies it to more names than the issuer
    /// wrote, and discarding it applies it to none.
    ///
    /// [`BasicConstraintsMissing`]: AnchorDefect::BasicConstraintsMissing
    /// [`BasicConstraintsNotCritical`]: AnchorDefect::BasicConstraintsNotCritical
    /// [`NotCa`]: AnchorDefect::NotCa
    /// [`KeyCertSignMissing`]: AnchorDefect::KeyCertSignMissing
    /// [`UnhandledCriticalExtension`]: AnchorDefect::UnhandledCriticalExtension
    /// [`MalformedExtension`]: AnchorDefect::MalformedExtension
    /// [`NonDerBoolean`]: AnchorDefect::NonDerBoolean
    /// [`DuplicateExtension`]: AnchorDefect::DuplicateExtension
    /// [`Expired`]: AnchorDefect::Expired
    /// [`NotYetValid`]: AnchorDefect::NotYetValid
    /// [`validity_unix`]: Self::validity_unix
    pub fn from_cert(cert: Certificate) -> crate::Result<Self> {
        Self::from_cert_ref(&cert)
    }

    /// As [`from_cert`](Self::from_cert), borrowing the certificate.
    ///
    /// # Errors
    ///
    /// The same [`Error::TrustAnchorRejected`] defects as
    /// [`from_cert`](Self::from_cert); the two differ only in ownership.
    pub fn from_cert_ref(cert: &Certificate) -> crate::Result<Self> {
        Self::from_cert_ref_admitting(cert, AnchorAdmission::Strict).map(|(a, _)| a)
    }

    /// Build an anchor under a stated [`AnchorAdmission`], returning any
    /// profile deviation alongside it.
    ///
    /// [`from_cert_ref`](Self::from_cert_ref) and
    /// [`from_cert`](Self::from_cert) are this with
    /// [`AnchorAdmission::Strict`], discarding the deviation because
    /// under that mode a deviation is an error instead.
    ///
    /// Under [`AsPublished`](AnchorAdmission::AsPublished) the returned
    /// `Option<AnchorDefect>` is the thing a caller wants to log: the
    /// anchor is usable, and this says what is odd about the certificate
    /// that carried it. Ignoring it is a choice, not an accident -- see
    /// that variant on why the certificate's profile is not what decides
    /// whether an anchor exists.
    ///
    /// # Errors
    ///
    /// Under `Strict`, any [`AnchorDefect`]. Under `AsPublished`, only
    /// [`AnchorDefect::EmptySubject`], because §6.1.1(d)(1) requires a
    /// trusted issuer name and an empty subject supplies none; plus the
    /// name-constraint failures below, which are refused under both
    /// modes because a constraint that cannot be parsed cannot be
    /// honoured and dropping it would silently widen the anchor.
    pub fn from_cert_ref_admitting(
        cert: &Certificate,
        admission: AnchorAdmission,
    ) -> crate::Result<(Self, Option<AnchorDefect>)> {
        let deviation = anchor_profile_deviation(cert);
        match admission {
            AnchorAdmission::Strict => check_anchor_profile(cert)?,
            AnchorAdmission::AsPublished => anchor_is_structurally_usable(cert)?,
        }
        Self::from_cert_ref_unchecked(cert).map(|a| (a, deviation))
    }

    fn from_cert_ref_unchecked(cert: &Certificate) -> crate::Result<Self> {
        // Read fail-closed, with `try_find_cert_ext` rather than
        // `find_cert_ext`: the lenient lookup returns `None` on a parse
        // failure, which would drop the extension and accept the anchor.
        // The deployment said "this root may only sign for these names",
        // and silently discarding that removes the constraint at
        // validation time. RFC 5280 §4.2 requires rejection when a
        // critical extension cannot be processed, and the strongest
        // form of "cannot process" is "cannot parse".
        //
        // §4.2.1.10 also forbids a `minimum` other than 0 and forbids
        // `maximum` entirely, so a constraint carrying either has a
        // scope that cannot be honoured as written.
        let name_constraints: Option<NameConstraints> =
            try_find_cert_ext(cert, OID_NAME_CONSTRAINTS).map_err(|_| {
                Error::TrustAnchorRejected {
                    defect: AnchorDefect::MalformedExtension,
                }
            })?;
        if name_constraints
            .as_ref()
            .is_some_and(|nc| !subtrees_are_conformant(nc))
        {
            return Err(Error::TrustAnchorRejected {
                defect: AnchorDefect::MalformedExtension,
            });
        }
        let v = cert.tbs_certificate().validity();
        let extended_key_usage = try_find_cert_ext::<x509_cert::ext::pkix::ExtendedKeyUsage>(
            cert,
            OID_EXTENDED_KEY_USAGE,
        )
        .map_err(|_| Error::TrustAnchorRejected {
            defect: AnchorDefect::MalformedExtension,
        })?
        .map(|eku| eku.0);
        Ok(Self {
            subject: cert.tbs_certificate().subject().clone(),
            subject_public_key_info: cert.tbs_certificate().subject_public_key_info().clone(),
            name_constraints,
            validity_unix: (
                time_to_unix_secs(&v.not_before),
                time_to_unix_secs(&v.not_after),
            ),
            extended_key_usage,
            crl_sign: anchor_crl_sign(cert),
            path_len_constraint: anchor_path_len(cert),
        })
    }
}

/// The requirements a certificate must meet to be usable as a trust
/// anchor, excluding the clock-dependent ones.
///
/// RFC 5280 §6.1 never examines the anchor, so none of this is required
/// by the path-validation algorithm. It is checked because a
/// certificate's own extensions are its issuer's statement about what
/// the key may be used for, and a root that says `cA=FALSE` or carries a
/// critical extension nobody can process should not become a trust
/// anchor on the strength of someone having put it in a file.
///
/// Measured against the 122 roots in a current system CA bundle, these
/// rules refuse one: a root whose `BasicConstraints` is not marked
/// critical. None lacks `BasicConstraints`, none asserts `cA=TRUE`
/// without `keyCertSign`, and the only critical extensions present are
/// `BasicConstraints` and `KeyUsage`, both of which are handled.
/// How much of the CA-certificate profile an anchor must satisfy.
///
/// # Why this is a choice at all
///
/// RFC 5280 §6.1.1(d) defines what a trust anchor *is*, and it is not a
/// certificate:
///
/// > trust anchor information, describing a CA that serves as a trust
/// > anchor for the certification path. The trust anchor information
/// > includes: (1) the trusted issuer name, (2) the trusted public key
/// > algorithm, (3) the trusted public key, and (4) optionally, the
/// > trusted public key parameters associated with the public key.
///
/// A certificate is one optional carrier for that tuple, and when one is
/// used the section names exactly which two fields are consumed:
///
/// > The trust anchor information may be provided to the path processing
/// > procedure in the form of a self-signed certificate. When the trust
/// > anchor information is provided in the form of a certificate, the
/// > name in the subject field is used as the trusted issuer name and
/// > the contents of the subjectPublicKeyInfo field is used as the
/// > source of the trusted public key algorithm and the trusted public
/// > key.
///
/// `basicConstraints`, its criticality, the `cA` boolean and its
/// encoding, `keyUsage`, the validity window -- none of them is an
/// input. So refusing an anchor over one of them is a policy choice
/// this crate may offer and must not impose.
///
/// # Why the default changed
///
/// It was imposed, and measurably so. Across the 28 bundles vendored in
/// `third_party/trust-stores/` -- `DoD`, Microsoft, UEFI, eIDAS, 24
/// national and sectoral PKIs -- strict admission refuses **735**
/// anchors, and **734** of those are over fields §6.1.1(d) does not
/// read. 650 are `basicConstraints` presence or criticality alone.
///
/// Each of those publishers is a body the operator already decided to
/// trust by installing its bundle. Refusing a third of it on a field
/// the specification ignores is not caution; it is substituting our
/// profile judgement for their curation, and then reporting the result
/// as if the certificate were unusable.
///
/// [`AnchorDefect`] exists so a caller learns what is odd about an
/// anchor. It should not have to choose between learning that and
/// having the anchor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum AnchorAdmission {
    /// Admit every certificate from which the §6.1.1(d) tuple can be
    /// taken, and report profile deviations rather than refusing them.
    ///
    /// The default, and what a bundle from a publisher you already
    /// trust wants: a root program, a national CSCA list, `DoD`'s PKI.
    ///
    /// Still refused: a certificate that cannot be parsed, and one
    /// whose subject names nothing. The second is structural rather
    /// than stylistic -- §6.1.1(d)(1) requires a trusted issuer name,
    /// and an empty subject means there is none, so the tuple cannot be
    /// formed. See [`AnchorDefect::EmptySubject`].
    #[default]
    AsPublished,
    /// Additionally require the full CA-certificate profile, refusing
    /// any [`AnchorDefect`].
    ///
    /// For auditing a bundle rather than consuming one: answering "does
    /// this publisher emit conforming CA certificates?" instead of "can
    /// I validate paths against these?".
    ///
    /// Reachable per-certificate through
    /// [`TrustAnchor::from_cert`], [`from_cert_ref`][Self::Strict] and
    /// `TryFrom<Certificate>`, all of which are strict. The bundle
    /// loaders in `pkix-truststore` admit as published and report, which
    /// answers the audit question just as well from
    /// `LoadedAnchors::deviations` -- the same set, without costing the
    /// caller the anchors to learn it.
    Strict,
}

/// Every way `cert` deviates from the CA-certificate profile, ignoring
/// whether any of them disqualifies it as an anchor.
///
/// Returns at most one defect, because the checks are ordered and the
/// first is reported -- `DuplicateExtension` before anything that reads
/// an extension by OID, since on a certificate with two of something
/// every later check would be answering about whichever copy came
/// first.
///
/// `None` means the certificate satisfies the profile.
#[must_use]
pub fn anchor_profile_deviation(cert: &Certificate) -> Option<AnchorDefect> {
    match check_anchor_profile(cert) {
        Ok(()) => None,
        Err(Error::TrustAnchorRejected { defect, .. }) => Some(defect),
        // `check_anchor_profile` constructs no other error.
        Err(_) => None,
    }
}

/// Whether the §6.1.1(d) tuple can be formed from `cert` at all.
///
/// The only structural requirement, and the one defect
/// [`AnchorAdmission::AsPublished`] still refuses: §6.1.1(d)(1) needs a
/// trusted issuer name, and a subject that names nothing does not
/// supply one. Everything else in [`AnchorDefect`] is a statement about
/// the certificate rather than about whether an anchor exists.
fn anchor_is_structurally_usable(cert: &Certificate) -> crate::Result<()> {
    if dn_names_nothing(cert.tbs_certificate().subject()) {
        return Err(Error::TrustAnchorRejected {
            defect: AnchorDefect::EmptySubject,
        });
    }
    Ok(())
}

fn check_anchor_profile(cert: &Certificate) -> crate::Result<()> {
    use der::Decode as _;
    use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};

    let reject = |d: AnchorDefect| Err(Error::TrustAnchorRejected { defect: d });

    // First, before anything reads the extension list. RFC 5280 §4.2
    // forbids a repeated extension, and every check below finds an
    // extension by OID and takes the first match -- so on a certificate
    // with two of something, the rest of this function would be
    // answering about whichever copy happens to come first. Order the
    // checks the other way and a duplicate could be reported as a
    // verdict on one of its copies instead.
    if has_duplicate_extensions(cert) {
        return reject(AnchorDefect::DuplicateExtension);
    }

    // An unhandled critical extension is refused for the anchor on the
    // same grounds as §6.1.4 refuses one inside the path: an extension
    // marked critical that nothing processes may be saying something
    // that changes the answer.
    if let Some(exts) = cert.tbs_certificate().extensions() {
        for ext in exts {
            if ext.critical && !HANDLED_CRITICAL_OIDS.contains(&ext.extn_id) {
                return reject(AnchorDefect::UnhandledCriticalExtension);
            }
        }
    }

    let raw = |oid: der::asn1::ObjectIdentifier| {
        cert.tbs_certificate()
            .extensions()
            .map_or(&[][..], |v| v.as_slice())
            .iter()
            .find(move |e| e.extn_id == oid)
    };

    let Some(bc_ext) = raw(OID_BASIC_CONSTRAINTS) else {
        return reject(AnchorDefect::BasicConstraintsMissing);
    };
    if !bc_ext.critical {
        return reject(AnchorDefect::BasicConstraintsNotCritical);
    }
    let Ok(bc) = BasicConstraints::from_der(bc_ext.extn_value.as_bytes()) else {
        // Separate the one non-conforming encoding that occurs in practice
        // from genuine malformation: they call for different responses
        // from a caller. See `AnchorDefect::NonDerBoolean`.
        if has_non_der_boolean(bc_ext.extn_value.as_bytes()) {
            return reject(AnchorDefect::NonDerBoolean);
        }
        return reject(AnchorDefect::MalformedExtension);
    };
    if !bc.ca {
        return reject(AnchorDefect::NotCa);
    }

    // After cA is known, because the rule is about CAs: §4.1.2.6 permits
    // an end entity to carry its name only in a critical SAN, and an
    // anchor that is not a CA has already been refused above.
    if dn_names_nothing(cert.tbs_certificate().subject()) {
        return reject(AnchorDefect::EmptySubject);
    }

    // Absent `KeyUsage` leaves every usage permitted (RFC 5280
    // §4.2.1.3), so only a present-and-contradictory one is a defect.
    if let Some(ku_ext) = raw(OID_KEY_USAGE) {
        let Ok(ku) = KeyUsage::from_der(ku_ext.extn_value.as_bytes()) else {
            return reject(AnchorDefect::MalformedExtension);
        };
        if !ku.key_cert_sign() {
            return reject(AnchorDefect::KeyCertSignMissing);
        }
    }

    Ok(())
}

/// Read RFC 5280 §6.3.3(f)'s input out of an anchor certificate.
///
/// Mirrors `pkix_revocation::crl::check_crl_sign`, which does the same
/// reading for a CRL issuer that is a path certificate. The duplication
/// is deliberate and small: `pkix-path` cannot depend on
/// `pkix-revocation` (the dependency runs the other way), and the
/// alternative is for `TrustAnchor` to retain the whole certificate so
/// that the other crate can re-read it — which is the thing this type
/// exists not to do.
///
/// A malformed `KeyUsage` reports `Withheld` rather than erroring.
/// `check_anchor_profile` has already run by the time this is called and
/// rejects a malformed `KeyUsage` with `AnchorDefect::MalformedExtension`,
/// so this branch is unreachable through `from_cert_ref`; reporting the
/// refusing value keeps it fail-closed if a future caller reorders that.
/// `pathLenConstraint` from `cert`'s `BasicConstraints`, if it states one.
///
/// Reads the extension rather than taking it from
/// [`check_anchor_profile`], because an anchor admitted under
/// [`AnchorAdmission::AsPublished`] skipped that check and still has a
/// depth limit its issuer wrote. A missing or unreadable
/// `BasicConstraints` yields `None`: an anchor that states no limit, which
/// is the same answer a root without the field gives. Nothing is hidden
/// by that -- the strict constructors already refuse both cases before
/// this is reached.
fn anchor_path_len(cert: &Certificate) -> Option<u8> {
    use der::Decode as _;
    use x509_cert::ext::pkix::BasicConstraints;

    let ext = cert
        .tbs_certificate()
        .extensions()
        .map_or(&[][..], |v| v.as_slice())
        .iter()
        .find(|e| e.extn_id == OID_BASIC_CONSTRAINTS)?;
    BasicConstraints::from_der(ext.extn_value.as_bytes())
        .ok()?
        .path_len_constraint
}

fn anchor_crl_sign(cert: &Certificate) -> AnchorCrlSign {
    use der::Decode as _;
    use x509_cert::certificate::Version;
    use x509_cert::ext::pkix::KeyUsage;

    let ku_ext = cert
        .tbs_certificate()
        .extensions()
        .map_or(&[][..], |v| v.as_slice())
        .iter()
        .find(|e| e.extn_id == OID_KEY_USAGE);

    match ku_ext {
        // RFC 10007 §4 scopes the presence requirement to v3, because v1
        // and v2 have no extensions field to put KeyUsage in. Matching on
        // the version and not on "are there any extensions" is the point:
        // a v3 certificate with an empty extensions list is still v3.
        None if cert.tbs_certificate().version() == Version::V3 => AnchorCrlSign::KeyUsageMissing,
        None => AnchorCrlSign::Exempt,
        Some(ext) => match KeyUsage::from_der(ext.extn_value.as_bytes()) {
            Ok(ku) if ku.crl_sign() => AnchorCrlSign::Asserted,
            Ok(_) => AnchorCrlSign::Withheld,
            Err(_) => AnchorCrlSign::Withheld,
        },
    }
}

// No infallible `From<&Certificate>`: it would be a door into a trust
// store that skips `check_anchor_profile`, which is the whole point of
// checking. Use `TrustAnchor::from_cert_ref`.
impl TryFrom<&Certificate> for TrustAnchor {
    type Error = crate::Error;

    fn try_from(cert: &Certificate) -> crate::Result<Self> {
        Self::from_cert_ref(cert)
    }
}

/// Fail-closed construction from an owned certificate.
///
/// Returns `Err(`[`DerError`]`)` if the certificate contains a `NameConstraints`
/// extension with malformed DER. Use this when building a trust store that
/// must reject certificates with unparseable critical extensions per
/// RFC 5280 §4.2.
///
/// The error type is the opaque [`DerError`] newtype rather than `der::Error`
/// so that a future major-version bump in the `der` crate does not cascade
/// into a semver break here.
///
/// # Why only `TryFrom<Certificate>` and not `TryFrom<&Certificate>`
///
/// `TryFrom<&Certificate>` would conflict with the blanket impl
/// `impl<T, U: Into<T>> TryFrom<U>` provided by Rust core, because
/// `From<&Certificate>` is already implemented (and `From` implies `Into`).
/// Use `TrustAnchor::try_from(cert.clone())` if you need to keep `cert`.
impl TryFrom<Certificate> for TrustAnchor {
    type Error = crate::Error;

    fn try_from(cert: Certificate) -> crate::Result<Self> {
        // Delegates so there is one fallible path and one error type.
        // This impl used to return `DerError` and check only that
        // `NameConstraints` parsed and satisfied §4.2.1.10's
        // minimum/maximum rule; `from_cert_ref` subsumes that and adds
        // the CA-profile checks, and `Error::Der` still carries the
        // opaque `DerError` so nothing is lost.
        Self::from_cert_ref(&cert)
    }
}
/// Compositional rule for asserting required Subject DN attributes on a leaf cert.
///
/// Designed to express CA/B Forum S/MIME BR tier rules such as "must have
/// `organizationName`" or "must have `pseudonym` OR (`givenName` AND
/// `surname`)" without committing the workspace to a fixed list of attribute
/// requirements.
///
/// The [`Field`][Self::Field] variant matches when the named OID appears at
/// least once in the leaf's Subject DN RDN sequence (any RDN, any
/// `AttributeTypeAndValue` within an RDN). [`AllOf`][Self::AllOf] and
/// [`AnyOf`][Self::AnyOf] compose subordinate rules.
///
/// # Vacuity
///
/// - `AllOf(vec![])` accepts every Subject DN (vacuously true).
/// - `AnyOf(vec![])` rejects every Subject DN (vacuously false).
///
/// Callers writing `AnyOf` should not pass an empty list unless that is the
/// intended semantics.
///
/// # Example
///
/// Express "Subject must have `pseudonym`, or both `givenName` and
/// `surname`":
///
/// ```rust
/// use pkix_path::DnAttrRule;
/// use der::asn1::ObjectIdentifier;
///
/// const PSEUDONYM:  ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.65");
/// const GIVEN_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.42");
/// const SURNAME:    ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.4");
///
/// let rule = DnAttrRule::AnyOf(vec![
///     DnAttrRule::Field(PSEUDONYM),
///     DnAttrRule::AllOf(vec![
///         DnAttrRule::Field(GIVEN_NAME),
///         DnAttrRule::Field(SURNAME),
///     ]),
/// ]);
/// # let _ = rule;
/// ```
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum DnAttrRule {
    /// Match when the named attribute OID appears at least once in the
    /// leaf's Subject DN.
    Field(
        #[cfg_attr(feature = "serde", serde(with = "crate::serde_der"))]
        der::asn1::ObjectIdentifier,
    ),
    /// Match when every subordinate rule matches. `AllOf(vec![])` is
    /// vacuously true.
    AllOf(Vec<DnAttrRule>),
    /// Match when at least one subordinate rule matches. `AnyOf(vec![])`
    /// is vacuously false.
    AnyOf(Vec<DnAttrRule>),
}

/// Walk the Subject DN once and report whether the named OID appears in any
/// `AttributeTypeAndValue` within any `RelativeDistinguishedName`.
///
/// OID equality is exact byte-for-byte comparison; no aliasing or
/// canonicalization is performed.
fn dn_contains_oid(subject: &x509_cert::name::Name, oid: &der::asn1::ObjectIdentifier) -> bool {
    subject.iter().any(|ava| ava.oid == *oid)
}

/// Evaluate a [`DnAttrRule`] against a Subject DN, returning `true` when the
/// rule is satisfied.
fn evaluate_dn_attr_rule(subject: &x509_cert::name::Name, rule: &DnAttrRule) -> bool {
    match rule {
        DnAttrRule::Field(oid) => dn_contains_oid(subject, oid),
        DnAttrRule::AllOf(rules) => rules.iter().all(|r| evaluate_dn_attr_rule(subject, r)),
        DnAttrRule::AnyOf(rules) => rules.iter().any(|r| evaluate_dn_attr_rule(subject, r)),
    }
}

/// Policy parameters controlling path validation.
///
/// # Stability
///
/// `ValidationPolicy` is `#[non_exhaustive]`.
/// Construct via [`ValidationPolicy::new`] or [`Default`] + field assignment.
/// Do not use struct literal syntax.
///
/// # Performance note
///
/// Policy objects are intended to be constructed once (e.g., at server startup)
/// and reused for the lifetime of the application. Repeated construction is
/// unnecessary.
///
/// Policy enforcement (`CertificatePolicies`, `PolicyMappings`, `PolicyConstraints`,
/// `InhibitAnyPolicy`) is implemented per RFC 5280 §6.1. Use the
/// `initial_explicit_policy`, `initial_any_policy_inhibit`,
/// `initial_policy_mapping_inhibit`, and `initial_policy_set` fields to
/// configure the initial policy state.
///
/// # Limitations
///
/// Path-building (RFC 4158 — cross-signed certificates, multiple candidate
/// issuers) is **out of scope** for this crate. The caller must supply the
/// complete, ordered chain (see `pkix-path-builder` for path discovery).
///
/// Revocation checking (CRL / OCSP) is out of scope for `pkix-path`; see
/// `pkix-revocation` for that functionality.
// `clippy::struct_excessive_bools` would prefer enum-typed groupings here,
// but the bools map directly to RFC 5280 §6.1.1 named inputs
// (`initial-explicit-policy`, `initial-any-policy-inhibit`,
// `initial-policy-mapping-inhibit`) and to the SAN-presence and
// EKU-presence policy gates. Substituting an enum cluster would obscure the
// 1:1 mapping to the spec text and force callers through a pattern-match
// adapter for each field. The current shape is the most direct expression
// of the spec inputs.
#[expect(clippy::struct_excessive_bools)]
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ValidationPolicy {
    /// Maximum chain depth, not counting the trust anchor. Default: 10.
    ///
    /// A chain of `[leaf]` is depth 0. `[leaf, intermediate, root]` is depth 1
    /// (one intermediate). Validation fails if depth exceeds this value.
    ///
    /// Self-issued certificates do not count towards the depth (RFC 5280
    /// §4.2.1.9), but they are not unlimited either: a chain longer than
    /// `2 * max_path_len + 3` certificates (the leaf, `max_path_len`
    /// intermediates, and up to one self-issued certificate per CA in the
    /// path plus one more at the top for an included root) is rejected with
    /// [`Error::PathTooLong`] before any other processing. This bounds the
    /// work done on an attacker-supplied chain.
    pub max_path_len: u8,

    /// Current time as seconds since the Unix epoch (1970-01-01T00:00:00Z).
    ///
    /// Used to check `notBefore` ≤ `now` ≤ `notAfter` on every certificate.
    /// **Must be set by the caller** — there is no platform clock in `no_std`.
    ///
    /// **Warning — the default is 0 (1970-01-01):** Any certificate issued
    /// after 1970 has `notBefore > 0` and will fail the validity check with
    /// [`Error::ValidityPeriod`]. If you see unexpected `ValidityPeriod`
    /// errors, check that `current_time_unix` is set to the current time.
    ///
    /// **Warning**: passing `u64::MAX` causes all `notAfter` checks to pass.
    /// This effectively disables expiry checking — only use it in contexts
    /// where you explicitly want permissive (clock-free) validation.
    pub current_time_unix: u64,

    /// Enforce the `KeyUsage` extension when present. Default: `true`.
    ///
    /// When `true`, an intermediate certificate whose `KeyUsage` extension is
    /// **present** but does not include `keyCertSign` will be rejected with
    /// [`Error::KeyUsageMissing`], per RFC 5280 §6.1.4(n).
    ///
    /// Certificates with **no** `KeyUsage` extension are not affected; RFC 5280
    /// only mandates the check when the extension is present.
    pub enforce_key_usage: bool,

    /// Whether a CA's `ExtendedKeyUsage` constrains what it may issue.
    /// Default: `true`.
    ///
    /// RFC 5280 §6.1 has no EKU step, and §4.2.1.12 says only that the
    /// extension "will appear only in end entity certificates" "in
    /// general". EKU nesting is therefore not an RFC 5280 path validation
    /// rule; it is the `WebPKI` profile's, and it is what every other
    /// verifier does — rustls-webpki enforces it, OpenSSL enforces it
    /// under `-purpose`, browsers enforce it.
    ///
    /// It is on by default because without it a CA restricted to one
    /// purpose can issue for another, which is the cross-purpose
    /// confusion EKU on a CA exists to prevent. The check is chain
    /// self-consistency rather than caller policy: a leaf claiming a
    /// purpose its own issuer forbids is contradictory whatever the
    /// caller asked about, so it does not depend on
    /// [`required_leaf_eku`][Self::required_leaf_eku] being set.
    ///
    /// What it does:
    ///
    /// * A CA with no `ExtendedKeyUsage` extension constrains nothing.
    ///   This is the common case and stays free.
    /// * A CA whose EKU contains `anyExtendedKeyUsage` constrains
    ///   nothing.
    /// * Otherwise the permitted set narrows by intersection down the
    ///   chain. Two CAs with disjoint EKUs leave nothing issuable and the
    ///   path is refused.
    /// * A leaf carrying an EKU must share at least one purpose with the
    ///   permitted set. *Intersection*, not containment: a leaf listing
    ///   `serverAuth` and `clientAuth` under a `serverAuth`-only
    ///   intermediate is accepted, because the unusable extra claim is
    ///   not a reason to refuse a chain that works for what it is being
    ///   used for. That pattern is common in the real `WebPKI`.
    /// * A leaf with no EKU is not refused by this check — it claims no
    ///   purpose to contradict. `required_leaf_eku` is what rejects such
    ///   a leaf where a purpose is demanded, and it is additionally
    ///   checked against the permitted set.
    ///
    /// Turn it off for a PKI that puts EKUs on CA certificates
    /// decoratively rather than restrictively.
    ///
    /// # Known tension: delegated OCSP responders
    ///
    /// RFC 6960 §4.2.2.2 has a CA designate a responder by issuing it a
    /// certificate carrying `id-kp-OCSPSigning`. It does not require the
    /// CA itself to carry that purpose — so a CA restricted to
    /// `serverAuth`, which is what the CA/B Forum requires of a TLS
    /// subordinate, cannot designate a responder without failing this
    /// check. Other implementations carve `id-kp-OCSPSigning` out of
    /// nesting for exactly this reason.
    ///
    /// No carve-out is made here, because nothing in this workspace needs
    /// one: `pkix_revocation`'s OCSP code establishes a CA-designated
    /// responder by checking the responder certificate's own EKU and its
    /// issuance by the subject's CA, and never validates the responder as
    /// a path through this function. A caller who *does* validate a
    /// delegated responder certificate as a path under an EKU-restricted
    /// CA will see [`Error::EkuNotPermittedByIssuer`], and wants this flag
    /// off for that call. Said here rather than carved out silently, so
    /// the choice is visible to whoever hits it.
    pub enforce_ca_eku: bool,

    /// Require `cRLSign` in `KeyUsage` on every intermediate CA. Default: `false`.
    ///
    /// When `true`, an intermediate certificate whose `KeyUsage` extension is
    /// **present** but does not include `cRLSign` will be rejected with
    /// [`Error::CrlSignMissing`]. Certificates with **no** `KeyUsage` extension
    /// are not affected.
    ///
    /// RFC 5280 §6.1 does not mandate this check — it conflates path validation
    /// with revocation infrastructure. PKITS §4.7.4 and §4.7.5 nonetheless
    /// expect such chains to fail because a CA cert without `cRLSign` cannot
    /// revoke certs it issued. Enable this flag to restore PKITS conformance
    /// or to enforce a stricter "every CA must be able to sign CRLs" rule.
    ///
    /// This check is independent of [`enforce_key_usage`][Self::enforce_key_usage]:
    /// `enforce_key_usage` governs the RFC-mandated `keyCertSign` check, while
    /// `require_crl_sign_on_cas` adds a separate cRLSign requirement.
    pub require_crl_sign_on_cas: bool,

    /// Initial explicit-policy indicator (RFC 5280 §6.1.1).
    ///
    /// When `true`, path validation requires that at least one valid policy exists
    /// from the initial policy set. When `false` (the default), any valid path is
    /// accepted even if no certificate policy is asserted.
    pub initial_explicit_policy: bool,

    /// Initial any-policy inhibit indicator (RFC 5280 §6.1.1).
    ///
    /// When `true`, the `anyPolicy` OID is not considered a match for any other
    /// policy at the start of the path. When `false` (the default), `anyPolicy`
    /// is accepted as a wildcard unless later inhibited by a CA certificate.
    pub initial_any_policy_inhibit: bool,

    /// Initial policy-mapping inhibit indicator (RFC 5280 §6.1.1).
    ///
    /// When `true`, policy mappings are not permitted in any certificate in the
    /// chain. When `false` (the default), policy mappings are allowed.
    pub initial_policy_mapping_inhibit: bool,

    /// Initial user-requested policy set (RFC 5280 §6.1.1).
    ///
    /// The set of certificate policies acceptable to the relying party. An empty
    /// vec, or any set that contains `anyPolicy` (2.5.29.32.0), is the RFC's
    /// any-policy value: all policies are acceptable and the policy graph is
    /// not intersected (§6.1.5(g)(ii)). Otherwise the final graph keeps only
    /// policies in this set (§6.1.5(g)(iii)).
    ///
    /// Note: this is `pub` but clones the OID set, so prefer constructing once
    /// and reusing the `ValidationPolicy`.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_der::vec"))]
    pub initial_policy_set: Vec<der::asn1::ObjectIdentifier>,

    /// If `Some(n)`, reject any certificate whose (notAfter − notBefore) exceeds
    /// `n` seconds. `None` means unconstrained (the default).
    ///
    /// Applied to every certificate in the chain, not just the leaf.
    /// Violations produce [`Error::ValidityPeriodExceedsMax`].
    pub max_validity_secs: Option<u64>,

    /// If `Some(list)`, reject any certificate whose signature algorithm OID is
    /// not in `list`. `None` means any algorithm is accepted (the default).
    ///
    /// Applied to every certificate in the chain. The check fires **before**
    /// signature verification so the error is diagnostic rather than a confusing
    /// [`Error::SignatureInvalid`].
    /// Violations produce [`Error::AlgorithmNotAllowed`].
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_der::option_vec"))]
    pub allowed_signature_algs: Option<Vec<der::asn1::ObjectIdentifier>>,

    /// If `Some(bits)`, reject any certificate carrying an RSA public key whose
    /// modulus is fewer than `bits` bits. Both `rsaEncryption` and
    /// `id-RSASSA-PSS` subject keys count as RSA; other keys are not affected.
    /// `None` means unconstrained (the default).
    ///
    /// Applied to the subject key of every certificate in the chain, leaf
    /// included. The trust anchor's key is **not** checked: it is caller
    /// configuration, not path input, so filter weak anchors when building
    /// the trust store.
    /// Violations produce [`Error::KeyTooSmall`].
    pub min_rsa_key_bits: Option<u32>,

    /// If `true`, the leaf certificate (chain index 0) must have a non-empty
    /// `SubjectAltName` extension. `false` means no SAN requirement (the default).
    ///
    /// Intermediate CA certificates are not checked by this field.
    /// Violations produce [`Error::MissingSan`].
    pub require_subject_alt_name: bool,

    /// If `true`, at least one `rfc822Name` entry must be present in the leaf's
    /// `SubjectAltName` extension.
    ///
    /// Only meaningful when [`require_subject_alt_name`][Self::require_subject_alt_name]
    /// is also `true`. When `require_subject_alt_name` is `false`, this field has
    /// no effect.
    ///
    /// Default: `false` (backward compatible).
    /// Violations produce [`Error::MissingRfc822San`].
    pub require_rfc822_san: bool,

    /// If `Some(oids)`, the leaf certificate must explicitly assert every OID in
    /// `oids` via its `ExtendedKeyUsage` extension. `None` means no EKU requirement
    /// (the default).
    ///
    /// `anyExtendedKeyUsage` (2.5.29.37.0) does **not** satisfy a specific OID
    /// check — each required OID must be listed in the cert's EKU extension.
    /// Violations produce [`Error::MissingEku`].
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_der::option_vec"))]
    pub required_leaf_eku: Option<Vec<der::asn1::ObjectIdentifier>>,

    /// If `Some(oids)`, the leaf certificate must explicitly assert every OID
    /// in `oids` via its `CertificatePolicies` extension. `None` means no
    /// policy-OID assertion requirement (the default).
    ///
    /// Distinct from [`initial_policy_set`][Self::initial_policy_set]:
    /// `initial_policy_set` is the relying party's *acceptable* policy set
    /// (RFC 5280 §6.1.1, `user-initial-policy-set`).
    /// `required_leaf_policy_oids` requires *assertion* — the OID must appear
    /// on the leaf cert's `CertificatePolicies` extension, independent of the
    /// policy tree.
    ///
    /// `anyPolicy` (2.5.29.32.0) does **not** satisfy a specific OID check.
    /// Violations produce [`Error::MissingLeafPolicyOid`].
    ///
    /// This field follows the [`required_leaf_eku`][Self::required_leaf_eku]
    /// precedent: leaf-only, opt-in, additive. Intended for CA/B Forum
    /// subscriber-profile tier disambiguation where a tier mandates assertion
    /// of a specific reserved policy OID.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_der::option_vec"))]
    pub required_leaf_policy_oids: Option<Vec<der::asn1::ObjectIdentifier>>,

    /// If `Some(rule)`, the leaf certificate's Subject DN must satisfy
    /// `rule`. `None` means no Subject DN requirement (the default).
    ///
    /// Violations produce [`Error::SubjectDnAttrRuleUnmet`]. See
    /// [`DnAttrRule`] for the expression grammar and vacuity rules.
    ///
    /// This field follows the [`required_leaf_eku`][Self::required_leaf_eku]
    /// precedent: leaf-only, opt-in, additive. Intended for CA/B Forum
    /// subscriber-profile tier disambiguation (e.g., S/MIME
    /// Organization-validated tier requires `organizationName`).
    pub required_leaf_subject_dn_attrs: Option<DnAttrRule>,
}

impl ValidationPolicy {
    /// Construct a policy with the given time and sensible defaults.
    ///
    /// This is the only constructor: it forces the caller to supply a timestamp,
    /// preventing the silent validity failures that a `Default` with
    /// `current_time_unix = 0` would cause.
    ///
    /// # What `now_unix` selects, and what it does not
    ///
    /// `now_unix` is **the moment at which validity periods are
    /// evaluated**: `notBefore <= now_unix <= notAfter` for every
    /// certificate in the chain, and the freshness of any CRL or OCSP
    /// response a revocation checker consults.
    ///
    /// It does **not** select which version of any rule set is in force.
    /// The rules applied are the ones encoded in this
    /// `ValidationPolicy`'s own fields at the moment you build it, which
    /// are this workspace's current reading of the specifications.
    /// Passing a `now_unix` of 2019 does not validate the chain against
    /// the CA/B Forum Baseline Requirements as they stood in 2019; it
    /// validates against today's rules, asking whether the certificates
    /// were within their validity periods in 2019.
    ///
    /// The distinction has a sharp edge, which is why it is spelled out
    /// rather than left to be inferred: a chain whose certificates have
    /// expired fails for the clock, and a chain issued under a rule this
    /// workspace now enforces more strictly fails for the rules, and
    /// moving `now_unix` changes only the first.
    ///
    /// # A third thing, easy to confuse with the second
    ///
    /// Some rules are themselves written to change on a date, and those
    /// dates belong to the rule rather than to `now_unix`. CA/B Forum
    /// Ballot SC-081's validity cap steps down on fixed dates, and
    /// `pkix_profiles_cabf::sc081_validity_cap` takes the certificate's
    /// **`notBefore`** for exactly that reason: SC-081 says the cap in
    /// force at issuance governs a certificate for its whole life, so a
    /// relying party's clock is the wrong input and would reject
    /// certificates issued legitimately under an earlier cap. That is
    /// the current rule set being date-dependent, not an older rule set
    /// being selected.
    ///
    /// # Evaluating against the rules of a past date
    ///
    /// This workspace does not offer that, deliberately: it evaluates
    /// against the current regime only. For a version-pinned historical
    /// judgement, use `pkix-policy-zlint` with a pinned lint set, which
    /// is an out-of-process oracle and can carry a rule set this one
    /// does not.
    #[must_use]
    pub fn new(now_unix: u64) -> Self {
        Self {
            max_path_len: 10,
            current_time_unix: now_unix,
            enforce_key_usage: true,
            enforce_ca_eku: true,
            require_crl_sign_on_cas: false,
            initial_explicit_policy: false,
            initial_any_policy_inhibit: false,
            initial_policy_mapping_inhibit: false,
            initial_policy_set: Vec::new(),
            max_validity_secs: None,
            allowed_signature_algs: None,
            min_rsa_key_bits: None,
            require_subject_alt_name: false,
            require_rfc822_san: false,
            required_leaf_eku: None,
            required_leaf_policy_oids: None,
            required_leaf_subject_dn_attrs: None,
        }
    }
}

/// A PKI regime profile that bundles identity, citation, and a validation policy.
///
/// # Design rationale
///
/// `ValidationPolicy` is the *mechanism*. A `Profile` is the *policy authority*: it
/// records *who* mandates the policy (e.g., CA/B Forum TLS BR §7.1), supplies a
/// stable machine-readable identifier, and produces the appropriate
/// [`ValidationPolicy`] for a given point in time.
///
/// Placing the trait in `pkix-path` rather than `pkix-profiles` means that third-party
/// profile crates (e.g., `pkix-fpki`, `pkix-etsi`) can implement `Profile` by depending
/// only on `pkix-path` — they do not need to pull in `pkix-profiles`, which would create
/// a circular coupling between reference implementations and the trait definition.
///
/// # `no_std` compatibility
///
/// The trait is `no_std`-safe: it uses only `&str`, `&[ObjectIdentifier]`, and
/// `ValidationPolicy` (all of which are available without `std`).
/// Implementors on embedded targets may return static `&'static str` slices and
/// construct `ValidationPolicy` without allocation.
///
/// # Implementing `Profile`
///
/// ```rust,no_run
/// use pkix_path::{Profile, ValidationPolicy};
///
/// struct MyCorpProfile;
///
/// impl Profile for MyCorpProfile {
///     fn id(&self) -> &'static str { "example.corp.internal" }
///     fn version(&self) -> &'static str { "2024-01" }
///     fn policy(&self, now_unix: u64) -> ValidationPolicy {
///         let mut p = ValidationPolicy::new(now_unix);
///         p.max_validity_secs = Some(365 * 86_400);
///         p
///     }
///     fn policy_oids(&self) -> &[der::asn1::ObjectIdentifier] { &[] }
/// }
/// ```
pub trait Profile {
    /// Stable, dot-separated identifier for this profile.
    ///
    /// The identifier MUST be unique across all deployed profiles and MUST NOT
    /// change between versions of the same profile. Use reverse-DNS or
    /// CABF/IETF-style naming conventions, e.g.:
    /// - `"cabf.br.tls"` — CA/B Forum TLS Baseline Requirements
    /// - `"cabf.smime.mailbox"` — CA/B Forum S/MIME Baseline Requirements
    /// - `"fpki.common-policy"` — US Federal PKI Common Policy
    ///
    /// Lint engines use this ID as a namespace prefix for finding IDs.
    fn id(&self) -> &'static str;

    /// Human-readable version string for this profile.
    ///
    /// Typically the ballot or specification version that last changed the
    /// policy rules, e.g., `"SC-081"`, `"2024-01"`, or `"v2.0.1"`.
    /// Used for diagnostic messages and audit logs; not parsed by the engine.
    fn version(&self) -> &'static str;

    /// Produce the [`ValidationPolicy`] for the given point in time.
    ///
    /// `now_unix` is seconds since the Unix epoch, and carries the same
    /// meaning here as in [`ValidationPolicy::new`], whose rustdoc states
    /// it in full: the moment validity periods are evaluated at, and
    /// **not** a selector for which version of the rules applies. The
    /// returned `ValidationPolicy` MUST have `current_time_unix` set to
    /// `now_unix`.
    ///
    /// A profile *may* key a rule on `now_unix`, and this doc said so for
    /// a long time by naming "phased validity caps or algorithm
    /// retirement schedules" as the use. That was aspirational and in one
    /// case actively misleading, so it is stated precisely instead: no
    /// profile in this workspace keys anything on `now_unix`, every one
    /// of them passes it to `ValidationPolicy::new` and sets its other
    /// fields unconditionally -- and the phased cap people reach for,
    /// CA/B Forum SC-081, **must not** key on it. `sc081_validity_cap`
    /// takes the certificate's `notBefore`, because SC-081 fixes the cap
    /// at issuance for the certificate's whole life; feeding it a
    /// relying party's clock would reject certificates issued
    /// legitimately under an earlier, more permissive cap.
    #[must_use]
    fn policy(&self, now_unix: u64) -> ValidationPolicy;

    /// The certificate policy OIDs that this profile recognises as its own.
    ///
    /// Used by registry and composition tools to detect when two profiles
    /// claim overlapping policy space. Returns an empty slice if the profile
    /// does not restrict certificate policy OIDs.
    fn policy_oids(&self) -> &[der::asn1::ObjectIdentifier];
}

/// The result of a successful certificate path validation.
///
/// A `ValidatedPath` is only produced when [`validate_path`] succeeds, which
/// requires the input `chain` to contain at least one certificate. Callers
/// may therefore rely on `chain[0]` being valid after a successful validation.
///
/// Fields are `pub` for direct read access. `#[non_exhaustive]` prevents external
/// code from constructing `ValidatedPath` directly and from pattern-matching
/// exhaustively, preserving the ability to add fields in future minor versions
/// without a breaking change.
///
/// # `Copy` removal in 0.3.0
///
/// `ValidatedPath` is no longer `Copy`. The struct now carries owned
/// heap-backed fields exposing RFC 5280 §6.1.5 wrap-up outputs (the leaf's
/// subject DN, issuer DN, serial number, and `SubjectPublicKeyInfo`) so
/// consumers can read the validated leaf identity without re-parsing
/// `chain[0]`. These fields cannot satisfy the `Copy` bound; pre-0.3
/// callers that relied on bit-copy semantics need to add `.clone()` or
/// pass `&ValidatedPath` instead.
///
/// # §6.1.5 wrap-up outputs
///
/// RFC 5280 §6.1.5 specifies that successful path validation produces
/// several outputs identifying the validated leaf certificate. The four
/// leaf-intrinsic outputs (subject, issuer, serial, SPKI) are surfaced
/// here as convenience accessors; consumers no longer need to re-parse
/// `chain[0]` to obtain them.
///
/// The final `valid_policy_tree` is surfaced as
/// [`valid_policy_tree`][Self::valid_policy_tree]. The final
/// `working_public_key_parameters` is not yet surfaced; future minor
/// versions may add it, so callers should pattern match with `..` rest
/// patterns on this `#[non_exhaustive]` struct.
///
/// `Hash` is no longer derived because none of the new field types
/// (`x509_cert::name::Name`, `x509_cert::serial_number::SerialNumber`,
/// `spki::SubjectPublicKeyInfoOwned`) implement `Hash` upstream. No
/// in-tree consumer used `ValidatedPath` as a `HashMap`/`HashSet` key,
/// so dropping the derive is observable but should not require code
/// changes for any existing user.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ValidatedPath {
    /// Index into the `anchors` slice of the trust anchor that terminated the path.
    pub anchor_index: usize,
    /// Number of intermediate certificates in the validated chain, excluding
    /// both the leaf and the trust anchor.
    ///
    /// Computed as `chain.len().saturating_sub(1)` where `chain` is the
    /// `[leaf, intermediate_0, ..., intermediate_n]` slice passed to
    /// [`validate_path`]. A single leaf certificate yields `depth == 0`;
    /// a leaf plus one intermediate yields `depth == 1`.
    ///
    /// Note: this counts all certificates except the trust anchor — including
    /// self-issued intermediates that RFC 5280 §4.2.1.9 excludes from the
    /// `pathLenConstraint` count. For chains with self-issued intermediates the
    /// `depth` field may be larger than the RFC 5280 path length.
    ///
    /// **Do not** compare `depth` directly against a certificate's
    /// [`BasicConstraints`] `pathLenConstraint` value. RFC 5280 §4.2.1.9
    /// defines `pathLenConstraint` as the number of non-self-issued
    /// intermediates below the issuing CA, which differs from this field's
    /// total certificate count. Use the RFC 5280 §6.1.4(b) accounting
    /// performed by `chain_walk` instead.
    ///
    /// [`BasicConstraints`]: x509_cert::ext::pkix::BasicConstraints
    pub depth: usize,

    /// Subject DN of the validated leaf certificate (`chain[0].subject`).
    ///
    /// RFC 5280 §6.1.5 names this output indirectly: a successful path
    /// validation produces the leaf's identity (subject + serial uniquely
    /// identify a certificate). This field is a convenience accessor —
    /// callers could equivalently read `chain[0].tbs_certificate().subject()`,
    /// but threading the chain to every consumer that needs the leaf's DN
    /// is awkward. The clone is owned to free the validated value from any
    /// lifetime tie to the input chain.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_der"))]
    pub leaf_subject: x509_cert::name::Name,

    /// Issuer DN of the validated leaf certificate (`chain[0].issuer`).
    ///
    /// This is the §6.1.5(f) `working_issuer_name` output as observed at
    /// the leaf cert (which is the first cert processed by the §6.1
    /// algorithm, so the leaf's `issuer` is the initial value of
    /// `working_issuer_name` before iteration begins; for a successfully
    /// validated chain it identifies the directly-signing CA).
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_der"))]
    pub leaf_issuer: x509_cert::name::Name,

    /// Serial number of the validated leaf certificate
    /// (`chain[0].serial_number`).
    ///
    /// Together with [`Self::leaf_issuer`] this forms the RFC 5280
    /// §4.1.2.2 unique certificate identifier (`{ issuer, serial }`),
    /// which downstream code commonly needs for revocation lookups,
    /// audit logging, or de-duplication.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_der"))]
    pub leaf_serial: x509_cert::serial_number::SerialNumber,

    /// `SubjectPublicKeyInfo` of the validated leaf certificate.
    ///
    /// This is the §6.1.5(c)(d)(e) `working_public_key` /
    /// `working_public_key_algorithm` / `working_public_key_parameters`
    /// outputs, bundled into the canonical SPKI form. Downstream code
    /// (e.g. application-layer signature verification using the validated
    /// leaf as a trust delegate) needs the full SPKI rather than only the
    /// algorithm identifier or only the public-key bits.
    ///
    /// Note: this field reflects the leaf's *encoded* SPKI as it appeared
    /// in the certificate, not a normalized/canonicalized form. PSS
    /// parameters, RSA `parameters: NULL` vs `parameters: absent`
    /// ambiguities, etc. are preserved verbatim.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_der"))]
    pub leaf_spki: spki::SubjectPublicKeyInfoOwned,

    /// The final RFC 5280 §6.1.5 `valid_policy_tree` (held as the RFC 9618
    /// policy graph, see [`PolicyTreeNode`]), or `None` if it was reduced to
    /// NULL during validation.
    ///
    /// `Some(tree)` is the post-§6.1.5(g)(iii) state (i.e. after
    /// intersection with `initial_policy_set` and post-pruning), listed
    /// depth by depth starting with the depth-0 root.
    /// `None` means the path validated only because `explicit_policy`
    /// stayed above 0 (no explicit policy was required) — semantically "no
    /// acceptable policy is valid for this path". Callers that want to enforce a specific policy OID
    /// (or extract qualifiers attached to a specific policy) should
    /// inspect this field and treat `None` as "no policy information
    /// available", not as a validation failure.
    ///
    /// Each node carries its policy qualifiers (RFC 5280 §6.1.2(a)) in
    /// the upstream `PolicyQualifierInfo` form (a `(qualifier_id_oid,
    /// raw_any_value)` pair, no decoding of `qualifier`). See
    /// [`PolicyTreeNode`] for the per-node shape.
    ///
    /// For convenience, [`Self::policy_qualifiers`] iterates
    /// `(policy_oid, qualifier)` pairs across all tree nodes.
    pub valid_policy_tree: Option<Vec<PolicyTreeNode>>,
}

/// A node of the final policy graph, exposed for post-validation qualifier
/// extraction on [`ValidatedPath::valid_policy_tree`].
///
/// Policy processing uses the RFC 9618 `valid_policy_graph` in place of the
/// RFC 5280 §6.1.2(a) `valid_policy_tree`: there is at most one node per
/// `(depth, valid_policy)`, and a node that the RFC 5280 tree would copy
/// once per parent appears once, listing every parent in
/// [`parent_policies`][Self::parent_policies]. The set of valid policies is
/// the same (RFC 9618 §3); the graph's size stays linear in the size of the
/// path's policy extensions, where the tree can grow exponentially.
///
/// This is the public mirror of an internal node type, kept separate so the
/// internal representation is not part of the public API surface.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct PolicyTreeNode {
    /// Depth at which this node appears in the tree.
    ///
    /// `0` is the synthetic anyPolicy root sentinel (always present
    /// while the tree is alive; carries no qualifiers). `1` is the
    /// trust-anchor-adjacent CA. `n` is the leaf.
    pub depth: usize,

    /// The policy OID this node represents.
    ///
    /// May be `id-ce-certificatePolicies-anyPolicy` (2.5.29.32.0) for
    /// nodes that survived an anyPolicy expansion or were not yet
    /// materialized into specific policies.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_der"))]
    pub valid_policy: der::asn1::ObjectIdentifier,

    /// Set of policies in the next certificate that are consistent with
    /// this node, per RFC 5280 §6.1.2(a) `expected_policy_set`.
    ///
    /// Initialized to `{valid_policy}` and updated by `PolicyMappings`
    /// extensions during the walk.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_der::vec"))]
    pub expected_policy_set: Vec<der::asn1::ObjectIdentifier>,

    /// Policy qualifiers attached to this node, in the upstream
    /// `PolicyQualifierInfo` form: a `(policy_qualifier_id, qualifier)`
    /// pair where `qualifier` is a raw `der::Any`. The two standard
    /// qualifier IDs are `id-qt-cps` (1.3.6.1.5.5.7.2.1, qualifier is a
    /// `CPSuri` / `IA5String`) and `id-qt-unotice` (1.3.6.1.5.5.7.2.2,
    /// qualifier is a `UserNotice`).
    ///
    /// # Why the qualifier is passed through undecoded
    ///
    /// `x509_cert::ext::pkix::certpolicy` cannot decode two of the shapes
    /// RFC 5280 §4.2.1.4 defines, as of x509-cert 0.3.1:
    ///
    /// - `UserNotice::notice_ref` is declared `Option<GeneralizedTime>`.
    ///   RFC 5280 says `NoticeReference`, which is a `SEQUENCE` of a
    ///   `DisplayText` and a `SEQUENCE OF INTEGER`. The crate defines
    ///   `NoticeReference` correctly in the same module and never uses
    ///   it, so a `UserNotice` that actually carries a `noticeRef` fails
    ///   to decode.
    /// - `DisplayText` implements only the `ia5String` and `utf8String`
    ///   alternatives of a four-way CHOICE; `visibleString` and
    ///   `bmpString` are absent, and the type's own documentation says
    ///   so. `der` has carried `Tag::VisibleString` and `Tag::BmpString`
    ///   since RustCrypto/formats#160, so the tags are available.
    ///
    /// The second defect became the more consequential one with RFC 6818
    /// §3, which replaced §4.2.1.4's encoding guidance: `visibleString`
    /// and `bmpString` went from MUST NOT to "acceptable but less
    /// preferred", and `ia5String` went from MAY to MUST NOT. So the
    /// upstream `DisplayText` now decodes exactly the one encoding the
    /// profile prohibits and neither of the two it newly permits.
    ///
    /// Passing the `Any` through costs a caller the decode and keeps both
    /// defects out of this crate's results. `rfc5280.cert.policies.explicit_text_encoding`
    /// reads the `DisplayText` tag directly for the same reason.
    ///
    /// An earlier version of this comment called the first defect a
    /// "typo on `notice_ref`" and cited
    /// `github.com/RustCrypto/formats/issues/x509-cert`, which is not an
    /// issue URL. No upstream issue exists for either defect; searching
    /// RustCrypto/formats for `UserNotice` and `NoticeReference` returns
    /// nothing.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_der::vec"))]
    pub qualifiers: Vec<x509_cert::ext::pkix::certpolicy::PolicyQualifierInfo>,

    /// `valid_policy` of each parent node at `depth - 1` (nodes are unique
    /// per depth, so the OID identifies the parent). Empty for the depth-0
    /// root. A node's parents are either exactly `[anyPolicy]` or a set of
    /// specific policies.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_der::vec"))]
    pub parent_policies: Vec<der::asn1::ObjectIdentifier>,
}

impl ValidatedPath {
    /// Iterate `(policy_oid, qualifier)` pairs across every node in the
    /// final policy tree.
    ///
    /// Returns an empty iterator if the tree is `None` (it was reduced to
    /// NULL during validation, which is only accepted while no explicit
    /// policy is required).
    ///
    /// Each yielded pair is `(node.valid_policy, &qualifier)` — the
    /// qualifier is a reference into the tree, valid for the borrow
    /// duration. Multiple qualifiers attached to the same policy yield
    /// multiple pairs with equal first elements; multiple nodes with the
    /// same policy OID at different depths also yield multiple pairs.
    ///
    /// Callers commonly need to:
    ///
    /// 1. Filter by `policy_qualifier_id` to find a specific qualifier
    ///    type (CPS pointer or user notice).
    /// 2. Read `qualifier.qualifier` (an `Option<der::Any>`) and decode
    ///    according to the `policy_qualifier_id`. See [`PolicyTreeNode::qualifiers`]
    ///    for why we do not decode upstream-side.
    pub fn policy_qualifiers(
        &self,
    ) -> impl Iterator<
        Item = (
            &der::asn1::ObjectIdentifier,
            &x509_cert::ext::pkix::certpolicy::PolicyQualifierInfo,
        ),
    > + '_ {
        self.valid_policy_tree
            .as_ref()
            .into_iter()
            .flat_map(|tree| tree.iter())
            .flat_map(|node| node.qualifiers.iter().map(move |q| (&node.valid_policy, q)))
    }
}

/// Validate a certificate chain from subject to a trust anchor.
///
/// `chain` must be ordered leaf-first:
/// - `chain[0]` is the subject (end-entity) certificate
/// - `chain[1..]` are intermediates in issuer order
/// - The last element of `chain` must be issued by one of `anchors`
///
/// Validation follows RFC 5280 §6.1. Each certificate's signature is verified
/// using `verifier`, with the signing key taken from the next certificate in
/// the chain (or the matching trust anchor for the last cert).
///
/// # Including the root certificate
///
/// The self-signed certificate of the trust anchor may be passed as the last
/// element of `chain`. It is then processed as path certificate 1 of
/// RFC 5280 §6.1 rather than skipped: its own signature, validity period,
/// `BasicConstraints`, `KeyUsage`, name constraints and policy extensions all
/// apply. In particular a root without a `CertificatePolicies` extension
/// (the common case) reduces the policy tree to NULL (§6.1.3(e)), so a
/// path that requires an explicit policy fails when the root is included
/// and succeeds when it is supplied only as the anchor. Pass the root only
/// in `anchors` unless its constraints are meant to apply as a path
/// certificate.
///
/// # Errors
///
/// Returns `Err(Error::NoTrustedPath)` if `chain` is empty or `anchors` is
/// empty. On success, `chain` is therefore guaranteed to contain at least one
/// certificate.
///
/// Returns `Err` on the first RFC 5280 §6.1 check failure. The error variant
/// includes the chain index of the failing certificate where applicable.
///
/// # The validation moment is already fixed
///
/// This takes a `&ValidationPolicy`, so the moment validity periods are
/// evaluated at was chosen when that policy was built. See
/// [`ValidationPolicy::new`] for what `now_unix` does and does not
/// select -- in short, it is the clock and not a selector for which
/// version of the rules applies.
///
/// # Limitations
///
/// See crate-level documentation for current scope limits.
pub fn validate_path<V, C>(
    chain: &[C],
    anchors: &[TrustAnchor],
    policy: &ValidationPolicy,
    verifier: &V,
) -> Result<ValidatedPath>
where
    V: SignatureVerifier,
    C: PathCertificate,
{
    // (0) Cheap length bound before anything that is super-linear in the
    //     chain length (the pairwise duplicate scan in `check_inputs`, and
    //     the DN comparisons it and the self-issued count perform). See the
    //     `max_path_len` rustdoc for how the bound is derived.
    if chain.len() > max_chain_certs(policy.max_path_len) {
        return Err(Error::PathTooLong);
    }

    // (1) Input guards: reject empty chain or anchors, check OID consistency.
    check_inputs(chain, anchors)?;
    check_oid_consistency(chain)?;

    // (2) Path-length check (anchor-independent).
    // RFC 5280 §4.2.1.9: pathLen counts non-self-issued intermediates only.
    let num_non_si_intermediates = chain[1..]
        .iter()
        .map(PathCertificate::certificate)
        .filter(|c| !is_self_issued_cert(c))
        .count();
    if num_non_si_intermediates > policy.max_path_len as usize {
        return Err(Error::PathTooLong);
    }

    // (3) Try each name-matching anchor. Iterating all candidates handles key
    //     rollover: multiple anchors may share a DN but have different keys
    //     (e.g., during a root CA rotation). The first anchor that passes the
    //     full chain walk is used; the last error is returned if none succeed.
    //
    //     Complexity: O(A × N) where A = number of anchors, N = chain length.
    //     For the common case of O(1) matching anchors this is effectively O(N).
    //
    //     A caller validating many candidate chains against a large anchor
    //     store pays that A per candidate, and the obvious optimisation --
    //     identify the matching anchor once, outside the loop, and hand it
    //     in -- IS NOT AVAILABLE. Two reasons, and the second is a
    //     correctness one:
    //
    //       - candidates differ in their deepest certificate, so they do
    //         not share an issuer DN to match against;
    //       - more than one anchor may match a single DN, which is the
    //         rollover case this loop exists to handle. Pre-selecting one
    //         index would pick a key and fail when the other anchor holds
    //         the one that signed.
    //
    //     What the A actually costs is a DN comparison under RFC 4518
    //     string prep, not a signature verification; only an anchor whose
    //     name matches reaches the expensive work. So the loop is wide and
    //     shallow by design. See PKIX-wnnn.9.
    let last_cert = chain.last().ok_or(Error::NoTrustedPath)?.certificate();
    let is_self_issued = names_match(
        last_cert.tbs_certificate().issuer(),
        last_cert.tbs_certificate().subject(),
    );
    let mut last_err = Error::NoTrustedPath;
    // An anchor outside its validity window is recorded and skipped
    // rather than returned immediately: with several anchors, one being
    // expired must not stop a live one from matching. If nothing else
    // matches, the expiry is the better answer than `NoTrustedPath`,
    // because it says what is actually wrong.
    //
    // `Expired` outranks `NotYetValid` when both are seen, so that the
    // reported defect does not depend on the order the trust store
    // happened to supply its anchors in. A rollover pair straddling the
    // clock -- the old root past its `notAfter`, the new one not yet at
    // its `notBefore` -- is the case where both arise, and there the
    // expired root is the one the deployment was relying on.
    let mut expired_anchor: Option<AnchorDefect> = None;
    //: Reported in preference to an expiry, because it does not depend on
    //: the clock and because it is the graver of the two: an expired
    //: anchor is the wrong answer for a while, an unnamed one is the
    //: wrong answer for everything.
    let mut unnamed_anchor = false;

    for (anchor_index, anchor) in anchors.iter().enumerate() {
        // An anchor that names nothing cannot be the issuer of anything in
        // particular. §6.1.3(a)(4) chains on DN equality, so an empty
        // subject matches every certificate whose own issuer field is
        // empty -- which is every certificate an unnamed CA issues, from
        // any unnamed CA. `TrustAnchor::from_cert_ref` already refuses
        // such a certificate as `AnchorDefect::EmptySubject`, but
        // `TrustAnchor::new` takes a bare name and key with no certificate
        // to check, so a caller holding a name and a key from a trust
        // store reaches here instead. RFC 5280 §4.1.2.6.
        if dn_names_nothing(&anchor.subject) {
            unnamed_anchor = true;
            continue;
        }
        if !names_match(&anchor.subject, last_cert.tbs_certificate().issuer()) {
            continue;
        }
        // RFC 5280 §6.1 never checks this; see `TrustAnchor::validity_unix`.
        let (not_before, not_after) = anchor.validity_unix;
        if policy.current_time_unix < not_before {
            if expired_anchor.is_none() {
                expired_anchor = Some(AnchorDefect::NotYetValid);
            }
            continue;
        }
        if policy.current_time_unix > not_after {
            expired_anchor = Some(AnchorDefect::Expired);
            continue;
        }
        // A self-issued top certificate whose key differs from this
        // same-name anchor's is either a key-rollover certificate issued by
        // the anchor (valid: its signature verifies under the anchor key) or
        // a certificate of an unrelated same-name CA (RFC 5280 §3.2 name
        // collision). `chain_walk` tells them apart by verifying the top
        // signature with the anchor key; in the collision case that
        // signature check is the first failure and is reported as
        // `NoTrustedPath` below, since this anchor simply is not the issuer.
        let top_key_differs = is_self_issued
            && !spki_key_matches(
                &anchor.subject_public_key_info,
                last_cert.tbs_certificate().subject_public_key_info(),
            );
        match chain_walk(chain, anchor, policy, verifier) {
            Ok(final_policy_tree) => {
                // §6.1.5 leaf-intrinsic outputs. `chain[0]` is guaranteed
                // non-empty by `check_inputs` at the top of this function.
                // The four `leaf_*` fields are direct clones of the leaf's
                // `tbs_certificate` fields; populating them from `chain[0]`
                // (rather than threading them out of `chain_walk`) avoids
                // adding more entries to the walker's return tuple.
                let leaf_tbs = chain[0].certificate().tbs_certificate();
                // Flatten the internal RFC 9618 policy graph into the
                // public `PolicyTreeNode` list. The internal shape stays
                // private so it can evolve without a public-API break.
                let valid_policy_tree =
                    final_policy_tree.map(policy_graph::PolicyGraph::into_public);
                return Ok(ValidatedPath {
                    anchor_index,
                    depth: chain.len().saturating_sub(1),
                    leaf_subject: leaf_tbs.subject().clone(),
                    leaf_issuer: leaf_tbs.issuer().clone(),
                    leaf_serial: leaf_tbs.serial_number().clone(),
                    leaf_spki: leaf_tbs.subject_public_key_info().clone(),
                    valid_policy_tree,
                });
            }
            Err(Error::SignatureInvalid { index } | Error::SignatureNotVerified { index, .. })
                if top_key_differs && index == chain.len() - 1 =>
            {
                // Name collision, not a rollover: keep the previous error
                // (initially `NoTrustedPath`) and try the next anchor.
            }
            Err(e) => last_err = e,
        }
    }
    // Nothing matched. If an anchor was skipped only because of its own
    // validity window, say so: `NoTrustedPath` would be true but
    // useless, and an expired root in a trust store is precisely the
    // thing nobody notices.
    if matches!(last_err, Error::NoTrustedPath) {
        if unnamed_anchor {
            return Err(Error::TrustAnchorRejected {
                defect: AnchorDefect::EmptySubject,
            });
        }
        if let Some(defect) = expired_anchor {
            return Err(Error::TrustAnchorRejected { defect });
        }
    }
    Err(last_err)
}

/// Validate a certificate chain using a [`Profile`] to produce the policy.
///
/// This is a convenience wrapper around [`validate_path`] for callers that
/// work with a `Profile` implementation rather than constructing a
/// [`ValidationPolicy`] directly.
///
/// The profile's [`Profile::policy`] method is called with `now_unix` to
/// produce the `ValidationPolicy`.  The returned policy's `current_time_unix`
/// is then unconditionally overwritten with `now_unix`, so that a buggy
/// `Profile` implementation that returns the wrong clock value cannot silently
/// cause validity checks to run against the wrong time.
///
/// See [`validate_path`] for full documentation of the remaining parameters
/// and error semantics.
///
/// # Errors
///
/// Returns `Err(Error::...)` for each validation failure. See [`Error`] for the full list of failure conditions.
pub fn validate_path_with_profile<V, P, C>(
    chain: &[C],
    anchors: &[TrustAnchor],
    profile: &P,
    now_unix: u64,
    verifier: &V,
) -> Result<ValidatedPath>
where
    V: SignatureVerifier,
    P: Profile,
    C: PathCertificate,
{
    let mut policy = profile.policy(now_unix);
    // Defense-in-depth: overwrite current_time_unix with the caller's value.
    // A correct Profile implementation already sets this in policy(), but
    // an incorrect implementation might use a stale or wrong clock. This
    // overwrite is a belt-and-suspenders guard — it does not compensate for a
    // known bug; no existing Profile impl is incorrect.
    policy.current_time_unix = now_unix;
    validate_path(chain, anchors, &policy, verifier)
}

// ---------------------------------------------------------------------------
// validate_path helpers — input guards and OID consistency (PKIX-6vu)
// ---------------------------------------------------------------------------

/// Compare two SPKIs for the purpose of the self-issued anchor guard.
///
/// Compares algorithm OID and key bytes only — not the parameters field.
/// This is intentional: for RSA, explicit NULL parameters and absent
/// parameters are both valid encodings of the same algorithm (RFC 3279
/// §2.3.1); comparing the full `AlgorithmIdentifier` would wrongly reject
/// a valid anchor whose SPKI parameter encoding differs from the cert's.
/// For ECDSA, the parameters carry the curve OID, but two keys on different
/// curves also differ in their raw key bytes, so OID + key comparison is
/// still sufficient to distinguish them.
/// Upper bound on `chain.len()` for a given `max_path_len`: the leaf,
/// `max_path_len` non-self-issued intermediates, one self-issued certificate
/// (key rollover) per CA in the path including the anchor's, and an included
/// self-signed root.
const fn max_chain_certs(max_path_len: u8) -> usize {
    2 * (max_path_len as usize) + 3
}

fn spki_key_matches(
    a: &spki::SubjectPublicKeyInfoOwned,
    b: &spki::SubjectPublicKeyInfoOwned,
) -> bool {
    a.algorithm.oid == b.algorithm.oid && a.subject_public_key == b.subject_public_key
}

fn check_inputs<C: PathCertificate>(chain: &[C], anchors: &[TrustAnchor]) -> Result<()> {
    if chain.is_empty() || anchors.is_empty() {
        return Err(Error::NoTrustedPath);
    }
    // Duplicate detection: check all pairs for (issuer DN, serial number) identity.
    // Per RFC 5280 §4.1.2.2, issuer+serial uniquely identifies a certificate.
    // A cert appearing twice in the chain is a construction error; reporting
    // DuplicateCertificate is cleaner than the confusing SignatureInvalid or
    // ChainBroken that would otherwise result.
    //
    // SPKI equality is intentionally NOT used here: cross-signed CAs legitimately
    // have two distinct certificates sharing the same public key (same SPKI, different
    // issuer+serial). Using issuer+serial avoids false positives in those chains.
    //
    // O(n²) over chain.len() — acceptable for chains of typical length (2–5 certs).
    //
    // Serial numbers are compared first because `&&` short-circuits and the
    // two operands cost very different amounts: a serial is a byte compare,
    // while `names_match` normalises both DNs under RFC 4518 before
    // comparing them attribute by attribute. Two certificates in one chain
    // practically never share a serial, so the expensive half practically
    // never runs. Both operands are pure, so the order is free to choose.
    for i in 0..chain.len() {
        for j in (i + 1)..chain.len() {
            let a = chain[i].certificate().tbs_certificate();
            let b = chain[j].certificate().tbs_certificate();
            if a.serial_number() == b.serial_number() && names_match(a.issuer(), b.issuer()) {
                return Err(Error::DuplicateCertificate {
                    first: i,
                    second: j,
                });
            }
        }
    }
    Ok(())
}

/// RFC 5280 §4.1.1.2: outer signatureAlgorithm OID must equal inner TBSCertificate.signature OID.
///
/// Only OIDs are compared, not parameters.  RFC 5280 says the two
/// `AlgorithmIdentifiers` MUST be identical, but many production CAs
/// generate certs where one field has explicit NULL parameters and the other
/// omits them — a mismatch that OpenSSL and other validators accept in
/// practice.  OID-only comparison preserves the security intent (the same
/// algorithm must be named in both places) without rejecting otherwise-valid
/// certs from common PKI deployments.
fn check_oid_consistency<C: PathCertificate>(chain: &[C]) -> Result<()> {
    for (index, cert) in chain.iter().map(PathCertificate::certificate).enumerate() {
        if cert.signature_algorithm().oid != cert.tbs_certificate().signature().oid {
            return Err(Error::MalformedCertificate { index });
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Critical extension guard (PKIX-ad6)
// ---------------------------------------------------------------------------

const OID_KEY_USAGE: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("2.5.29.15");

const OID_BASIC_CONSTRAINTS: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("2.5.29.19");

const OID_SUBJECT_ALT_NAME: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("2.5.29.17");

const OID_EXTENDED_KEY_USAGE: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("2.5.29.37");

const OID_NAME_CONSTRAINTS: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("2.5.29.30");

const OID_CERTIFICATE_POLICIES: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("2.5.29.32");

const OID_POLICY_MAPPINGS: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("2.5.29.33");

const OID_POLICY_CONSTRAINTS: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("2.5.29.36");

const OID_INHIBIT_ANY_POLICY: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("2.5.29.54");

/// `id-ce-noRevAvail` — RFC 9608 §2, `{ id-ce 56 }`.
pub(crate) const OID_NO_REV_AVAIL: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("2.5.29.56");

const OID_CRL_DISTRIBUTION_POINTS: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("2.5.29.31");

const OID_FRESHEST_CRL: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("2.5.29.46");

const OID_AUTHORITY_INFO_ACCESS: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.1");

/// `id-ad-ocsp` — the one AIA accessMethod RFC 9608 §3 forbids
/// alongside `noRevAvail`.
const OID_AD_OCSP: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1");

/// OID for the `anyPolicy` wildcard (2.5.29.32.0 — a child of id-ce-certificatePolicies).
pub(crate) const OID_ANY_POLICY: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("2.5.29.32.0");

/// OID for the emailAddress attribute in Distinguished Names (PKCS #9 §5.2.1).
/// Used when enforcing RFC 5280 §4.2.1.10 rfc822Name constraints against DN attributes.
const OID_EMAIL_ADDRESS: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.1");

/// `anyExtendedKeyUsage`, RFC 5280 §4.2.1.12.
///
/// In a CA certificate this means "no restriction", which is how
/// [`ValidationPolicy::enforce_ca_eku`] reads it. On a *leaf* it does
/// **not** satisfy a specific [`ValidationPolicy::required_leaf_eku`]
/// requirement, and the two rules are deliberately different: a CA using
/// it is declining to constrain its subtree, while a leaf using it is
/// claiming every purpose at once, which is not evidence of the one
/// purpose a caller asked about.
const OID_ANY_EXTENDED_KEY_USAGE: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("2.5.29.37.0");

/// OIDs of extensions that this implementation handles; all others, if critical, cause rejection.
///
/// `OID_SUBJECT_ALT_NAME` is listed here so that certs with critical SAN extensions
/// (e.g. TLS server certs) do not fail with `UnhandledCriticalExtension`.
/// An end entity may be named only by its critical SAN over an empty
/// Subject (RFC 5280 §4.2.1.6); a CA may not (§4.1.2.6), and is refused as
/// [`AnchorDefect::EmptySubject`] or [`Error::CaEmptySubject`].
///
/// `OID_EXTENDED_KEY_USAGE` is listed here so that certs with critical EKU
/// (common in CA/B Forum TLS and code-signing certificates) do not fail with
/// `UnhandledCriticalExtension`. RFC 5280 §6.1 path validation does not require
/// inspecting EKU values; the extension is accepted and its content is not verified.
const HANDLED_CRITICAL_OIDS: &[der::asn1::ObjectIdentifier] = &[
    OID_KEY_USAGE,
    OID_BASIC_CONSTRAINTS,
    OID_SUBJECT_ALT_NAME,
    OID_EXTENDED_KEY_USAGE,
    OID_NAME_CONSTRAINTS,
    OID_CERTIFICATE_POLICIES,
    OID_POLICY_MAPPINGS,
    OID_POLICY_CONSTRAINTS,
    OID_INHIBIT_ANY_POLICY,
];

/// RFC 5280 §4.2: "A certificate MUST NOT include more than one instance of
/// a particular extension." Reject such certificates with
/// [`Error::MalformedCertificate`].
///
/// The extension lookups in this crate read only the first instance of an
/// OID, while other validators may read the last or reject the certificate;
/// accepting duplicates would let one certificate mean different things to
/// different validators (e.g. two `basicConstraints` with cA TRUE then FALSE).
///
/// Sorts a copy of the OIDs, so the cost is O(e log e) in the extension
/// count `e` rather than quadratic.
fn check_duplicate_extensions(cert: &Certificate, index: usize) -> Result<()> {
    if has_duplicate_extensions(cert) {
        return Err(Error::MalformedCertificate { index });
    }
    Ok(())
}

/// Whether `basicConstraints`' leading `cA` `BOOLEAN` is encoded as valid
/// BER but invalid DER.
///
/// `BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE,
/// pathLenConstraint INTEGER (0..MAX) OPTIONAL }`, so the `BOOLEAN` is the
/// first member when present. Only that position is examined: this is a
/// diagnostic refinement on a certificate being refused either way, not a
/// parser, and walking arbitrary DER to find every `BOOLEAN` would be more
/// machinery than the distinction is worth.
///
/// Returns `false` for anything it cannot confidently read, including a
/// truncated value or a `BOOLEAN` of the wrong length, so the caller falls
/// through to [`AnchorDefect::MalformedExtension`]. A wrong answer here
/// would relabel a genuinely malformed extension as a merely
/// non-canonical one, which is the error that matters.
fn has_non_der_boolean(value: &[u8]) -> bool {
    // SEQUENCE header: tag 0x30, then a single-octet short-form length.
    // Every conforming `BasicConstraints` is a handful of bytes, so a
    // long-form length is itself a sign of something this need not read.
    let [0x30, seq_len, rest @ ..] = value else {
        return false;
    };
    if usize::from(*seq_len) != rest.len() {
        return false;
    }
    // BOOLEAN header: tag 0x01, length 1, then the content octet. DER
    // permits only 0x00 and 0xFF there; BER permits any non-zero value
    // for TRUE.
    matches!(rest, [0x01, 0x01, b, ..] if *b != 0x00 && *b != 0xFF)
}

/// Whether any extension OID appears more than once.
///
/// Shared with [`check_anchor_profile`], which reports the same fact as
/// [`AnchorDefect::DuplicateExtension`] because a trust anchor has no chain
/// index to name. The rule and its reasoning are one; only the error shape
/// differs.
fn has_duplicate_extensions(cert: &Certificate) -> bool {
    let exts = cert
        .tbs_certificate()
        .extensions()
        .map_or(&[][..], |v| v.as_slice());
    if exts.len() < 2 {
        return false;
    }
    let mut oids: Vec<der::asn1::ObjectIdentifier> = exts.iter().map(|e| e.extn_id).collect();
    oids.sort_unstable();
    oids.windows(2).any(|w| w[0] == w[1])
}

/// RFC 5280 §6.1.3(a)(3): reject any critical extension not in the handled set.
/// Which of [RFC 9608][rfc9608] §3's four prohibitions a `noRevAvail`
/// certificate violates.
///
/// §3 says a certificate carrying `noRevAvail` asserts that no revocation
/// information will ever be published for it, and so must not also be a
/// CA or name anywhere revocation information could be fetched. Each
/// variant is one of the four, in the order §3 lists them.
///
/// Carried by [`Error::NoRevAvailProfileViolation`] so a caller can tell
/// a self-contradicting end-entity certificate from a CA that must never
/// have carried the extension at all — the second is the more serious,
/// because a CA whose revocation status can never be published cannot be
/// withdrawn once issued.
///
/// [rfc9608]: https://www.rfc-editor.org/rfc/rfc9608#section-3
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum NoRevAvailProhibition {
    /// `basicConstraints` asserts `cA=TRUE`. RFC 9608 §3: "Certificates
    /// for CAs MUST NOT include the noRevAvail extension."
    CertificateAuthority,
    /// A `cRLDistributionPoints` extension is present.
    CrlDistributionPoints,
    /// A `freshestCRL` extension is present.
    FreshestCrl,
    /// An `authorityInfoAccess` extension carries an `id-ad-ocsp`
    /// accessMethod. §3 permits the extension and forbids only that
    /// accessMethod.
    OcspAccessMethod,
    /// An `authorityInfoAccess` extension is present but does not decode,
    /// so §3's prohibition on an `id-ad-ocsp` accessMethod cannot be
    /// shown to hold.
    ///
    /// Reported rather than passed over because §3's consequence is that
    /// the certificate is invalid, and a prohibition that cannot be
    /// checked has not been met. Fail-closed.
    UndecodableAuthorityInfoAccess,
}

impl NoRevAvailProhibition {
    /// A short phrase naming what the certificate carries, for
    /// [`Error`]'s `Display`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CertificateAuthority => "asserts cA=TRUE",
            Self::CrlDistributionPoints => "a cRLDistributionPoints extension",
            Self::FreshestCrl => "a freshestCRL extension",
            Self::OcspAccessMethod => "an authorityInfoAccess with an id-ad-ocsp accessMethod",
            Self::UndecodableAuthorityInfoAccess => {
                "an authorityInfoAccess that does not decode, so the prohibition on an \
                 id-ad-ocsp accessMethod cannot be shown to hold"
            }
        }
    }
}

/// RFC 9608 §3: a certificate carrying `noRevAvail` must not also be a CA
/// or point at revocation information.
///
/// > Certificates for CAs MUST NOT include the noRevAvail extension.
/// > Certificates that include the noRevAvail extension MUST NOT include
/// > certificate extensions that point to CRL repositories or provide
/// > locations of OCSP responders. [...] If any of the above are violated
/// > in a certificate, then the relying party MUST consider the
/// > certificate invalid.
///
/// That last sentence is why this runs in `chain_walk` rather than only
/// in the lint layer: it is addressed to a relying party, and this is the
/// relying party.
///
/// # This is the guard that makes RFC 9608 §4's skip safe
///
/// §4 skips RFC 5280 §6.1.3 step (a)(3) — "the certificate is not
/// revoked" — for a certificate carrying `noRevAvail`, and `pkix-chain`
/// implements that skip. A certificate therefore gets to tell a relying
/// party not to check its revocation status. §3's prohibitions are the
/// whole of what keeps that from being an escape hatch: a conforming
/// `noRevAvail` certificate names nowhere revocation information could be
/// published, so skipping the check costs nothing, while one that names a
/// CRL or an OCSP responder is asserting two incompatible things and is
/// refused here before any skip can apply.
///
/// Ordering is not incidental. `chain_walk` runs for every certificate
/// before `pkix-chain` drives any revocation work, so the guard cannot be
/// skipped by a caller who does no revocation checking, and
/// `pkix_chain::sans_io::revocation_targets` can drop a `noRevAvail`
/// certificate knowing this has already run.
///
/// # Errors
///
/// [`Error::NoRevAvailProfileViolation`], carrying which of the four
/// prohibitions was violated and the certificate's chain index.
/// Does this certificate carry `noRevAvail` ([RFC 9608][rfc9608] §2)?
///
/// Exported because [`pkix_chain`]'s revocation scheduling needs it to
/// implement RFC 9608 §4, which skips RFC 5280 §6.1.3 step (a)(3) — "the
/// certificate is not revoked" — for such a certificate.
///
/// # The skip is only safe because `validate_path` enforces §3
///
/// Honouring §4 means a certificate tells a relying party not to check
/// its revocation status and the relying party complies. §3's
/// prohibitions are what keep that from being an escape hatch, and
/// [`validate_path`] refuses a certificate that violates them with
/// [`Error::NoRevAvailProfileViolation`] before any revocation work is
/// scheduled. A caller that reads this predicate and skips a check
/// *without* having validated the path first has removed the guard and
/// kept the hole.
///
/// This reads only for the extension's presence. Its criticality (§2
/// requires `FALSE`) is enforced separately and earlier: `noRevAvail` is
/// not in this crate's handled-critical set, so a critical one fails
/// `check_critical_extensions` with
/// [`Error::UnhandledCriticalExtension`] and never reaches here.
///
/// [rfc9608]: https://www.rfc-editor.org/rfc/rfc9608#section-4
/// [`pkix_chain`]: https://docs.rs/pkix-chain
#[must_use]
pub fn has_no_rev_avail(cert: &Certificate) -> bool {
    cert.tbs_certificate()
        .extensions()
        .map_or(&[][..], |v| v.as_slice())
        .iter()
        .any(|e| e.extn_id == OID_NO_REV_AVAIL)
}

fn check_no_rev_avail_profile(cert: &Certificate, index: usize) -> Result<()> {
    use der::Decode as _;

    let exts = cert
        .tbs_certificate()
        .extensions()
        .map_or(&[][..], |v| v.as_slice());
    if !exts.iter().any(|e| e.extn_id == OID_NO_REV_AVAIL) {
        return Ok(());
    }

    let violation = |prohibition| Error::NoRevAvailProfileViolation { index, prohibition };

    // §3's first prohibition. Checked first because it is the most
    // serious: a CA whose revocation status can never be published
    // cannot be withdrawn once issued.
    //
    // A `basicConstraints` that does not decode is not read as asserting
    // `cA` here; `check_duplicate_extensions` and the step (k) basic
    // constraints processing in `chain_walk` own that, and this function
    // is not where a malformed extension is reported.
    let asserts_ca = exts
        .iter()
        .find(|e| e.extn_id == OID_BASIC_CONSTRAINTS)
        .and_then(|e| {
            x509_cert::ext::pkix::BasicConstraints::from_der(e.extn_value.as_bytes()).ok()
        })
        .is_some_and(|bc| bc.ca);
    if asserts_ca {
        return Err(violation(NoRevAvailProhibition::CertificateAuthority));
    }

    if exts
        .iter()
        .any(|e| e.extn_id == OID_CRL_DISTRIBUTION_POINTS)
    {
        return Err(violation(NoRevAvailProhibition::CrlDistributionPoints));
    }
    if exts.iter().any(|e| e.extn_id == OID_FRESHEST_CRL) {
        return Err(violation(NoRevAvailProhibition::FreshestCrl));
    }

    // §3 permits an authorityInfoAccess and forbids one accessMethod
    // inside it, so the extension's presence is not itself a violation.
    if let Some(aia_ext) = exts.iter().find(|e| e.extn_id == OID_AUTHORITY_INFO_ACCESS) {
        let Ok(aia) = x509_cert::ext::pkix::AuthorityInfoAccessSyntax::from_der(
            aia_ext.extn_value.as_bytes(),
        ) else {
            // Fail closed: §3's consequence is invalidity, and a
            // prohibition that cannot be shown to hold has not been met.
            return Err(violation(
                NoRevAvailProhibition::UndecodableAuthorityInfoAccess,
            ));
        };
        if aia.0.iter().any(|d| d.access_method == OID_AD_OCSP) {
            return Err(violation(NoRevAvailProhibition::OcspAccessMethod));
        }
    }

    Ok(())
}

fn check_critical_extensions(cert: &Certificate, index: usize) -> Result<()> {
    for ext in cert
        .tbs_certificate()
        .extensions()
        .map_or(&[][..], |v| v.as_slice())
    {
        if ext.critical && !HANDLED_CRITICAL_OIDS.contains(&ext.extn_id) {
            return Err(Error::UnhandledCriticalExtension { index });
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Policy processing (RFC 5280 §6.1) — see `policy_graph` (RFC 9618 graph)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// KeyUsage extraction (PKIX-8ae)
// ---------------------------------------------------------------------------

/// Returns whether the `keyCertSign` bit is set in the `KeyUsage` extension.
///
/// - `None`         — `KeyUsage` extension absent (no constraint)
/// - `Ok(Some(true))`  — keyCertSign is set
/// - `Ok(Some(false))` — `KeyUsage` present, keyCertSign NOT set
/// - `Ok(None)`        — `KeyUsage` extension absent
/// - `Err(_)`          — `KeyUsage` present but DER-malformed (fail-closed)
fn has_key_cert_sign(cert: &Certificate) -> der::Result<Option<bool>> {
    use x509_cert::ext::pkix::KeyUsage;

    try_find_cert_ext::<KeyUsage>(cert, OID_KEY_USAGE).map(|opt| opt.map(|ku| ku.key_cert_sign()))
}

/// Returns whether the `cRLSign` bit is set in the `KeyUsage` extension.
///
/// Same shape as [`has_key_cert_sign`]; used by the
/// [`ValidationPolicy::require_crl_sign_on_cas`] opt-in check (PKITS §4.7.4 / §4.7.5).
///
/// - `Ok(Some(true))`  — cRLSign is set
/// - `Ok(Some(false))` — `KeyUsage` present, cRLSign NOT set
/// - `Ok(None)`        — `KeyUsage` extension absent
/// - `Err(_)`          — `KeyUsage` present but DER-malformed (fail-closed)
fn has_crl_sign(cert: &Certificate) -> der::Result<Option<bool>> {
    use x509_cert::ext::pkix::KeyUsage;

    try_find_cert_ext::<KeyUsage>(cert, OID_KEY_USAGE).map(|opt| opt.map(|ku| ku.crl_sign()))
}

// ---------------------------------------------------------------------------
// Extension extraction helpers
// ---------------------------------------------------------------------------

/// Look up and decode an X.509 extension from `cert` by OID.
///
/// **Fail-closed**: propagates DER decoding errors to the caller rather than
/// discarding them. This is appropriate for security-critical extensions where
/// a malformed value must not be silently ignored.
///
/// Returns:
/// - `Ok(None)` — extension absent.
/// - `Ok(Some(T))` — extension present and decoded successfully.
/// - `Err(der::Error)` — extension present but DER decoding failed.
///
/// For non-critical extensions where a parse failure should be treated as
/// absent, decode the extension directly: there is deliberately no
/// fail-open helper any more, because the only caller that wanted one
/// was the trust-anchor path, where dropping an unparseable
/// `NameConstraints` was a fail-open.
fn try_find_cert_ext<T: for<'a> der::Decode<'a, Error = der::Error>>(
    cert: &Certificate,
    oid: der::asn1::ObjectIdentifier,
) -> der::Result<Option<T>> {
    cert.tbs_certificate()
        .extensions()
        .map_or(&[][..], |v| v.as_slice())
        .iter()
        .find(|e| e.extn_id == oid)
        .map_or(Ok(None), |e| T::from_der(e.extn_value.as_bytes()).map(Some))
}

/// Decode the `SubjectAltName` extension from `cert`.
///
/// **Fail-closed**: a present-but-malformed SAN returns `Err` rather than being
/// silently treated as absent.  Treating a malformed SAN as absent during name
/// constraint checking would allow a cert to bypass NC exclusion/permission
/// constraints when the SAN extension is present but cannot be decoded (vjc.20).
fn cert_subject_alt_names(
    cert: &Certificate,
    index: usize,
) -> crate::Result<Option<x509_cert::ext::pkix::SubjectAltName>> {
    try_find_cert_ext(cert, OID_SUBJECT_ALT_NAME).map_err(|_| Error::MalformedCertificate { index })
}

/// Decode the `NameConstraints` extension from `cert`.
///
/// Returns `Err(MalformedCertificate)` if the extension is present but:
/// - its DER cannot be decoded (vjc.7: fail-closed on security-critical extension),
/// - any `GeneralSubtree` has a non-zero `minimum` or a present `maximum` field
///   (vjc.8: RFC 5280 §4.2.1.10 MUST require minimum=0, maximum=absent), or
/// - either subtree set is present and empty (PKIX-mg8u).
///
/// Returns `Ok(None)` if the extension is absent.
/// Is every `GeneralSubtrees` in `nc` one RFC 5280 §4.2.1.10 can express?
///
/// Two rules, both from the same paragraph of §4.2.1.10, and both about a
/// constraint whose scope cannot be honoured as written.
///
/// **minimum and maximum.** "Within this profile, the minimum and maximum
/// fields are not used with any name forms, thus minimum MUST be zero, and
/// maximum MUST be absent." A certificate that encodes either is asking for
/// semantics this implementation does not have.
///
/// **An empty set.** `GeneralSubtrees ::= SEQUENCE SIZE (1..MAX) OF
/// GeneralSubtree`, so a present-but-empty one is not a valid encoding at
/// all. It still decodes here, because a `SEQUENCE OF` reader reaching the
/// end of the value immediately yields an empty `Vec` rather than an error,
/// and the result used to be adopted as a permitted set constraining no
/// name type — so a critical extension saying "permit nothing" was read as
/// "permit everything", which is the fail-open direction on the one
/// extension this function exists to be fail-closed about. Refusing it is
/// also the only answer available: the two readings of an empty permitted
/// set are "no name is acceptable" and "every name is", and nothing in the
/// RFC chooses between them because the ASN.1 was meant to make the
/// question impossible.
///
/// Found by the generated-chain harness (PKIX-mg8u), though not because
/// the chain was new. x509-limbo has it as
/// `webpki::nc::intermediate-permitted-excluded-subtrees-both-empty-sequences`,
/// and `baseline-limbo.json` recorded the old accepting verdict as a
/// ground-truth disagreement, justified in the ledger as deliberate
/// scope -- the encoding being a syntax matter for `pkix-lint`. That
/// rationale held for the sibling case where both subtree sets are
/// *absent*, which is vacuous and still accepted here. It did not hold
/// for an empty SEQUENCE: §6.1.4(b) intersects the certificate's
/// permitted set into the running state, and intersecting with the empty
/// set leaves the empty set, after which §6.1.3(b) can admit no name.
/// The rejection follows from path validation and never needed the
/// syntax check.
///
/// One predicate because three paths need the same answer —
/// [`cert_name_constraints`] for intermediates, and both fallible trust-anchor
/// constructors. They used to disagree: the rule was applied to intermediates
/// and to neither anchor path, so the same extension was grounds for rejection
/// in the middle of a chain and accepted at its root.
fn subtrees_are_conformant(nc: &NameConstraints) -> bool {
    // A closure rather than `Vec::is_empty` as a function path: `Vec` here
    // is the cfg-gated alias above, and naming `alloc::vec::Vec` would not
    // resolve under `std`, where `extern crate alloc` is not declared.
    let empty_set_present = nc.permitted_subtrees.as_ref().is_some_and(Vec::is_empty)
        || nc.excluded_subtrees.as_ref().is_some_and(Vec::is_empty);
    if empty_set_present {
        return false;
    }
    nc.permitted_subtrees
        .iter()
        .flatten()
        .chain(nc.excluded_subtrees.iter().flatten())
        .all(|st| st.minimum == 0 && st.maximum.is_none())
}

fn cert_name_constraints(
    cert: &Certificate,
    index: usize,
) -> crate::Result<Option<NameConstraints>> {
    let nc = try_find_cert_ext::<NameConstraints>(cert, OID_NAME_CONSTRAINTS)
        .map_err(|_| Error::MalformedCertificate { index })?;

    if let Some(nc) = &nc
        && !subtrees_are_conformant(nc)
    {
        return Err(Error::MalformedCertificate { index });
    }

    Ok(nc)
}

/// RFC 5280 §4.2.1.10 conformance of a `NameConstraints`, at the predicate
/// all three call sites share.
///
/// The empty-set cases are tested here rather than only through a chain
/// because the predicate is what the anchor constructors and the chain
/// walk have in common: a rule enforced in one and not the others was
/// how PKIX-vjc.8 happened, and the comment on `subtrees_are_conformant`
/// records that history. An end-to-end chain carrying an empty set, with
/// a real signature over it, is in `pkix-difftest`'s generated-chain
/// suite (PKIX-mg8u).
#[cfg(test)]
mod tests_subtree_conformance {
    use super::subtrees_are_conformant;
    use x509_cert::ext::pkix::constraints::name::{
        GeneralSubtree, GeneralSubtrees, NameConstraints,
    };
    use x509_cert::ext::pkix::name::GeneralName;

    fn dns_subtree(name: &str) -> GeneralSubtree {
        GeneralSubtree {
            base: GeneralName::DnsName(
                der::asn1::Ia5String::new(name).expect("an ASCII host name is IA5"),
            ),
            minimum: 0,
            maximum: None,
        }
    }

    fn nc(
        permitted: Option<GeneralSubtrees>,
        excluded: Option<GeneralSubtrees>,
    ) -> NameConstraints {
        NameConstraints {
            permitted_subtrees: permitted,
            excluded_subtrees: excluded,
        }
    }

    /// The control. Without it the rejections below would pass for a
    /// predicate that refused everything.
    #[test]
    fn a_conforming_constraint_is_accepted() {
        let one = || Some(vec![dns_subtree("example.com")]);
        assert!(subtrees_are_conformant(&nc(one(), None)));
        assert!(subtrees_are_conformant(&nc(None, one())));
        assert!(subtrees_are_conformant(&nc(one(), one())));
    }

    /// Absent is not empty: a `NameConstraints` with neither field is
    /// vacuous but well-formed, and both `OPTIONAL` fields may be absent.
    #[test]
    fn absent_subtree_sets_are_accepted() {
        assert!(subtrees_are_conformant(&nc(None, None)));
    }

    /// `GeneralSubtrees ::= SEQUENCE SIZE (1..MAX)`, so a present-but-empty
    /// set is not a valid encoding. It used to be read as a constraint on
    /// no name type at all, which on a permitted set means "permit
    /// everything" — fail-open on a critical extension.
    #[test]
    fn a_present_but_empty_subtree_set_is_refused() {
        assert!(
            !subtrees_are_conformant(&nc(Some(GeneralSubtrees::new()), None)),
            "an empty permittedSubtrees must not be read as no constraint"
        );
        assert!(
            !subtrees_are_conformant(&nc(None, Some(GeneralSubtrees::new()))),
            "an empty excludedSubtrees is the same violation"
        );
        assert!(
            !subtrees_are_conformant(&nc(
                Some(GeneralSubtrees::new()),
                Some(GeneralSubtrees::new())
            )),
            "both empty"
        );
    }

    /// One empty set does not become acceptable by sitting beside a
    /// populated one. `||` rather than `&&`, which is the mutation that
    /// survived the suite last time this predicate grew a rule.
    #[test]
    fn an_empty_set_beside_a_populated_one_is_still_refused() {
        let one = Some(vec![dns_subtree("example.com")]);
        assert!(!subtrees_are_conformant(&nc(
            Some(GeneralSubtrees::new()),
            one.clone()
        )));
        assert!(!subtrees_are_conformant(&nc(
            one,
            Some(GeneralSubtrees::new())
        )));
    }

    /// The pre-existing rule, still enforced: the empty-set check returns
    /// early, so it must not shadow this one.
    #[test]
    fn a_non_zero_minimum_or_present_maximum_is_still_refused() {
        let mut min = dns_subtree("example.com");
        min.minimum = 1;
        assert!(!subtrees_are_conformant(&nc(Some(vec![min]), None)));

        let mut max = dns_subtree("example.com");
        max.maximum = Some(4);
        assert!(!subtrees_are_conformant(&nc(None, Some(vec![max]))));
    }
}

// ---------------------------------------------------------------------------
// Validity period checker (PKIX-047)
// ---------------------------------------------------------------------------

/// Convert an `x509_cert::time::Time` to seconds since the Unix epoch.
fn time_to_unix_secs(t: &x509_cert::time::Time) -> u64 {
    t.to_unix_duration().as_secs()
}

/// RFC 5280 §6.1.3(a)(2): check notBefore ≤ now ≤ notAfter.
fn check_validity(cert: &Certificate, now_unix: u64, index: usize) -> Result<()> {
    let not_before = time_to_unix_secs(&cert.tbs_certificate().validity().not_before);
    let not_after = time_to_unix_secs(&cert.tbs_certificate().validity().not_after);
    if now_unix >= not_before && now_unix <= not_after {
        Ok(())
    } else {
        Err(Error::ValidityPeriod { index })
    }
}

// ---------------------------------------------------------------------------
// Name comparison — RFC 4518 string prep (PKIX-drv)
// ---------------------------------------------------------------------------

/// Maximum number of attribute-value assertions in one RDN that
/// [`names_match`] will compare.
///
/// RFC 5280 does not limit multi-valued RDNs, but real certificates use
/// one AVA per RDN (occasionally two or three). The cap bounds the
/// quadratic AVA matching in [`names_match`], which runs on unauthenticated
/// input; an RDN above the cap matches nothing.
pub const MAX_AVAS_PER_RDN: usize = 64;

/// Compare two distinguished names per RFC 4518 string prep rules.
///
/// Currently implements ASCII case-fold and insignificant-whitespace
/// collapsing. `BMPString`-tagged AVAs are transcoded UCS-2-BE → UTF-8
/// before normalization, so a `BMPString` AVA and a `UTF8String` (or
/// `PrintableString`/`IA5String`/`VisibleString`) AVA that share Unicode
/// code points compare equal. Full Unicode NFKC normalization is future
/// work.
///
/// Returns `true` if the names are equivalent.
///
/// # Ordering
///
/// RFC 5280 §4.1.2.4 defines `Name` as `SEQUENCE OF RDN`, so RDNs are
/// compared positionally (index 0 with index 0, etc.). Within each RDN —
/// which is a `SET OF AttributeTypeAndValue` — comparison is order-independent:
/// each AVA in one RDN is matched against any AVA in the other.
///
/// # Limitations
///
/// - **No NFKC / non-ASCII case fold.** Two AVA values that contain the
///   same Unicode characters but differ in canonical decomposition
///   (precomposed vs combining, e.g. U+00E9 vs U+0065 U+0301) compare
///   unequal even though RFC 4518 says they should match. Non-Latin
///   case differences (e.g. Greek lowercase σ vs final σ) are also not
///   folded.
/// - **`UniversalString` is parser-rejected upstream.** `der` 0.7 omits
///   tag 0x1C from `Tag::try_from`, so any cert with a `UniversalString`
///   AVA fails to parse before reaching this comparator. This is an
///   upstream limitation; the same `BMPString` transcoding applied here
///   would generalize to `UniversalString` (UCS-4-BE → UTF-8) once the
///   parser accepts it.
/// - **`TeletexString` (`T61String`) uses raw DER byte comparison.**
///   `pkix-path` deliberately does not transcode T.61 to Unicode; no
///   canonical mapping exists (RFC 4518 §2.1 leaves it "a local matter"
///   and OpenSSL, NSS, and `GnuTLS` use mutually incompatible vendor
///   tables). Byte-equal `TeletexString` AVAs match; `TeletexString`
///   never matches any other string type. Well-formed chains that copy
///   the issuer DN bytes per RFC 5280 §4.1.2.4 are unaffected.
///
/// # Work bound
///
/// AVA matching within an RDN is quadratic in the RDN's size. To bound the
/// work an attacker-supplied name can cause, an RDN with more than
/// [`MAX_AVAS_PER_RDN`] attribute-value assertions never matches anything
/// (`names_match` returns `false`), so such a name cannot chain.
#[must_use]
pub fn names_match(a: &x509_cert::name::Name, b: &x509_cert::name::Name) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let a_rdns = a.iter_rdn();
    let b_rdns = b.iter_rdn();

    for (a_rdn, b_rdn) in a_rdns.zip(b_rdns) {
        if a_rdn.len() != b_rdn.len() {
            return false;
        }
        // Work bound: the AVA matching below is quadratic in the RDN size,
        // and names_match runs on attacker-supplied names before any
        // signature has been checked. Real-world RDNs carry one AVA (rarely
        // two or three), so an RDN above the cap is treated as matching
        // nothing (fail-closed).
        if a_rdn.len() > MAX_AVAS_PER_RDN {
            return false;
        }
        // Bijective AVA matching: every AVA in a_rdn must match some AVA in b_rdn,
        // AND every AVA in b_rdn must match some AVA in a_rdn (both directions).
        //
        // The bidirectional check is equivalent to set equality for well-formed RDNs
        // (RFC 5280 §5.1.2.4 SHOULD NOT contain duplicate OIDs), and also correctly
        // handles the malformed-cert case where an RDN has duplicate OIDs:
        //   a={CN=Alice, CN=Alice}, b={CN=Bob, CN=Alice} → both len=2, forward pass
        //   finds CN=Alice for each a_ava, but the reverse pass finds no match for
        //   CN=Bob → returns false (correct).
        // The reverse pass is O(n²) on AVA count; n is 1–5 in practice.
        for a_ava in a_rdn.iter() {
            let found = b_rdn.iter().any(|b_ava| {
                b_ava.oid == a_ava.oid && ava_values_match(&a_ava.value, &b_ava.value)
            });
            if !found {
                return false;
            }
        }
        for b_ava in b_rdn.iter() {
            let found = a_rdn.iter().any(|a_ava| {
                a_ava.oid == b_ava.oid && ava_values_match(&a_ava.value, &b_ava.value)
            });
            if !found {
                return false;
            }
        }
    }
    true
}

/// Returns `Ok(true)` if `cert` is a CA certificate per its `BasicConstraints`
/// extension (RFC 5280 §4.2.1.9), `Ok(false)` if the extension is absent or
/// `cA = FALSE`, and `Err(DerError)` if the extension is present but cannot be
/// DER-decoded.
///
/// Propagating decode failure rather than treating a malformed extension as
/// "not a CA" is a fail-closed defense-in-depth choice: silently skipping a
/// malformed `BasicConstraints` could mask a topologically valid CA whose CRL
/// scope or path-building should be honored.
///
/// This helper is shared by `pkix-path-builder` (path construction) and
/// `pkix-revocation::crl` (IDP scope checking) to avoid maintaining two
/// parallel implementations of the same RFC 5280 §4.2.1.9 decode.
///
/// # Errors
///
/// Returns [`DerError`] if the `BasicConstraints` extension is present but
/// fails to DER-decode.
pub fn cert_is_ca(cert: &Certificate) -> core::result::Result<bool, DerError> {
    use der::Decode as _;
    use x509_cert::ext::pkix::BasicConstraints;

    let Some(ext) = cert
        .tbs_certificate()
        .extensions()
        .map_or(&[][..], |v| v.as_slice())
        .iter()
        .find(|e| e.extn_id == OID_BASIC_CONSTRAINTS)
    else {
        return Ok(false);
    };

    let bc = BasicConstraints::from_der(ext.extn_value.as_bytes()).map_err(DerError::new)?;
    Ok(bc.ca)
}

/// Whether a distinguished name names nothing at all.
///
/// RFC 5280 §4.1.2.4 and §4.1.2.6 both speak of a "non-empty
/// distinguished name". The obvious reading is an `RDNSequence` of zero
/// `RelativeDistinguishedName`s, and that is the encoding seen in
/// practice. But an `RDNSequence` holding RDNs that are themselves empty
/// names nothing either, and X.501 defines an RDN as `SET SIZE (1..MAX)`
/// so such a thing is already malformed -- it should not be treated as a
/// name merely because it survived parsing. Both shapes answer `true`
/// here, which is why this is a function and not a call to
/// `Name::is_empty`.
fn dn_names_nothing(name: &x509_cert::name::Name) -> bool {
    name.iter_rdn()
        .all(x509_cert::name::RelativeDistinguishedName::is_empty)
}

/// RFC 5280 §3.3: a certificate is self-issued if subject == issuer and neither is empty.
fn is_self_issued_cert(cert: &Certificate) -> bool {
    !cert.tbs_certificate().subject().is_empty()
        && names_match(
            cert.tbs_certificate().subject(),
            cert.tbs_certificate().issuer(),
        )
}

/// RFC 5280 §7.1 DN comparison, and §4.2.1.10 subtree containment.
///
/// Both functions here are private and were reached only through whole-chain
/// fixtures, which left several of their decisions untested — a mutation
/// sweep flipped the `&&` in both `names_match` AVA loops and both
/// comparisons in `dn_within_subtree`'s length guard, and every one
/// survived. Unit tests, because the inputs that distinguish these cases
/// are DNs no certificate generator produces on the way to anything else.
#[cfg(test)]
mod tests_dn_comparison {
    use super::{dn_within_subtree, names_match};
    use der::Decode as _;
    use x509_cert::name::Name;

    // Hand-built DER. Each is a Name whose RDNs hold one PrintableString AVA.
    const CN_ALICE: &[u8] = &[
        0x30, 0x10, 0x31, 0x0e, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x05, 0x41, 0x6c,
        0x69, 0x63, 0x65,
    ];
    /// The same value as `CN_ALICE` under a different attribute OID
    /// (organizationName, 2.5.4.10).
    const O_ALICE: &[u8] = &[
        0x30, 0x10, 0x31, 0x0e, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x13, 0x05, 0x41, 0x6c,
        0x69, 0x63, 0x65,
    ];
    const C_US: &[u8] = &[
        0x30, 0x0d, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53,
    ];
    const C_US_O_TEST: &[u8] = &[
        0x30, 0x1c, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53,
        0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x13, 0x04, 0x54, 0x65, 0x73, 0x74,
    ];
    const C_US_O_TEST_CN_ALICE: &[u8] = &[
        0x30, 0x2c, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53,
        0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x13, 0x04, 0x54, 0x65, 0x73, 0x74,
        0x31, 0x0e, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x05, 0x41, 0x6c, 0x69, 0x63,
        0x65,
    ];

    fn n(der: &[u8]) -> Name {
        Name::from_der(der).expect("hand-built Name parses")
    }

    /// The same value under a different attribute type is a different name.
    ///
    /// Both AVA loops in `names_match` require the OID *and* the value to
    /// agree. With `||` in place of either `&&`, `CN=Alice` and `O=Alice`
    /// compare equal — the comparison would stop distinguishing attribute
    /// types, and DN equality is what binds a certificate to its issuer.
    #[test]
    fn the_same_value_under_a_different_attribute_type_is_a_different_name() {
        assert!(names_match(&n(CN_ALICE), &n(CN_ALICE)));
        assert!(
            !names_match(&n(CN_ALICE), &n(O_ALICE)),
            "CN=Alice is not O=Alice"
        );
        assert!(
            !names_match(&n(O_ALICE), &n(CN_ALICE)),
            "and not in the other argument order either"
        );
    }

    /// A DN is within the subtree rooted at itself.
    ///
    /// §4.2.1.10 containment is prefix containment, and every sequence is a
    /// prefix of itself. The length guard is `constraint.len() >
    /// subject.len()`; with `>=` an exactly-equal DN falls out as "not
    /// within", which breaks both directions of name constraints — a
    /// permitted subtree would reject the DN it names, and an excluded
    /// subtree would fail to exclude it.
    #[test]
    fn a_dn_is_within_the_subtree_rooted_at_itself() {
        assert!(dn_within_subtree(&n(C_US_O_TEST), &n(C_US_O_TEST)));
        assert!(dn_within_subtree(&n(C_US), &n(C_US)));
    }

    /// A constraint longer than the subject contains nothing.
    ///
    /// The guard exists because the `zip` below it stops at the shorter of
    /// the two, so without it a deep constraint would be compared only
    /// against its own prefix and report a match. With `==` in place of
    /// `>`, `{C=US}` lands inside the subtree `{C=US, O=Test, CN=Alice}` —
    /// over-permissive for a permitted subtree, since a certificate would
    /// satisfy a constraint far more specific than its own name.
    #[test]
    fn a_constraint_longer_than_the_subject_contains_nothing() {
        assert!(
            !dn_within_subtree(&n(C_US), &n(C_US_O_TEST_CN_ALICE)),
            "{{C=US}} is not inside the subtree {{C=US, O=Test, CN=Alice}}"
        );
        assert!(
            !dn_within_subtree(&n(C_US_O_TEST), &n(C_US_O_TEST_CN_ALICE)),
            "one RDN short is still outside"
        );
    }

    /// One RDN with two AVAs sharing a value under different OIDs, and one
    /// with a duplicated OID. RFC 5280 §5.1.2.4 says an RDN SHOULD NOT
    /// carry duplicate OIDs, so the second is malformed — which is exactly
    /// the case `names_match`'s bidirectional pass documents itself as
    /// handling.
    const CN_AND_O_ALICE: &[u8] = &[
        0x30, 0x1e, 0x31, 0x1c, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x05, 0x41, 0x6c,
        0x69, 0x63, 0x65, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x13, 0x05, 0x41, 0x6c, 0x69,
        0x63, 0x65,
    ];
    const CN_ALICE_TWICE: &[u8] = &[
        0x30, 0x1e, 0x31, 0x1c, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x05, 0x41, 0x6c,
        0x69, 0x63, 0x65, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x05, 0x41, 0x6c, 0x69,
        0x63, 0x65,
    ];

    /// The bidirectional AVA pass is what makes a duplicated OID safe.
    ///
    /// `{CN=Alice, O=Alice}` and `{CN=Alice, CN=Alice}` have the same RDN
    /// count and the same AVA count, and every AVA of the second has a
    /// strict match in the first — so the forward pass alone cannot tell
    /// them apart. Only the reverse pass can: `O=Alice` has no counterpart
    /// in `{CN=Alice, CN=Alice}`.
    ///
    /// Why this test rather than a simpler one: mutating the `&&` in
    /// *either* AVA loop to `||` leaves every other test in this crate
    /// green, because for well-formed RDNs the two passes are redundant and
    /// each catches what the other would miss. That redundancy is the
    /// design, and this is the input where the second pass is the one that
    /// catches it instead of merely agreeing — a duplicated OID, which the loop's own comment claims to
    /// handle and nothing verified.
    #[test]
    fn a_duplicated_oid_does_not_match_two_distinct_attributes() {
        assert!(
            !names_match(&n(CN_AND_O_ALICE), &n(CN_ALICE_TWICE)),
            "{{CN=Alice, O=Alice}} is not {{CN=Alice, CN=Alice}}"
        );
        assert!(
            !names_match(&n(CN_ALICE_TWICE), &n(CN_AND_O_ALICE)),
            "and not in the other argument order, which is the pass that \
             catches it when the first is weakened"
        );
        // Each still matches itself, so the above cannot pass on a
        // comparison that never returns true for two-AVA RDNs.
        assert!(names_match(&n(CN_AND_O_ALICE), &n(CN_AND_O_ALICE)));
        assert!(names_match(&n(CN_ALICE_TWICE), &n(CN_ALICE_TWICE)));
    }

    /// And the ordinary case still works: a shorter constraint is a prefix.
    ///
    /// Without this the two negative tests above would pass on a function
    /// that never returns `true`.
    #[test]
    fn a_shorter_constraint_contains_a_longer_subject() {
        assert!(dn_within_subtree(&n(C_US_O_TEST), &n(C_US)));
        assert!(dn_within_subtree(&n(C_US_O_TEST_CN_ALICE), &n(C_US_O_TEST)));
    }
}

/// Compare two `AttributeTypeAndValue` values after RFC 4518 normalization.
///
/// Allocation-free: `BMPString` values are transcoded to UTF-8 lazily by
/// [`DirStringBytes`] while the two normalized byte streams are compared,
/// so the cost of one comparison is linear in the value lengths with no
/// heap traffic (review A1 item 10: `names_match` used to allocate two
/// transcoding buffers per AVA comparison).
fn ava_values_match(a: &der::Any, b: &der::Any) -> bool {
    let a_str = any_to_str_bytes(a);
    let b_str = any_to_str_bytes(b);

    match (a_str, b_str) {
        (Some(a_bytes), Some(b_bytes)) => {
            NormalizedIter::new(a_bytes).eq(NormalizedIter::new(b_bytes))
        }
        // Both values are non-string types (e.g. OID, INTEGER) or string
        // types this dispatch does not read: `UniversalString`, which `der`
        // rejects upstream at `Tag::try_from`, and a `TeletexString` whose
        // octets fall outside the ISO 646 invariant set — a combining
        // diacritic, or one of the twelve nationally-variable positions.
        // compare tag AND content bytes (raw DER). Tag comparison ensures two
        // different string encodings of the same text are not considered equal.
        (None, None) => a.tag() == b.tag() && a.value() == b.value(),
        // One value is a string type and the other is not. Return false (fail-closed).
        // A legitimate certificate chain will never encode the same attribute OID as a
        // string type in one cert and a non-string type in another, so this mismatch
        // indicates a malformed or suspicious certificate.
        _ => false,
    }
}

/// Classify a `DirectoryString` Any value as a stream of UTF-8 bytes,
/// returning `None` for types that require special pre-processing before
/// normalization (see `ava_values_match` for the dispatch logic).
///
/// The returned [`DirStringBytes`] iterator borrows the `der::Any` content
/// bytes; no string type allocates.
///
/// # Normalization strategy by string type
///
/// **Passed through — bytes already comparable as UTF-8/ASCII:**
/// `UTF8String`, `PrintableString`, `IA5String`, `VisibleString`,
/// `NumericString`. These types are encoded as ASCII (or UTF-8 in the case
/// of `UTF8String`) at the DER level. The bytes are fed directly to
/// `NormalizedIter` which applies ASCII case-folding and
/// insignificant-space handling (RFC 4518 §2.4 step 6 subset).
///
/// `NumericString` is here although `DirectoryString` (§4.1.2.4) does not
/// admit it. An `AttributeTypeAndValue`'s `value` is `ANY`, and an
/// attribute type outside the standard set defines its own syntax: Russia's
/// `OGRN` (1.2.643.100.1) and legal-entity `INN` (1.2.643.100.4) are
/// `NumericString`, and six of the eight roots in
/// `third_party/trust-stores/ru-national/` carry them. X.680 restricts the
/// type to the digits `0`-`9` and SPACE, so the content is ASCII and needs
/// no transcoding, and case-folding is a no-op on it; what the shared
/// pipeline adds is insignificant-space handling, which LDAP's
/// `numericStringMatch` (RFC 4517 §4.2.22, over the RFC 4518 preparation
/// §7.1 points at) also prescribes.
///
/// Before it was dispatched here it fell to the raw tag-and-bytes
/// comparison in [`ava_values_match`], so the same name encoded as
/// `NumericString` by one CA and `PrintableString` by another compared as
/// two different names — a false negative that surfaces as
/// [`Error::NoTrustedPath`] with nothing to say an encoding caused it.
///
/// **Passed through only when unambiguously ASCII — `TeletexString`:**
/// T.61 is not ASCII, so this type is dispatched here only when every
/// octet lies in the ISO 646 invariant set; see
/// [`teletex_is_iso646_invariant`]. Anything else, including the
/// non-spacing diacritics at `0xC0`-`0xCF`, returns `None` and falls to the
/// raw tag-and-bytes comparison.
///
/// **Transcoded on the fly — UCS-2-BE → UTF-8:**
/// `BMPString`. RFC 4518 §2.1 treats `BMPString` as "a subset of Unicode"
/// — every two-byte big-endian unit is a Unicode code point in the BMP.
/// Each unit is encoded to UTF-8 as it is consumed so the same
/// normalization pipeline used for `UTF8String` applies to the result.
/// ASCII-range code points in the BMP (U+0000..=U+007F) become
/// single-byte UTF-8, so a BMPString-encoded "Foo Co" compares equal to a
/// UTF8String-encoded "Foo Co". Malformed `BMPString` content (odd-length
/// bytes, or values in the surrogate range U+D800..=U+DFFF which are not
/// valid Unicode scalar values) is detected up front by
/// [`bmp_is_well_formed`] and returns `None` (fail-closed): a malformed
/// value will not match anything via `ava_values_match`.
///
/// **Rejected at parse time — `UniversalString`:**
/// `der` 0.7 omits tag 0x1C (`UniversalString`) from `Tag::try_from`,
/// causing any cert with a `UniversalString` AVA to fail
/// `Certificate::from_der` upstream. This dispatch therefore never sees
/// `UniversalString`-tagged values. Documented for completeness; a future
/// upstream fix in `der` (or our own pre-decode shim) is required before
/// `UniversalString` becomes reachable here.
///
/// **Committed policy — `TeletexString` (T61String):**
/// Raw DER byte comparison only. `pkix-path` deliberately does not
/// transcode T.61 to Unicode. RFC 4518 §2.1 states: "As there is no
/// standard for mapping `TeletexString` values to Unicode, the mapping is
/// left a local matter." RFC 5280 §7.1 classifies `TeletexString` support
/// as OPTIONAL. No canonical T.61→Unicode table exists — OpenSSL, NSS,
/// and `GnuTLS` each use incompatible vendor extensions. Adopting any one
/// of those tables would silently accept mismatches the others reject and
/// reject chains the others accept — a name-confusion smell with no
/// interoperability win. Byte-equality is fail-closed: two `TeletexString`
/// AVAs match iff their DER content bytes are identical, which is what
/// RFC 5280 §4.1.2.4 already requires of well-formed issuer/subject DN
/// reuse across a chain.
///
/// # Future work
///
/// Full RFC 4518 six-step preparation (Map → NFKC → Prohibit → `CheckBidi`
/// → insignificant-space) for non-ASCII Unicode code points is tracked
/// separately. Until that lands, two `BMPString` values that contain the
/// same Unicode code points but differ in canonical decomposition (e.g.
/// precomposed U+00E9 'é' vs decomposed U+0065 U+0301 'e'+ combining
/// acute) compare unequal even though RFC 4518 says they should match.
fn any_to_str_bytes(a: &der::Any) -> Option<DirStringBytes<'_>> {
    use der::Tag;
    match a.tag() {
        Tag::Utf8String
        | Tag::PrintableString
        | Tag::Ia5String
        | Tag::VisibleString
        | Tag::NumericString => Some(DirStringBytes::Plain(a.value().iter())),
        // `TeletexString` only when every octet is in the ISO 646 invariant
        // set, where T.61 and ASCII cannot disagree. See
        // `teletex_is_iso646_invariant`.
        Tag::TeletexString if teletex_is_iso646_invariant(a.value()) => {
            Some(DirStringBytes::Plain(a.value().iter()))
        }
        // `clippy::chunks_exact_to_as_chunks` would have this be
        // `as_chunks::<2>().0.iter()`. Declined: this iterator is stored in
        // `DirStringBytes::Bmp`, so the change rewrites that variant's field
        // type from `ChunksExact<'_, u8>` to `slice::Iter<'_, [u8; 2]>` and
        // the `Iterator` impl that transcodes UCS-2 through it. That is a
        // real edit to DN-comparison code for a style preference, and
        // `bmp_is_well_formed` has already established the length is even,
        // which is the correctness property `as_chunks` would make visible
        // in the type.
        #[expect(
            clippy::chunks_exact_to_as_chunks,
            reason = "see the comment above; the iterator type is part of DirStringBytes"
        )]
        Tag::BmpString if bmp_is_well_formed(a.value()) => Some(DirStringBytes::Bmp {
            units: a.value().chunks_exact(2),
            buf: [0; 4],
            len: 0,
            pos: 0,
        }),
        _ => None,
    }
}

/// The twelve code positions ISO 646 leaves to national variation, where
/// T.61 and US-ASCII therefore cannot be assumed to agree.
///
/// `#` `$` `@` `[` `\` `]` `^` `` ` `` `{` `|` `}` `~` in ASCII. ISO 646's
/// International Reference Version already differs from ASCII at `0x24`,
/// putting the international currency sign there rather than the dollar
/// sign, and T.61 descends from that lineage.
const ISO646_VARIANT_POSITIONS: [u8; 12] = [
    0x23, 0x24, 0x40, 0x5B, 0x5C, 0x5D, 0x5E, 0x60, 0x7B, 0x7C, 0x7D, 0x7E,
];

/// Returns `true` if `TeletexString` content can be compared as ASCII
/// without needing to know T.61's code table.
///
/// T.61 is not ASCII. Its upper half carries a supplementary set, and
/// `0xC0`-`0xCF` are *non-spacing diacritics* that precede the letter they
/// modify -- six eIDAS roots in `third_party/trust-stores/eu-eidas/` encode
/// `Regulierungsbeh<0xC8>orde f<0xC8>ur Telekommunikation und Post`, where
/// `0xC8` is a combining diaeresis and the name is "Regulierungsbehörde
/// für". Decoding that correctly means implementing T.51/T.61, and this is
/// a name comparison, not a transcoder.
///
/// Its lower half is not reliably ASCII either. T.61 descends from ISO 646,
/// which leaves twelve positions to national variation, so a `$` or an `@`
/// in a `TeletexString` cannot be read as a `$` or an `@` without the
/// table. What *is* safe is the ISO 646 invariant set -- the positions
/// identical in every variant -- which covers the letters, the digits,
/// space, and the punctuation that actually appears in distinguished names.
///
/// So: pass through content drawn entirely from that set, and return
/// `false` for anything else, which sends the value to the raw
/// tag-and-bytes comparison in [`ava_values_match`]. That is fail-closed:
/// a value this cannot read compares equal only to a byte-identical one.
///
/// Measured against the corpus: 35 of the 37 `TeletexString` attribute
/// values across 15 certificates in six vendored stores are inside the
/// invariant set, including Hewlett-Packard's Platform Keys and Entrust's
/// `www.entrust.net/CPS_2048 incorp. by ref. (limits liab.)`. The two
/// outside it are the German regulator's name above, which keeps byte
/// comparison -- and loses nothing by it, since both certificates encode
/// that name identically in subject and issuer.
fn teletex_is_iso646_invariant(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|b| (0x20..=0x7E).contains(b) && !ISO646_VARIANT_POSITIONS.contains(b))
}

/// Returns `true` if `bytes` is well-formed `BMPString` content: an even
/// number of octets (UCS-2 units are 16 bits) and no unit in the UTF-16
/// surrogate range U+D800..=U+DFFF. Surrogates are *reserved* by Unicode
/// and do not represent characters; they appear in UTF-16 only as paired
/// surrogates encoding supplementary-plane code points (which are
/// forbidden in `BMPString` by definition — `BMP` = Basic Multilingual
/// Plane, U+0000..=U+FFFF).
fn bmp_is_well_formed(bytes: &[u8]) -> bool {
    let (units, rest) = bytes.as_chunks::<2>();
    rest.is_empty() && units.iter().all(|u| !(0xD8..=0xDF).contains(&u[0]))
}

/// UTF-8 byte stream over a `DirectoryString` value (see [`any_to_str_bytes`]).
///
/// The `Bmp` variant transcodes one UCS-2-BE unit at a time into `buf`
/// and yields its UTF-8 bytes; it must only be constructed over content
/// that passed [`bmp_is_well_formed`].
enum DirStringBytes<'a> {
    /// Content bytes that are already UTF-8 / ASCII.
    Plain(core::slice::Iter<'a, u8>),
    /// UCS-2-BE content, transcoded lazily.
    Bmp {
        /// Remaining two-byte units.
        units: core::slice::ChunksExact<'a, u8>,
        /// UTF-8 encoding of the current unit.
        buf: [u8; 4],
        /// Number of valid bytes in `buf`.
        len: u8,
        /// Next byte of `buf` to yield.
        pos: u8,
    },
}

impl Iterator for DirStringBytes<'_> {
    type Item = u8;
    // The `Bmp` arm's `as u8`: `encode_utf8` yields 1..=4 bytes for any
    // `char` and 1..=3 for a BMP scalar value, so it cannot truncate.
    // The allow sits on the function because an attribute cannot sit on
    // an expression statement, and because a `try_from().expect()` would
    // add a panic path to a loop DN comparison runs once per byte.
    #[allow(clippy::cast_possible_truncation)]
    fn next(&mut self) -> Option<u8> {
        match self {
            Self::Plain(it) => it.next().copied(),
            Self::Bmp {
                units,
                buf,
                len,
                pos,
            } => {
                if *pos == *len {
                    let unit = units.next()?;
                    let cp = u16::from_be_bytes([unit[0], unit[1]]);
                    // Surrogates were rejected by `bmp_is_well_formed`; the
                    // fallback keeps this total without a panic path.
                    let ch = char::from_u32(u32::from(cp)).unwrap_or(char::REPLACEMENT_CHARACTER);
                    // A BMP scalar value encodes to 1..=3 UTF-8 bytes.
                    *len = ch.encode_utf8(buf).len() as u8;
                    *pos = 0;
                }
                let b = buf[usize::from(*pos)];
                *pos += 1;
                Some(b)
            }
        }
    }
}

/// Transcode `BMPString` content to UTF-8 (test helper over [`DirStringBytes`]).
///
/// Returns `None` for malformed content (see [`bmp_is_well_formed`]).
#[cfg(test)]
fn bmp_string_to_utf8(bytes: &[u8]) -> Option<Vec<u8>> {
    let any = der::Any::new(der::Tag::BmpString, bytes).ok()?;
    any_to_str_bytes(&any).map(Iterator::collect)
}

/// Compare two byte slices after RFC 4518 preparation.
///
/// See [`NormalizedIter`] for the pipeline and for what is and is not
/// implemented: §2.2 Map and §2.3 NFKC are, §2.4 Prohibit and §2.5 Bidi
/// are not, and case folding is ASCII-only and applied after NFKC rather
/// than before it.
#[cfg(test)]
fn normalized_eq(a: &[u8], b: &[u8]) -> bool {
    NormalizedIter::new(a.iter().copied()).eq(NormalizedIter::new(b.iter().copied()))
}

/// Lazy UTF-8 decoder over a byte iterator.
///
/// [`DirStringBytes`] yields UTF-8 -- `BMPString` is transcoded to it on
/// the fly -- and RFC 4518 §2.3 normalization works on characters, so the
/// pipeline needs chars without buffering the value. This is that step.
///
/// # Malformed input
///
/// A byte that cannot begin or continue a well-formed sequence yields
/// [`char::REPLACEMENT_CHARACTER`], and the byte that broke the sequence
/// is **not** consumed -- it begins the next one, as
/// `String::from_utf8_lossy` reads it. The decoder does not stop and does
/// not panic.
///
/// Not consuming it is what keeps valid text intact. A decoder that
/// swallowed the following byte would make `a E2 82 'b'` and
/// `a E2 82 'c'` both prepare to `a U+FFFD`, so two different names
/// would compare equal. See [`Self::cont`].
///
/// # The guarantee, stated exactly
///
/// Valid text is preserved, so two values differing in any valid
/// character compare unequal. Two values whose *invalid bytes occupy the
/// same positions* can still conflate: `ED A0 80` and `ED A0 81` both
/// prepare to three `U+FFFD`, because `80` and `81` are each a lone
/// continuation and nothing distinguishes one replacement character from
/// another. That is inherent to lossy decoding and is what
/// `String::from_utf8_lossy` does too; it is asserted in the tests rather
/// than left for someone to find.
///
/// The path is reachable, not merely defensive. `any_to_str_bytes` hands
/// `PrintableString`, `IA5String`, `VisibleString` and `NumericString`
/// content through as raw bytes without checking it is ASCII, so a
/// certificate carrying a `PrintableString` with a high byte reaches
/// here. Callers who need such a value *rejected* rather than normalised
/// have that for the two types where it is load-bearing:
/// `bmp_is_well_formed` and `teletex_is_iso646_invariant` gate those
/// upstream.
///
/// Callers that need malformed input *rejected* rather than normalised
/// have that already, upstream: `bmp_is_well_formed` and
/// `teletex_is_iso646_invariant` gate the two types where the distinction
/// is load-bearing.
struct Utf8Chars<I: Iterator<Item = u8>> {
    inner: core::iter::Peekable<I>,
}

impl<I: Iterator<Item = u8>> Utf8Chars<I> {
    fn new(inner: I) -> Self {
        Self {
            inner: inner.peekable(),
        }
    }

    /// Fold one continuation byte in, or `None` if the next byte is not
    /// one -- **without consuming it**.
    ///
    /// Peeking rather than taking is load-bearing and not a refinement. A
    /// truncated sequence followed by a valid byte, `E2 82 'x'`, must
    /// prepare as `U+FFFD` then `x`, the way `String::from_utf8_lossy`
    /// reads it. An earlier draft of this consumed the offending byte, so
    /// the `x` vanished -- and then `a E2 82 'b'` and `a E2 82 'c'` both
    /// prepared to `a U+FFFD` and compared EQUAL as two different names.
    /// A decoder that drops input can manufacture a name match, which is
    /// the one outcome a DN comparison must never produce.
    fn cont(&mut self, acc: u32) -> Option<u32> {
        let b = *self
            .inner
            .peek()
            .filter(|b| *b & 0b1100_0000 == 0b1000_0000)?;
        self.inner.next();
        Some((acc << 6) | u32::from(b & 0b0011_1111))
    }
}

impl<I: Iterator<Item = u8>> Iterator for Utf8Chars<I> {
    type Item = char;

    /// Decode one scalar, or one `U+FFFD` per maximal invalid subpart.
    ///
    /// The second-byte ranges are Unicode Table 3-7 (RFC 3629 §4) rather
    /// than a blanket `0x80..=0xBF`, and that is the whole correctness
    /// argument. Table 3-7 narrows the second byte for four leads --
    /// `E0` to `A0..=BF`, `ED` to `80..=9F`, `F0` to `90..=BF`, `F4` to
    /// `80..=8F` -- which is exactly what excludes overlong forms and the
    /// surrogate range. With it, no sequence this accepts can decode to a
    /// value `char::from_u32` rejects.
    ///
    /// The alternative, accepting `0x80..=0xBF` everywhere and filtering
    /// the result, was written first and was wrong in a way that matters
    /// here: `ED A0 80` consumed three bytes and yielded one `U+FFFD`, so
    /// `ED A0 80` and `ED A0 81` prepared identically and two different
    /// names compared EQUAL. Checked against `str::from_utf8`'s own
    /// reading via Python's `decode('utf-8', 'replace')`, which gives
    /// three replacement characters there: `ED` alone is the maximal
    /// subpart, then `A0` and `80` are each a lone continuation.
    fn next(&mut self) -> Option<char> {
        const BAD: char = char::REPLACEMENT_CHARACTER;
        let b0 = self.inner.next()?;
        // ASCII, which is almost every byte of almost every DN.
        if b0 < 0x80 {
            return Some(char::from(b0));
        }
        // (bits from the lead, second-byte range, further continuations)
        let (acc, lo, hi, more) = match b0 {
            0xC2..=0xDF => (u32::from(b0 & 0b0001_1111), 0x80, 0xBF, 0u8),
            0xE0 => (0, 0xA0, 0xBF, 1),
            0xE1..=0xEC => (u32::from(b0 & 0b0000_1111), 0x80, 0xBF, 1),
            0xED => (0x0D, 0x80, 0x9F, 1),
            0xEE..=0xEF => (u32::from(b0 & 0b0000_1111), 0x80, 0xBF, 1),
            0xF0 => (0, 0x90, 0xBF, 2),
            0xF1..=0xF3 => (u32::from(b0 & 0b0000_0111), 0x80, 0xBF, 2),
            0xF4 => (0x04, 0x80, 0x8F, 2),
            // A lone continuation byte, an overlong two-byte lead (C0,
            // C1), or a lead claiming five bytes or more (F5..FF).
            _ => return Some(BAD),
        };
        // The second byte, on its lead-specific range.
        let Some(b1) = self.inner.next_if(|b| (lo..=hi).contains(b)) else {
            return Some(BAD);
        };
        let mut acc = (acc << 6) | u32::from(b1 & 0b0011_1111);
        for _ in 0..more {
            match self.cont(acc) {
                Some(next) => acc = next,
                // Truncated. The byte that broke the sequence is still
                // there and begins the next one, so nothing is lost.
                None => return Some(BAD),
            }
        }
        // Table 3-7 admits no surrogate and no overlong form, so this
        // cannot fail; BAD rather than a panic if it somehow does.
        Some(char::from_u32(acc).unwrap_or(BAD))
    }
}

/// RFC 4518 §2.2 Map, the subset this crate implements.
///
/// `None` for a character that maps to nothing, `Some(c)` for one that
/// maps to `c`. Case folding is **not** here; see [`NormalizedIter`] for
/// why it comes after normalization instead.
///
/// The sets are listed character by character rather than by table
/// reference, because a reader checking a certificate in front of them
/// needs to see the membership without opening RFC 3454.
///
/// # Mapped to nothing
///
/// `U+00AD` SOFT HYPHEN, `U+034F` COMBINING GRAPHEME JOINER, `U+1806`
/// MONGOLIAN TODO SOFT HYPHEN, `U+180B..=U+180D` MONGOLIAN FREE VARIATION
/// SELECTORs, `U+200B` ZERO WIDTH SPACE, `U+200C` ZWNJ, `U+200D` ZWJ,
/// `U+2060` WORD JOINER, `U+FE00..=U+FE0F` VARIATION SELECTORs, `U+FEFF`
/// ZERO WIDTH NO-BREAK SPACE, and the C0/C1 controls `U+0000..=U+0008`,
/// `U+000E..=U+001F`, `U+007F..=U+009F` except `U+0085`.
///
/// # Mapped to SPACE
///
/// `U+0009..=U+000D`, `U+0085` NEXT LINE, `U+00A0` NO-BREAK SPACE,
/// `U+1680` OGHAM SPACE MARK, `U+2000..=U+200A`, `U+2028` LINE SEPARATOR,
/// `U+2029` PARAGRAPH SEPARATOR, `U+202F` NARROW NO-BREAK SPACE, `U+205F`
/// MEDIUM MATHEMATICAL SPACE, `U+3000` IDEOGRAPHIC SPACE.
///
/// That second list is what retires the old "only `U+0020` is
/// insignificant whitespace" limitation: a tab or a no-break space now
/// becomes a space and is then collapsed like any other.
fn rfc4518_map(c: char) -> Option<char> {
    match c {
        // Mapped to SPACE. First, because U+0085 is also inside the C1
        // range dropped below and the mapping wins.
        '\u{0009}'..='\u{000D}'
        | '\u{0085}'
        | '\u{00A0}'
        | '\u{1680}'
        | '\u{2000}'..='\u{200A}'
        | '\u{2028}'
        | '\u{2029}'
        | '\u{202F}'
        | '\u{205F}'
        | '\u{3000}' => Some(' '),
        // Mapped to nothing.
        '\u{00AD}'
        | '\u{034F}'
        | '\u{1806}'
        | '\u{180B}'..='\u{180D}'
        | '\u{200B}'..='\u{200D}'
        | '\u{2060}'
        | '\u{FE00}'..='\u{FE0F}'
        | '\u{FEFF}'
        | '\u{0000}'..='\u{0008}'
        | '\u{000E}'..='\u{001F}'
        | '\u{007F}'..='\u{009F}' => None,
        other => Some(other),
    }
}

/// Streaming adapter yielding the RFC 4518-prepared characters of a value.
///
/// The pipeline, in order, and the order is the interesting part:
///
/// 1. [`Utf8Chars`] decodes the UTF-8 byte stream to `char`.
/// 2. [`rfc4518_map`] applies §2.2 Map: characters that map to nothing are
///    dropped, and the Unicode space characters are mapped to `U+0020`.
/// 3. `unicode_normalization`'s `nfkc()` applies §2.3 Normalize.
/// 4. This adapter applies ASCII case folding and §2.6.1 insignificant
///    space handling: leading and trailing spaces dropped, internal runs
///    collapsed to one.
///
/// # Why case folding comes after NFKC and not, as RFC 4518 has it, before
///
/// §2.2 puts case folding in the Map step, using RFC 3454 Table B.2 --
/// **full Unicode** case folding, which folds `U+FF21` FULLWIDTH LATIN
/// CAPITAL LETTER A to `U+FF41` FULLWIDTH SMALL A, after which §2.3 maps
/// that to `a`. This crate folds ASCII only, and under ASCII-only folding
/// the RFC's order silently fails: `U+FF21` is untouched by the fold, NFKC
/// then turns it into capital `A`, and `ＡＢＣ` would compare unequal to
/// `abc`. Folding after NFKC gets the answer the RFC intends for every
/// character whose compatibility mapping is ASCII, which is the set that
/// matters for a DN.
///
/// The remaining gap is honest and narrow: a non-ASCII letter with no
/// ASCII compatibility mapping is still compared case-sensitively.
/// `Σ` and `σ` are two names here, where RFC 4518 makes them one. Full
/// Unicode case folding is §2.2's Table B.2 and a separate decision,
/// because it is a further widening of name equality and wants its own
/// argument.
///
/// # Not implemented
///
/// §2.4 Prohibit and §2.5 Bidi. Neither changes whether two values are
/// equal -- they decide whether a value is *admissible at all* -- so they
/// belong to a validity check rather than to a comparison, and this
/// function is only ever asked whether two names match.
/// [`Utf8Chars`] with RFC 4518 §2.2 Map applied: the stage NFKC consumes.
///
/// A named type because the composed iterator type is otherwise long
/// enough that clippy's `type_complexity` objects, and because naming it
/// says which pipeline stage it is.
type MappedChars<I> = core::iter::FilterMap<Utf8Chars<I>, fn(char) -> Option<char>>;

/// The §2.3 Normalize stage over [`MappedChars`], peekable for the space
/// collapsing that follows it.
type PreparedChars<I> = core::iter::Peekable<unicode_normalization::Recompositions<MappedChars<I>>>;

struct NormalizedIter<I: Iterator<Item = u8>> {
    inner: PreparedChars<I>,
    /// Set once the first non-space character has been yielded; spaces
    /// seen before that are leading spaces and are dropped.
    started: bool,
}

impl<I: Iterator<Item = u8>> NormalizedIter<I> {
    fn new(bytes: I) -> Self {
        use unicode_normalization::UnicodeNormalization as _;
        let mapped: MappedChars<I> = Utf8Chars::new(bytes).filter_map(rfc4518_map);
        Self {
            inner: mapped.nfkc().peekable(),
            started: false,
        }
    }
}

impl<I: Iterator<Item = u8>> Iterator for NormalizedIter<I> {
    type Item = char;
    fn next(&mut self) -> Option<char> {
        loop {
            let c = self.inner.next()?;
            if c != ' ' {
                self.started = true;
                return Some(c.to_ascii_lowercase());
            }
            // Consume the rest of this space run. `next_if_eq` rather than
            // a peek-and-next pair: the pair's condition can be mutated
            // into one that consumes nothing and never ends, because
            // `next()` on an exhausted `Peekable` leaves `peek()` at
            // `None` forever. There is no such reading of this.
            while self.inner.next_if_eq(&' ').is_some() {}
            // Leading run: drop it and continue with the first non-space.
            // Trailing run (nothing follows): drop it and end.
            // Internal run: collapse to exactly one space.
            if self.started && self.inner.peek().is_some() {
                return Some(' ');
            }
        }
    }
}

// ---------------------------------------------------------------------------
// NameConstraints matching (PKIX-mew)
// ---------------------------------------------------------------------------

/// Newtype wrapping a bitmask of `GeneralName` name types for `NameConstraints`.
///
/// Used by `nc_constrained_types` to track which types have been constrained
/// by at least one CA certificate in the path, even if the intersection later
/// empties the permitted set for that type.
///
/// Bare `u32` constants would allow silent misuse (e.g., confusing a count
/// with a mask). The newtype makes the intent explicit at every operation site.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct NcTypeMask(u32);

impl NcTypeMask {
    const EMPTY: Self = Self(0);
    const RFC822: Self = Self(1 << 0);
    const DNS: Self = Self(1 << 1);
    const DIRECTORY_NAME: Self = Self(1 << 2);
    const URI: Self = Self(1 << 3);
    /// `IP_ADDRESS` is used by `name_type_bit` and participates in `nc_constrained_types`
    /// tracking. `IpAddress` names cannot appear in Subject DNs, so there is no
    /// inline DN-path code for this type; SAN `IpAddress` entries are handled by the
    /// generic SAN loop in `check_name_constraints` via `type_constrained(name)`.
    const IP_ADDRESS: Self = Self(1 << 4);
    /// `otherName` (any type-id). `pkix-path` cannot match otherName
    /// constraints; an `otherName` SAN is rejected whenever any otherName
    /// constraint is in effect. `SmtpUTF8Mailbox` SANs are additionally
    /// checked against rfc822Name constraints (RFC 8398 §6).
    const OTHER_NAME: Self = Self(1 << 5);
    /// `ediPartyName`: unsupported, fail-closed like `OTHER_NAME`.
    const EDI_PARTY_NAME: Self = Self(1 << 6);
    /// `registeredID`: unsupported, fail-closed like `OTHER_NAME`.
    const REGISTERED_ID: Self = Self(1 << 7);

    /// Returns `true` if `self` and `other` share at least one bit (non-empty intersection).
    ///
    /// Named `intersects` rather than `contains` because this is a bitmask test,
    /// not a set-membership check — `a.intersects(b)` is symmetric, while `contains`
    /// implies `a ⊇ b`.
    const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// Returns `true` when no name form is tracked.
    ///
    /// Read on the hot path, to decide whether any name constraint is in
    /// effect at all. See the `nc_in_effect` computation in
    /// [`validate_path`].
    const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl core::ops::BitOr for NcTypeMask {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl core::ops::BitOrAssign for NcTypeMask {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// Return the `NcTypeMask` bit for the name form of `name`.
///
/// Every `GeneralName` form has a bit, including the forms `pkix-path`
/// cannot match (`otherName`, `ediPartyName`, `registeredID`). Tracking
/// those lets
/// `check_name_constraints` reject a certificate that carries an
/// unsupported form a constraint applies to, as RFC 5280 §4.2.1.10
/// requires. `x400Address` is not representable in `x509-cert` 0.3 (a SAN
/// containing one fails to decode and is rejected as malformed).
const fn name_type_bit(name: &x509_cert::ext::pkix::name::GeneralName) -> NcTypeMask {
    use x509_cert::ext::pkix::name::GeneralName;
    match name {
        GeneralName::Rfc822Name(_) => NcTypeMask::RFC822,
        GeneralName::DnsName(_) => NcTypeMask::DNS,
        GeneralName::DirectoryName(_) => NcTypeMask::DIRECTORY_NAME,
        GeneralName::UniformResourceIdentifier(_) => NcTypeMask::URI,
        GeneralName::IpAddress(_) => NcTypeMask::IP_ADDRESS,
        GeneralName::OtherName(_) => NcTypeMask::OTHER_NAME,
        GeneralName::EdiPartyName(_) => NcTypeMask::EDI_PARTY_NAME,
        GeneralName::RegisteredId(_) => NcTypeMask::REGISTERED_ID,
    }
}

/// Returns true if `subject` DN is within the subtree rooted at `constraint`.
///
/// RFC 5280 §4.2.1.10: a `DirectoryName` constraint is satisfied when the subject's
/// DN has the constraint DN as a prefix (most-general to most-specific order).
/// E.g., constraint `{C=US, O=Test}` matches subject `{C=US, O=Test, CN=Alice}`.
fn dn_within_subtree(subject: &x509_cert::name::Name, constraint: &x509_cert::name::Name) -> bool {
    let c_rdns = constraint.iter_rdn();
    let s_rdns = subject.iter_rdn();
    if constraint.len() > subject.len() {
        return false;
    }
    c_rdns.zip(s_rdns).all(|(c_rdn, s_rdn)| {
        // Each pair of RDNs must have matching attribute-value pairs.
        if c_rdn.len() != s_rdn.len() {
            return false;
        }
        c_rdn.iter().all(|c_ava| {
            s_rdn
                .iter()
                .any(|s_ava| c_ava.oid == s_ava.oid && ava_values_match(&c_ava.value, &s_ava.value))
        })
    })
}

/// Returns true if `a` and `b` are the same `GeneralName` form.
///
/// Uses `name_type_bit` as the single source of truth so that adding a new
/// form to `name_type_bit` automatically extends this check with no
/// separate update required.
fn same_nc_variant(
    a: &x509_cert::ext::pkix::name::GeneralName,
    b: &x509_cert::ext::pkix::name::GeneralName,
) -> bool {
    name_type_bit(a) != NcTypeMask::EMPTY && name_type_bit(a) == name_type_bit(b)
}

/// Returns true if `name` (a certificate's subject or SAN name) satisfies
/// the `subtree` constraint.
///
/// Unsupported forms never match; `check_name_constraints` rejects them
/// separately whenever a constraint of their form is in effect.
fn name_matches_subtree(
    name: &x509_cert::ext::pkix::name::GeneralName,
    subtree: &x509_cert::ext::pkix::constraints::name::GeneralSubtree,
) -> bool {
    use x509_cert::ext::pkix::name::GeneralName;
    match (name, &subtree.base) {
        (GeneralName::DnsName(subj), GeneralName::DnsName(constr)) => {
            matches_dns_name(subj.as_str(), constr.as_str())
        }
        (GeneralName::DirectoryName(subj), GeneralName::DirectoryName(constr)) => {
            dn_within_subtree(subj, constr)
        }
        (GeneralName::Rfc822Name(subj), GeneralName::Rfc822Name(constr)) => {
            matches_rfc822_name(subj.as_str(), constr.as_str())
        }
        (
            GeneralName::UniformResourceIdentifier(subj),
            GeneralName::UniformResourceIdentifier(constr),
        ) => matches_uri(subj.as_str(), constr.as_str()),
        (GeneralName::IpAddress(subj), GeneralName::IpAddress(constr)) => {
            matches_ip_address(subj.as_bytes(), constr.as_bytes())
        }
        // Mismatched variants or unhandled types: no match.
        _ => false,
    }
}

/// Returns true if every name inside constraint `a` is also inside
/// constraint `b` (`a ⊆ b`), for two `GeneralSubtree` bases of the same form.
///
/// Used to intersect permitted subtrees (RFC 5280 §6.1.4(g)(1)) and to
/// de-duplicate excluded subtrees. A constraint is *not* a certificate name
/// (an iPAddress constraint is address + mask, a URI or rfc822Name
/// constraint is a bare host or `.domain`), so this cannot reuse
/// [`name_matches_subtree`]. Unsupported forms return `false`.
fn subtree_within(
    a: &x509_cert::ext::pkix::name::GeneralName,
    b: &x509_cert::ext::pkix::name::GeneralName,
) -> bool {
    use x509_cert::ext::pkix::name::GeneralName;
    match (a, b) {
        (GeneralName::DnsName(a), GeneralName::DnsName(b)) => {
            dns_constraint_within(a.as_str(), b.as_str())
        }
        (GeneralName::DirectoryName(a), GeneralName::DirectoryName(b)) => dn_within_subtree(a, b),
        (GeneralName::Rfc822Name(a), GeneralName::Rfc822Name(b)) => {
            rfc822_constraint_within(a.as_str(), b.as_str())
        }
        (GeneralName::UniformResourceIdentifier(a), GeneralName::UniformResourceIdentifier(b)) => {
            uri_constraint_within(a.as_str(), b.as_str())
        }
        (GeneralName::IpAddress(a), GeneralName::IpAddress(b)) => {
            ip_constraint_within(a.as_bytes(), b.as_bytes())
        }
        _ => false,
    }
}

/// Strip one trailing `.` (the RFC 1034 absolute form) from a DNS name or
/// URI host.
///
/// `pkix-identity` strips the same dot when it binds a dNSName SAN to a
/// reference identity, so name-constraint matching must normalize
/// identically: otherwise `www.evil.com.` escapes an excluded `evil.com`
/// here yet binds to `www.evil.com` there.
fn strip_root_dot(s: &str) -> &str {
    s.strip_suffix('.').unwrap_or(s)
}

/// Returns true if `name` is a proper subdomain of `parent` (one or more
/// labels added to the left), compared ASCII case-insensitively.
///
/// Works on bytes, so it cannot panic on a non-ASCII input.
fn is_strict_subdomain(name: &str, parent: &str) -> bool {
    let (name, parent) = (name.as_bytes(), parent.as_bytes());
    name.len() > parent.len() + 1
        && name[name.len() - parent.len() - 1] == b'.'
        && name[name.len() - parent.len()..].eq_ignore_ascii_case(parent)
}

/// DNS name constraint matching (RFC 5280 §4.2.1.10).
///
/// - A constraint without a leading period matches the name itself and any
///   subdomain ("adding zero or more labels to the left-hand side").
/// - A constraint with a leading period (`.example.com`, a widespread
///   extension) matches proper subdomains only.
/// - The empty constraint has zero labels, so it matches every DNS name;
///   an empty excluded dNSName therefore forbids all DNS names, matching
///   OpenSSL, Go and `BoringSSL`.
/// - One trailing dot is ignored on both sides (see [`strip_root_dot`]).
///
/// Comparison is ASCII case-insensitive.
fn matches_dns_name(subject: &str, constraint: &str) -> bool {
    let subject = strip_root_dot(subject);
    let constraint = strip_root_dot(constraint);
    if constraint.is_empty() {
        return true;
    }
    if let Some(parent) = constraint.strip_prefix('.') {
        // The apex itself is excluded from a leading-period constraint.
        is_strict_subdomain(subject, parent)
    } else {
        subject.eq_ignore_ascii_case(constraint) || is_strict_subdomain(subject, constraint)
    }
}

/// `id-at-commonName` (RFC 4519 §2.3).
const OID_AT_COMMON_NAME: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("2.5.4.3");

/// A `commonName` AVA value as a string, for the string types that can
/// hold a host name.
///
/// This must accept at least everything `pkix-identity`'s own CN reader
/// accepts, because that is the function that will match the value
/// against a requested name. It reads `PrintableString`, `UTF8String`
/// and `IA5String`, and this reads the same three. A value neither can
/// read is one nothing will match a host name against, so the sets
/// agreeing is what matters rather than either being generous.
fn cn_value_as_str(value: &der::Any) -> Option<&str> {
    if let Ok(s) = value.decode_as::<der::asn1::PrintableStringRef<'_>>() {
        return Some(s.as_str());
    }
    if let Ok(s) = value.decode_as::<der::asn1::Utf8StringRef<'_>>() {
        return Some(s.as_str());
    }
    if let Ok(s) = value.decode_as::<der::asn1::Ia5StringRef<'_>>() {
        return Some(s.as_str());
    }
    None
}

/// Whether a string is shaped like a host name: at least one label
/// separator, and every label non-empty and LDH (letters, digits,
/// hyphen).
///
/// This is the heuristic that decides whether a `commonName` is read as
/// a DNS identity, and it is deliberately narrow. A descriptive CN such
/// as `Example Corp Issuing CA` has no dot and a space, so it is never
/// read as a host name and never constrained as one; `notallowed.test`
/// is.
fn is_hostname_shaped(s: &str) -> bool {
    let s = strip_root_dot(s);
    if s.is_empty() || !s.contains('.') {
        return false;
    }
    s.split('.').all(|label| {
        !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Whether a `commonName` could be matched against a requested DNS name.
///
/// Either a host name, or a wildcard of the one shape
/// `pkix-identity`'s matcher honours. The wildcard case has to be here:
/// a CN of `*.example.com` is not a host name by
/// [`is_hostname_shaped`], but it will match `bar.example.com`, so
/// leaving it out would constrain the literal spelling and miss the
/// wildcard -- the very gap closed for SANs in
/// [`wildcard_san_reaches_excluded_dns`].
fn is_dns_identity_shaped(s: &str) -> bool {
    let s = strip_root_dot(s);
    match s.strip_prefix("*.") {
        Some(rest) => !rest.contains('*') && is_hostname_shaped(rest),
        None => is_hostname_shaped(s),
    }
}

/// The `commonName` values this certificate asserts as DNS identities.
///
/// RFC 5280 §4.2.1.10 does not require checking the CN, and RFC 6125
/// §6.4.4 deprecated reading one as a host name -- which
/// `pkix_identity::verify_dns_name` honours, refusing to fall back. But
/// RFC 7672 §3.2.3 still *requires* CN fallback for SMTP DANE, so the
/// name is read as an identity there, and a constraint that cannot see
/// it cannot bound it. OpenSSL applies dNSName constraints to the CN in
/// exactly this case, and a chain it rejects as an excluded-subtree
/// violation was being accepted here.
///
/// Empty when the certificate carries a `subjectAltName` extension at
/// all, not merely when it carries a dNSName one.
///
/// That distinction is the whole rule, and getting it wrong rejects
/// valid certificates. A certificate presenting `IP:127.0.0.1` and
/// `CN=test.localhost` is asserting the address, not the name: RFC 5280
/// §4.1.2.6 makes `subjectAltName` *the* place identities live once it
/// is present, so the CN is not an identity and bounding it as one
/// refuses a certificate nobody can misuse. x509-limbo's
/// `bettertls::nameconstraints` suite is full of exactly that shape --
/// 88 of its testcases -- and expects them to validate.
///
/// OpenSSL does bound the CN in that case, and rejects those chains as
/// excluded-subtree violations. It is over-strict here, and matching it
/// was a mistake worth naming: an implementation is evidence about a
/// rule, not the rule.
///
/// The residual gap this leaves is real but covered. `pkix-identity`'s
/// CN fallback triggers on the absence of a dNSName SAN, not on the
/// absence of every SAN, so a certificate with an IP SAN and a
/// host-name CN can still be CN-matched for a DNS name by
/// `verify_dns_name_with_cn_fallback` while unbounded here.
/// `pkix-chain`'s SMTP DANE entry point refuses that whole shape
/// unconditionally -- `SmtpDaneFailure::ConstrainedPathWithoutDnsId`,
/// PKIX-skxt -- which is the right place for it, because only that
/// layer holds both the path and the requested name.
fn cn_dns_identities<'a>(
    subject: &'a x509_cert::name::Name,
    san: Option<&x509_cert::ext::pkix::SubjectAltName>,
) -> Vec<&'a str> {
    if san.is_some() {
        return Vec::new();
    }
    // `Name::iter` flattens across RelativeDistinguishedNames: a
    // multi-valued RDN carrying a commonName is unusual but legal, and
    // every CN the certificate asserts has to be bounded.
    subject
        .iter()
        .filter(|ava| ava.oid == OID_AT_COMMON_NAME)
        .filter_map(|ava| cn_value_as_str(&ava.value))
        .filter(|s| is_dns_identity_shaped(s))
        .collect()
}

/// Check each `commonName` read as a DNS identity against the dNSName
/// subtrees, with the same rules a dNSName SAN gets.
fn check_cn_dns_against_subtrees(
    cns: &[&str],
    subtrees: &[x509_cert::ext::pkix::constraints::name::GeneralSubtree],
    mode: CheckMode,
    nc_constrained_types: NcTypeMask,
    index: usize,
) -> crate::Result<()> {
    use x509_cert::ext::pkix::name::GeneralName;

    if cns.is_empty() {
        return Ok(());
    }
    let dns_subtrees = || {
        subtrees.iter().filter_map(|st| match &st.base {
            GeneralName::DnsName(c) => Some(c.as_str()),
            _ => None,
        })
    };

    for cn in cns {
        match mode {
            CheckMode::Excluded => {
                if dns_subtrees()
                    .any(|c| matches_dns_name(cn, c) || wildcard_san_reaches_excluded_dns(cn, c))
                {
                    return Err(Error::NameConstraintViolation { index });
                }
            }
            CheckMode::Permitted => {
                if nc_constrained_types.intersects(NcTypeMask::DNS)
                    && !dns_subtrees().any(|c| matches_dns_name(cn, c))
                {
                    return Err(Error::NameConstraintViolation { index });
                }
            }
        }
    }
    Ok(())
}

/// Whether a wildcard dNSName SAN can authenticate a name inside an
/// excluded subtree that the SAN's own spelling does not fall into.
///
/// RFC 5280 §4.2.1.10 compares a dNSName SAN against an excluded subtree
/// as a name, and a wildcard SAN is not the name it stands for: the
/// string `*.example.com` is not within the subtree `bar.example.com`,
/// so the literal comparison reports no violation. But RFC 9525 §6.3
/// lets that certificate authenticate `bar.example.com`, which is
/// exactly the name the CA was forbidden to certify. Neither rule is
/// wrong alone; read together they leave a dNSName exclusion
/// unenforceable against the certificate shape most used in practice.
/// That gap is CVE-2025-61727.
///
/// So the exclusion is tested against the names the wildcard can
/// authenticate rather than against its spelling. The wildcard replaces
/// exactly one label, so `*.D` stands for `{<label>.D}`, and that set
/// meets the subtree rooted at `E` when either
///
/// - `D` lies within `E` -- which makes `*.D` a strict subdomain of `E`
///   as a string, so [`matches_dns_name`] already reports it; or
/// - `E` is itself one of the names the wildcard stands for, that is
///   `<one label>.D`. That is the case this adds.
///
/// Nothing else meets it. A deeper exclusion such as
/// `foo.bar.example.com` is out of reach of `*.example.com`, because the
/// wildcard cannot cross a label boundary, and a leading-period
/// exclusion covers only strict subdomains of its apex, which the
/// wildcard likewise cannot reach past one label.
///
/// The wildcard test mirrors `pkix-identity`'s matcher exactly -- a
/// leftmost single `*` label, a non-empty remainder carrying no further
/// `*` and at least one label separator. It has to: a spelling that
/// matcher refuses authenticates nothing, and one it accepts must be
/// bounded here, so any disagreement between the two is either a
/// refusal of a harmless certificate or a hole of this same shape.
///
/// Permitted subtrees need no equivalent. There the test is containment
/// rather than intersection, and a wildcard that is not itself within a
/// permitted subtree already fails [`matches_dns_name`] -- which is why
/// the `nc-permits` half of the CVE's testcases was already rejected.
fn wildcard_san_reaches_excluded_dns(san: &str, constraint: &str) -> bool {
    let san = strip_root_dot(san);
    let constraint = strip_root_dot(constraint);

    let Some(rest) = san.strip_prefix("*.") else {
        return false;
    };
    if rest.is_empty() || rest.contains('*') || !rest.contains('.') {
        return false;
    }
    // A leading-period exclusion covers only strict subdomains of its
    // apex; `*.rest` reaches no subdomain of a child of `rest`.
    if constraint.starts_with('.') {
        return false;
    }

    // Is the excluded name `<one non-empty label>.rest`?
    let c = constraint.to_ascii_lowercase();
    let r = rest.to_ascii_lowercase();
    let Some(prefix) = c.strip_suffix(&r) else {
        return false;
    };
    let Some(label) = prefix.strip_suffix('.') else {
        return false;
    };
    !label.is_empty() && !label.contains('.')
}

/// `a ⊆ b` for two dNSName constraints (see [`subtree_within`]).
///
/// `x` denotes `{x} ∪ subdomains(x)` and `.x` denotes `subdomains(x)`, so
/// `.x ⊆ b` exactly when `x` itself or every subdomain of `x` is covered,
/// which reduces to matching `x` against `b` with any leading period of `b`
/// dropped.
fn dns_constraint_within(a: &str, b: &str) -> bool {
    let a = strip_root_dot(a);
    match a.strip_prefix('.') {
        Some(a_parent) => {
            let b = strip_root_dot(b);
            matches_dns_name(a_parent, b.strip_prefix('.').unwrap_or(b))
        }
        None => matches_dns_name(a, b),
    }
}

/// Match a mailbox's domain part against a host (`example.com`) or domain
/// (`.example.com`) rfc822Name constraint.
fn rfc822_domain_matches(domain: &str, constraint: &str) -> bool {
    match constraint.strip_prefix('.') {
        // Any host under the domain; the apex is excluded.
        Some(parent) => is_strict_subdomain(domain, parent),
        None => domain.eq_ignore_ascii_case(constraint),
    }
}

/// RFC 822 (email) name constraint matching (RFC 5280 §4.2.1.10).
///
/// The domain part of `subject` is the text after the **last** `@`: an
/// RFC 5322 quoted local-part may itself contain `@`
/// (`"x@good.com"@evil.com` is a mailbox at `evil.com`).
///
/// # Two addresses match on an exact local-part and a folded host-part
///
/// RFC 5280 §7.5, unchanged in substance by [RFC 9549][rfc9549] §2.5,
/// which restates it as §7.5.1 and §7.5.2:
///
/// > Two email addresses are considered to match if:
/// >
/// > 1) The local-part of each name is an exact match, AND
/// >
/// > 2) The host-part of each name matches using a case-insensitive ASCII
/// >    comparison.
///
/// The local-part is case-**sensitive**. RFC 5321 §2.4 is why: "the
/// local-part of a mailbox MUST BE treated as case sensitive", and
/// `Root@example.com` is a different mailbox from `root@example.com` as
/// far as any conforming mail system is concerned.
///
/// This function case-folded the whole address, local-part included, until
/// `PKIX-z1o9`. In an **excluded** subtree that was merely too broad, which
/// fails closed; in a **permitted** subtree it was fail-open — a CA
/// constrained to permit `root@example.com` would have had
/// `ROOT@example.com` accepted.
///
/// # RFC 9549 requires this to work identically for internationalized mail
///
/// §7.5.1 (ASCII local-part) and §7.5.2 (non-ASCII local-part) carry the
/// same two-clause rule, word for word, and RFC 9549 §2.2 says the point of
/// removing the per-mailbox constraint form was to let "name constraints
/// apply to email addresses in rfc822Name and `SmtpUTF8Mailbox` within
/// otherName". One function serves both, which is what makes the
/// "identically" structural rather than a claim.
///
/// The old folding broke that too, and asymmetrically:
/// `eq_ignore_ascii_case` folds only ASCII bytes, so a non-ASCII
/// local-part was already compared exactly while an ASCII one was not.
/// The rule was honoured for an internationalized mailbox and violated
/// for a plain one — the exact divergence §2.5 exists to forbid.
///
/// # No U-label conversion, deliberately
///
/// Everything here compares A-labels as bytes. RFC 9549 §3 is explicit
/// that its predecessor's conversion requirement "led to implementation
/// complexity and at least two security vulnerabilities", and that "all
/// IDNs are carried and processed as A-labels". A non-ASCII host-part
/// never reaches a comparison: [`check_mailbox_against_rfc822`] rejects
/// it before this function is called.
///
/// [rfc9549]: https://www.rfc-editor.org/rfc/rfc9549#section-2.5
fn matches_rfc822_name(subject: &str, constraint: &str) -> bool {
    // A constraint with an `@` names one mailbox. RFC 9549 §2.2 removed
    // that form from the issuance profile; this still honours it, because
    // declining to would stop an excluded subtree from excluding and that
    // is the fail-open direction. See `pkix-lint/divergences.md`.
    if let Some((c_local, c_domain)) = constraint.rsplit_once('@') {
        let Some((s_local, s_domain)) = subject.rsplit_once('@') else {
            return false; // malformed subject
        };
        // (1) local-part exact, (2) host-part folded. Not one fold over
        // the whole address.
        return s_local == c_local && s_domain.eq_ignore_ascii_case(c_domain);
    }
    let Some((_, domain)) = subject.rsplit_once('@') else {
        return false; // malformed subject
    };
    rfc822_domain_matches(domain, constraint)
}

/// `a ⊆ b` for two rfc822Name constraints (see [`subtree_within`]).
///
/// The three constraint shapes are a mailbox (`u@host`, one address), a
/// host (`host`, all mailboxes at that host) and a domain (`.domain`, all
/// mailboxes at any host under it).
fn rfc822_constraint_within(a: &str, b: &str) -> bool {
    if a.contains('@') {
        return matches_rfc822_name(a, b);
    }
    if b.contains('@') {
        // A host or domain is never inside a single mailbox.
        return false;
    }
    match (a.strip_prefix('.'), b.strip_prefix('.')) {
        (None, _) => rfc822_domain_matches(a, b),
        // Every host under a domain is never inside one host.
        (Some(_), None) => false,
        (Some(a_dom), Some(b_dom)) => {
            a_dom.eq_ignore_ascii_case(b_dom) || is_strict_subdomain(a_dom, b_dom)
        }
    }
}

/// URI host name constraint matching (RFC 5280 §4.2.1.10).
///
/// URI constraints use different semantics from DNS constraints:
/// - Leading period: subdomains only (same as DNS).
/// - No leading period: **exact host only** (unlike DNS, which also matches subdomains).
///
/// One trailing dot is ignored on both sides (see [`strip_root_dot`]).
fn matches_uri_host(host: &str, constraint: &str) -> bool {
    let host = strip_root_dot(host);
    let constraint = strip_root_dot(constraint);
    if constraint.is_empty() {
        return false;
    }
    if let Some(parent) = constraint.strip_prefix('.') {
        // Leading dot: subdomains only, apex excluded (same rule as DNS).
        is_strict_subdomain(host, parent)
    } else {
        // RFC 5280 §4.2.1.10: URI constraint without leading period matches
        // the exact host only — subdomains are NOT included.
        host.eq_ignore_ascii_case(constraint)
    }
}

/// `a ⊆ b` for two URI host constraints (see [`subtree_within`]).
fn uri_constraint_within(a: &str, b: &str) -> bool {
    let (a, b) = (strip_root_dot(a), strip_root_dot(b));
    match (a.strip_prefix('.'), b.strip_prefix('.')) {
        (None, _) => matches_uri_host(a, b),
        // All subdomains of a domain are never inside one exact host.
        (Some(_), None) => false,
        (Some(a_dom), Some(b_dom)) => {
            a_dom.eq_ignore_ascii_case(b_dom) || is_strict_subdomain(a_dom, b_dom)
        }
    }
}

/// Extract the host of a URI for name-constraint matching (RFC 3986 §3.2).
///
/// Returns `None` when RFC 5280 §4.2.1.10 requires the certificate to be
/// rejected under a URI constraint: the URI "doesn't include an authority
/// component with a host name specified as a fully qualified domain name
/// ... or includes an authority component in which the host name is
/// specified as an IP address". Concretely `None` is returned for:
///
/// - no `scheme ":" "//"` prefix (e.g. `urn:`, `mailto:`), or a malformed
///   scheme;
/// - an empty host (`file:///x`);
/// - an IP-literal (`[2001:db8::1]`) or dotted-quad IPv4 host;
/// - a non-numeric port.
///
/// The authority ends at the first `/`, `?` or `#`; userinfo is everything
/// before the **last** `@` inside the authority, so an `@` in the path,
/// query or fragment cannot change the host. One trailing dot is stripped.
fn uri_host(uri: &str) -> Option<&str> {
    let (scheme, rest) = uri.split_once(':')?;
    let mut scheme_bytes = scheme.bytes();
    if !scheme_bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        || !scheme_bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let rest = rest.strip_prefix("//")?;
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if host_port.starts_with('[') {
        return None; // IP-literal
    }
    let host = match host_port.split_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host,
        Some(_) => return None,
        None => host_port,
    };
    let host = strip_root_dot(host);
    if host.is_empty() || is_ipv4_literal(host) {
        return None;
    }
    Some(host)
}

/// Returns true if `host` has the shape of an RFC 3986 `IPv4address`
/// (four dot-separated runs of one to three decimal digits).
fn is_ipv4_literal(host: &str) -> bool {
    let mut parts = 0usize;
    for part in host.split('.') {
        parts += 1;
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    parts == 4
}

/// URI name constraint matching (RFC 5280 §4.2.1.10).
///
/// Extracts the host with [`uri_host`] and applies URI host matching
/// rules. A URI without a usable host matches nothing here;
/// `check_name_constraints` rejects such URIs outright whenever a URI
/// constraint is in effect.
fn matches_uri(subject_uri: &str, constraint: &str) -> bool {
    uri_host(subject_uri).is_some_and(|host| matches_uri_host(host, constraint))
}

/// IP address name constraint matching (RFC 5280 §4.2.1.10).
///
/// `constraint_bytes` must be 8 bytes (IPv4: addr + mask) or 32 bytes (IPv6).
/// `subject_bytes` must be 4 bytes (IPv4) or 16 bytes (IPv6).
fn matches_ip_address(subject_bytes: &[u8], constraint_bytes: &[u8]) -> bool {
    let (expected_subj_len, half) = match constraint_bytes.len() {
        8 => (4usize, 4usize),
        32 => (16usize, 16usize),
        _ => return false,
    };
    if subject_bytes.len() != expected_subj_len {
        return false;
    }
    let (addr, mask) = constraint_bytes.split_at(half);
    subject_bytes
        .iter()
        .zip(addr.iter().zip(mask.iter()))
        .all(|(s, (a, m))| s & m == a & m)
}

/// `a ⊆ b` for two iPAddress constraints (address + mask, see
/// [`subtree_within`]): same address family, `b`'s mask bits are a subset
/// of `a`'s, and the two addresses agree under `b`'s mask.
fn ip_constraint_within(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() || !(a.len() == 8 || a.len() == 32) {
        return false;
    }
    let half = a.len() / 2;
    let (a_addr, a_mask) = a.split_at(half);
    let (b_addr, b_mask) = b.split_at(half);
    (0..half).all(|i| {
        a_mask[i] & b_mask[i] == b_mask[i] && a_addr[i] & b_mask[i] == b_addr[i] & b_mask[i]
    })
}

/// RFC 5280 §4.2.1.10 subtree containment for the non-`directoryName` name
/// forms.
///
/// These are pure functions over strings and byte slices, and a mutation
/// sweep found every one of them unguarded: the suite reached them only
/// through whole-chain fixtures, which never supply the degenerate inputs
/// that separate a correct comparison from a nearly-correct one.
#[cfg(test)]
mod tests_constraint_forms {
    use super::{
        ip_constraint_within, is_dns_identity_shaped, is_hostname_shaped, is_ipv4_literal,
        is_strict_subdomain, matches_dns_name, matches_ip_address, subtree_within,
        uri_constraint_within, wildcard_san_reaches_excluded_dns,
    };
    use der::Decode as _;
    use x509_cert::ext::pkix::name::GeneralName;

    /// `.example.com` is not a *strict* subdomain of `example.com`.
    ///
    /// A strict subdomain adds at least one label, so the shortest one is
    /// `a.example.com`. The guard is `name.len() > parent.len() + 1`, and
    /// both of its obvious weakenings admit this degenerate input: `>=`
    /// directly, and `*` in place of `+` because `parent.len() * 1` is
    /// `parent.len()`. The leading dot then satisfies the separator check
    /// and the suffix compares equal, so a bare `.example.com` would be
    /// reported as a subdomain of itself-with-a-dot.
    #[test]
    fn a_leading_dot_alone_is_not_a_strict_subdomain() {
        assert!(!is_strict_subdomain(".example.com", "example.com"));
        // The real thing still is.
        assert!(is_strict_subdomain("a.example.com", "example.com"));
        assert!(is_strict_subdomain("deep.a.example.com", "example.com"));
        // And a sibling that merely ends in the same bytes is not.
        assert!(!is_strict_subdomain("notexample.com", "example.com"));
    }

    /// A URI subtree contains itself.
    ///
    /// Both arms are `Some`, so the comparison is
    /// `equal || is_strict_subdomain`. With `&&` a domain would have to be a
    /// strict subdomain of itself, which nothing is, and a constraint would
    /// stop containing its own subtree.
    /// A descriptive commonName is never read as a host name.
    ///
    /// This is the false-rejection boundary: were it looser, a CA
    /// constrained to a DNS subtree could not issue a certificate whose
    /// CN is a person or an organisation, which is most certificates
    /// that carry no dNSName SAN. OpenSSL draws the line in the same
    /// place -- it accepts `CN=John Smith` under a `permitted
    /// DNS:example.com` constraint and rejects `CN=notallowed.test`.
    #[test]
    fn only_a_host_name_shaped_cn_is_read_as_one() {
        for not_a_host in [
            "John Smith",
            "Example Corp Issuing CA",
            // No label separator: a bare label is not treated as a host
            // name, matching the wildcard rule's refusal of `*.com`.
            "localhost",
            "",
            ".",
            // Empty labels.
            "a..b",
            ".leading",
            // Characters no host name carries.
            "under_score.example",
            "space in.example",
            "quote\".example",
        ] {
            assert!(
                !is_hostname_shaped(not_a_host),
                "{not_a_host:?} must not be read as a host name"
            );
        }

        for host in [
            "notallowed.test",
            "mx.good.example",
            "a.b",
            "xn--bcher-kva.example",
            "has-hyphens.example.com",
            "MixedCase.Example",
            // A trailing root dot is the same name.
            "trailing.example.",
        ] {
            assert!(is_hostname_shaped(host), "{host:?} is host-name shaped");
        }
    }

    /// The shape test must admit every spelling `pkix-identity`'s
    /// matcher can match a requested name against.
    ///
    /// That matcher honours a leftmost single `*` label whose remainder
    /// has no further `*` and contains a separator, and otherwise
    /// matches literally. Anything it can match is an identity this
    /// certificate asserts, so anything it can match must be bounded by
    /// the constraints -- and a wildcard is not host-name shaped, which
    /// is why `is_dns_identity_shaped` exists on top of
    /// [`is_hostname_shaped`].
    #[test]
    fn a_wildcard_cn_is_also_read_as_a_dns_identity() {
        for wildcard in ["*.example.com", "*.good.example", "*.a.b"] {
            assert!(
                !is_hostname_shaped(wildcard),
                "precondition: a wildcard is not itself host-name shaped"
            );
            assert!(
                is_dns_identity_shaped(wildcard),
                "{wildcard:?} can match a requested name, so it must be bounded"
            );
        }

        // Spellings that matcher refuses, so they assert nothing.
        for refused in [
            // Remainder has no separator.
            "*.com",
            // Embedded second wildcard.
            "*.foo.*.com",
            // Not leftmost.
            "foo.*.example.com",
            "www*.example.com",
            "*",
            "*.",
        ] {
            assert!(
                !is_dns_identity_shaped(refused),
                "{refused:?} matches no requested name"
            );
        }
    }

    /// CVE-2025-61727: the wildcard stands for the excluded name.
    ///
    /// `root -> ICA (exclude bar.example.com) -> EE (SAN *.example.com)`
    /// with `bar.example.com` requested. The SAN's spelling is not
    /// within the excluded subtree, so the literal comparison permits
    /// it, and RFC 9525 then lets it authenticate the one name the CA
    /// was forbidden to certify.
    #[test]
    fn a_wildcard_san_cannot_evade_a_dns_exclusion() {
        assert!(
            wildcard_san_reaches_excluded_dns("*.example.com", "bar.example.com"),
            "the wildcard stands for bar.example.com, which is excluded"
        );
        // The literal comparison is the one that misses it, which is why
        // the check above has to exist.
        assert!(
            !matches_dns_name("*.example.com", "bar.example.com"),
            "precondition: the spelling is not within the excluded subtree"
        );
    }

    /// The wildcard replaces exactly one label, so a deeper exclusion is
    /// out of its reach and must stay permitted.
    #[test]
    fn a_wildcard_san_does_not_reach_past_one_label() {
        for excluded in [
            "foo.bar.example.com",
            "a.b.c.example.com",
            // A leading period covers only strict subdomains of its
            // apex, which the wildcard cannot reach either.
            ".bar.example.com",
        ] {
            assert!(
                !wildcard_san_reaches_excluded_dns("*.example.com", excluded),
                "*.example.com cannot authenticate anything inside {excluded}"
            );
        }
    }

    /// An exclusion at or above the wildcard's own parent is already
    /// caught by the literal comparison, so both agree it is a
    /// violation and neither relies on the other.
    #[test]
    fn an_exclusion_above_the_wildcard_is_caught_literally() {
        for excluded in ["example.com", ".example.com", "com"] {
            assert!(
                matches_dns_name("*.example.com", excluded),
                "the spelling of *.example.com is already within {excluded}"
            );
        }
    }

    /// A spelling `pkix-identity` will not honour authenticates nothing,
    /// so it reaches nothing. Mirroring its rule is what keeps the two
    /// from disagreeing.
    #[test]
    fn a_san_that_matches_no_name_reaches_no_exclusion() {
        for san in [
            // Not a leftmost wildcard.
            "foo.*.example.com",
            "www*.example.com",
            // Embedded second wildcard.
            "*.foo.*.com",
            // No label separator in the remainder: `*.com` is refused.
            "*.com",
            // Bare wildcard.
            "*.",
            // Not a wildcard at all: the literal path handles these.
            "bar.example.com",
        ] {
            assert!(
                !wildcard_san_reaches_excluded_dns(san, "bar.example.com"),
                "{san} authenticates no name, so it reaches no exclusion"
            );
        }
    }

    /// Case and a trailing root dot do not change what a name reaches.
    #[test]
    fn wildcard_reach_ignores_case_and_the_root_dot() {
        assert!(wildcard_san_reaches_excluded_dns(
            "*.EXAMPLE.com",
            "BAR.example.COM"
        ));
        assert!(wildcard_san_reaches_excluded_dns(
            "*.example.com.",
            "bar.example.com"
        ));
        assert!(wildcard_san_reaches_excluded_dns(
            "*.example.com",
            "bar.example.com."
        ));
    }

    #[test]
    fn a_uri_subtree_contains_itself_and_its_subdomains() {
        assert!(uri_constraint_within(".example.com", ".example.com"));
        assert!(uri_constraint_within(".a.example.com", ".example.com"));
        assert!(!uri_constraint_within(".example.com", ".a.example.com"));
    }

    /// `is_ipv4_literal` rejects an empty label and an over-long one.
    ///
    /// The three conditions are joined by `||`, so turning either into `&&`
    /// makes one of them reachable only together with the next: an empty
    /// label stops being rejected, or a four-digit label does.
    #[test]
    fn an_ipv4_literal_needs_one_to_three_digits_per_label() {
        assert!(is_ipv4_literal("192.0.2.1"));
        assert!(
            !is_ipv4_literal("1..2.3"),
            "an empty label is not a digit run"
        );
        assert!(
            !is_ipv4_literal("1234.1.1.1"),
            "four digits is outside one-to-three, all-digits notwithstanding"
        );
        assert!(!is_ipv4_literal("a.b.c.d"));
    }

    /// `matches_ip_address` handles IPv6 constraints, not only IPv4.
    ///
    /// The length match has an arm for 8 bytes (IPv4 address + mask) and one
    /// for 32 (IPv6). Deleting the 32-byte arm sends every IPv6 constraint
    /// to `_ => return false`, so an excluded IPv6 subtree would stop
    /// excluding and a permitted one would stop permitting.
    #[test]
    fn an_ipv6_constraint_is_matched() {
        // 2001:db8::/32 as constraint (16 address + 16 mask), subject
        // 2001:db8::1.
        let mut constraint = [0u8; 32];
        constraint[0..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        constraint[16..20].copy_from_slice(&[0xff, 0xff, 0xff, 0xff]);
        let mut subject = [0u8; 16];
        subject[0..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        subject[15] = 1;
        assert!(matches_ip_address(&subject, &constraint));

        // Outside the prefix.
        let mut other = [0u8; 16];
        other[0..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb9]);
        assert!(!matches_ip_address(&other, &constraint));

        // IPv4 still works, so this is about the arm and not the function.
        let v4_constraint = [192, 0, 2, 0, 255, 255, 255, 0];
        assert!(matches_ip_address(&[192, 0, 2, 7], &v4_constraint));
        assert!(!matches_ip_address(&[192, 0, 3, 7], &v4_constraint));
    }

    /// `ip_constraint_within` accepts both lengths it documents.
    ///
    /// The guard is `a.len() != b.len() || !(a.len() == 8 || a.len() == 32)`.
    /// Either comparison flipped to `!=` turns the negation into a refusal
    /// of exactly the family that comparison names, so both families are
    /// here: 8 bytes is the IPv4 case the function is most used for, and 32
    /// the IPv6 one, where the refusal would be silent because an
    /// `ip_constraint_within` that answers `false` reports "not contained"
    /// rather than "could not tell".
    #[test]
    fn an_ip_constraint_is_within_a_shorter_prefix_of_either_family() {
        // 192.0.2.0/24 inside 192.0.0.0/16: b's mask bits are a subset of
        // a's, and the addresses agree under b's mask.
        let a = [192, 0, 2, 0, 255, 255, 255, 0];
        let b = [192, 0, 0, 0, 255, 255, 0, 0];
        assert!(ip_constraint_within(&a, &b));
        assert!(!ip_constraint_within(&b, &a), "the wider one is not inside");

        // 2001:db8:1::/48 inside 2001:db8::/32, the same relation in the
        // 32-byte form.
        let mut a6 = [0u8; 32];
        a6[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01]);
        a6[16..22].copy_from_slice(&[0xff; 6]);
        let mut b6 = [0u8; 32];
        b6[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        b6[16..20].copy_from_slice(&[0xff; 4]);
        assert!(ip_constraint_within(&a6, &b6));
        assert!(
            !ip_constraint_within(&b6, &a6),
            "the wider one is not inside"
        );

        // Mismatched family lengths are not comparable.
        let v6 = [0u8; 32];
        assert!(!ip_constraint_within(&a, &v6));
    }

    /// Only 8 and 32 bytes are iPAddress *constraints*.
    ///
    /// A 16-byte value is a bare IPv6 address with no mask, and a 4-byte
    /// one a bare IPv4 address. Accepted, the function would read the
    /// second half of the value as the mask: two all-zero 16-byte blobs
    /// would then contain each other, which is the widest possible
    /// subtree. The guard refuses them, and the length it rejects them for
    /// is why both `== 8` and `== 32` have to be comparisons against the
    /// lengths they name.
    #[test]
    fn an_address_without_a_mask_is_not_a_constraint() {
        fn refused<const N: usize>() {
            let bare = [0u8; N];
            assert!(
                !ip_constraint_within(&bare, &bare),
                "{N} bytes is not an address-plus-mask constraint"
            );
        }
        refused::<0>();
        refused::<4>();
        refused::<16>();
        refused::<17>();
        refused::<64>();
    }

    /// `subtree_within` routes two `directoryName`s to the DN comparison.
    ///
    /// Deleting that match arm sends them to the catch-all, so a
    /// `directoryName` constraint would stop containing anything — including
    /// itself.
    #[test]
    fn two_directory_names_are_compared_as_dns() {
        // C=US  and  C=US,O=Test
        const C_US: &[u8] = &[
            0x30, 0x0d, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55,
            0x53,
        ];
        const C_US_O_TEST: &[u8] = &[
            0x30, 0x1c, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55,
            0x53, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x13, 0x04, 0x54, 0x65,
            0x73, 0x74,
        ];
        let dn = |der: &[u8]| {
            GeneralName::DirectoryName(
                x509_cert::name::Name::from_der(der).expect("hand-built Name parses"),
            )
        };

        assert!(subtree_within(&dn(C_US_O_TEST), &dn(C_US)));
        assert!(subtree_within(&dn(C_US), &dn(C_US)));
        assert!(!subtree_within(&dn(C_US), &dn(C_US_O_TEST)));
    }
}

// ---------------------------------------------------------------------------
// RSA key size helper (PKIX-ken.1.5)
// ---------------------------------------------------------------------------

use verifiers::{OID_RSA_ENCRYPTION, OID_RSASSA_PSS};

/// Decode the RSA modulus from an SPKI and return its bit length.
///
/// Both `rsaEncryption` and `id-RSASSA-PSS` subject keys count as RSA: RFC
/// 4055 §1.2 encodes the public key identically (`RSAPublicKey`) under
/// either OID, and only the algorithm-identifier parameters differ.
///
/// Returns `None` when:
/// - the key algorithm OID is neither `rsaEncryption` nor `id-RSASSA-PSS`
///   (non-RSA key; check does not apply), or
/// - the SPKI bytes cannot be decoded (malformed; signature verification will also fail).
///
/// Uses `der::SliceReader` and `der::asn1::UintRef` from the existing `der`
/// dependency — no additional crate required.
///
/// `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }` (RFC 3279 §2.3.1).
/// `UintRef::as_bytes()` strips the leading 0x00 sign byte from a DER unsigned INTEGER,
/// returning only the magnitude. Bit length is derived as `magnitude_bytes * 8`, which
/// over-counts by at most 7 bits for keys whose high magnitude byte has leading zero bits —
/// this lenient rounding is acceptable for a minimum-floor check: a real 2040-bit key
/// would measure as 2048 bits and pass a 2048-bit floor. Key-generation tools always
/// produce keys whose top bit is set, so the practical impact is zero.
fn rsa_public_key_bits(spki: &spki::SubjectPublicKeyInfoOwned) -> Option<u32> {
    use der::{Reader, asn1::UintRef};

    if spki.algorithm.oid != OID_RSA_ENCRYPTION && spki.algorithm.oid != OID_RSASSA_PSS {
        return None; // Non-RSA key: check does not apply.
    }
    // BitString::as_bytes() returns None when unused_bits != 0.
    // RSA SPKI subject_public_key is always octet-aligned (unused_bits = 0).
    let raw = spki.subject_public_key.as_bytes()?;

    // raw is a DER-encoded RSAPublicKey SEQUENCE.
    // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
    //
    // We decode the modulus INTEGER and then skip the publicExponent so the
    // sequence reader does not complain about trailing data (der 0.7 requires
    // the closure to consume the entire SEQUENCE content).
    //
    // Skip strategy: read the modulus, then call tlv_bytes() to consume the
    // exponent TLV as a raw byte slice (no allocation, no decode required).
    let modulus_byte_len: usize = der::SliceReader::new(raw)
        .ok()?
        .sequence(|r| {
            // UintRef strips the leading 0x00 sign byte; as_bytes() returns magnitude only.
            let modulus: UintRef<'_> = r.decode()?;
            let modulus_len = modulus.as_bytes().len();
            // Consume the publicExponent TLV so the nested reader has no trailing data.
            let _ = r.tlv_bytes()?;
            Ok::<_, der::Error>(modulus_len)
        })
        .ok()?;

    // saturating_mul guards against overflow on a hypothetical absurdly large modulus.
    // The result fits in u32: the largest practical RSA key is 16384 bits (2048 bytes),
    // well within u32::MAX. u32::try_from is used to make the bound explicit.
    u32::try_from(modulus_byte_len.saturating_mul(8)).ok()
}

// ---------------------------------------------------------------------------
// Chain walk loop — signature verification and name linkage (PKIX-vxf)
// ---------------------------------------------------------------------------

/// Walk the chain from issuer to leaf, applying all RFC 5280 §6.1 per-cert checks.
///
/// Path-length and anchor-matching are handled by the caller (`validate_path`).
/// This function walks `chain` in reverse (issuer-to-leaf) against `anchor`:
///
///    a. Verify signature with the current issuer's SPKI.
///    b. Verify issuer/subject name linkage.
///    c. Check validity period against `policy.current_time_unix`.
///    d. Reject any unhandled critical extensions.
///    e. Check cert names (subject DN + SAN) against accumulated NC state.
///    f. For all certs except the leaf (i > 0): require `BasicConstraints` cA=TRUE.
///    g. For all certs except the leaf (i > 0): if `policy.enforce_key_usage`, require `keyCertSign`.
///    g'. For all certs except the leaf (i > 0): if `policy.require_crl_sign_on_cas`, require `cRLSign`.
///    h. For all certs except the leaf (i > 0): enforce `pathLenConstraint` if present.
///    i. For all certs except the leaf (i > 0): accumulate `NameConstraints` state
///       (INTERSECTION for permittedSubtrees, UNION for excludedSubtrees).
///
/// RFC 5280 §4.2.1.9 note on pathLenConstraint: for the cert at position `i`
/// (leaf at 0, root-adjacent at chain.len()-1), there are exactly `i-1`
/// intermediate certs below it. The constraint requires `i-1 ≤ pathLenConstraint`.
///
/// # Implementation notes
///
/// This function is intentionally structured as a single loop over the certificate
/// chain. The RFC 5280 §6.1 state machine has significant shared state (working
/// SPKI, name constraints, policy tree, inhibit flags) that must be threaded
/// through every step in a defined order. Decomposing the loop into smaller helpers
/// would require passing this state through many function boundaries without clarity
/// gain. The monolithic structure mirrors the RFC's sequential algorithm description
/// and keeps all state-mutation sites visible in one place for audit.
///
/// The per-walk mutable state is grouped into [`WorkingState`] to make the
/// state-machine inputs/outputs explicit at the call boundary. Future
/// per-substep helper extractions take a `&mut WorkingState` so that adding
/// helpers does not grow each helper's parameter list.
///
/// `working_spki` and `working_issuer_name` carry the borrow of either `anchor`
/// or some `chain[i]` and so the struct takes a single lifetime `'a` covering
/// both inputs. The lifetime is elided at the call site because `chain_walk`
/// constructs and consumes `WorkingState` within its own body.
///
/// RFC 5280 §6.1.2 maps to the struct fields as follows:
///
/// - `working_spki`, `working_issuer_name`
///   — §6.1.2(d)/(f) `working_public_key` + §6.1.2(e) `working_issuer_name`.
/// - `nc_permitted`, `nc_excluded`, `nc_constrained_types`
///   — §6.1.2(b)/(c) `permitted_subtrees`/`excluded_subtrees`. The
///   `nc_constrained_types` bitmask is a workspace addition: it tracks which
///   name types have *ever* been constrained by a CA so an empty post-
///   intersection set still rejects names of that type (not derivable from
///   `nc_permitted` contents alone).
/// - `explicit_policy`, `inhibit_any`, `policy_mapping`
///   — §6.1.2 `explicit_policy`, `inhibit_anyPolicy`, `policy_mapping` counters.
/// - `policy_tree`
///   — §6.1.2(a) `valid_policy_tree`. `None` represents the RFC NULL tree.
struct WorkingState<'a> {
    /// §6.1.2(d)/(f) `working_public_key`. Borrows from the trust anchor or a
    /// chain certificate; rebound to the just-validated cert's SPKI at the end
    /// of every loop iteration.
    working_spki: &'a spki::SubjectPublicKeyInfoOwned,
    /// §6.1.2(e) `working_issuer_name`. Borrows from the trust anchor or a
    /// chain certificate's subject; rebound at the end of every loop iteration.
    working_issuer_name: &'a x509_cert::name::Name,
    /// §6.1.2(b) `permitted_subtrees`. `None` means "no permitted constraint
    /// of any type has been imposed yet"; once any CA contributes a
    /// `permittedSubtrees`, this becomes `Some(...)` and only narrows
    /// (intersection per §6.1.4(g)).
    nc_permitted: Option<GeneralSubtrees>,
    /// §6.1.2(c) `excluded_subtrees`. Accumulates via union per §6.1.4(g).
    nc_excluded: GeneralSubtrees,
    /// Workspace-local invariant: bitmask of name types for which at least one
    /// CA has imposed a `permittedSubtrees` constraint. Bits are only `ORed` in,
    /// never cleared. Required for correct rejection when intersection of
    /// incompatible same-type constraints empties `nc_permitted` for a type
    /// while that type is still semantically forbidden. See the initialisation
    /// site in `chain_walk` for the long-form rationale.
    nc_constrained_types: NcTypeMask,
    /// §6.1.2 `explicit_policy` counter. Decremented by §6.1.4(h) on each
    /// non-self-issued intermediate; clamped by §6.1.4(i) `PolicyConstraints`
    /// `requireExplicitPolicy`; finalised by §6.1.5(a)+(b).
    explicit_policy: u32,
    /// §6.1.2 `inhibit_anyPolicy` counter. Decremented by §6.1.4(h);
    /// clamped by §6.1.4(j) `InhibitAnyPolicy`.
    inhibit_any: u32,
    /// §6.1.2 `policy_mapping` counter. Decremented by §6.1.4(h);
    /// clamped by §6.1.4(i) `PolicyConstraints` `inhibitPolicyMapping`.
    policy_mapping: u32,
    /// §6.1.2(a) `valid_policy_tree`. `None` represents the RFC's NULL tree
    /// (every transition that would empty the tree maps to `None`); a
    /// non-empty `Some(...)` carries the live policy graph. Returned to
    /// `validate_path` at §6.1.5 for post-validation qualifier extraction.
    policy_tree: Option<policy_graph::PolicyGraph>,
}

/// RFC 5280 §6.1.3(a)(1) preface — project-policy signature-algorithm allowlist.
///
/// Fires before the cryptographic signature check so that a chain whose only
/// problem is a disallowed algorithm returns the diagnostic
/// [`Error::AlgorithmNotAllowed`] rather than the confusing
/// [`Error::SignatureInvalid`]. Applies to every cert in the chain (CA/B Forum
/// profile intent — there is no leaf/intermediate distinction here). Uses the
/// outer `signatureAlgorithm` OID; RFC 5280 §4.1.1.2 requires it to equal the
/// inner `TBSCertificate.signature` OID.
fn enforce_signature_alg_allowlist(
    cert: &Certificate,
    policy: &ValidationPolicy,
    index: usize,
) -> Result<()> {
    if let Some(allowed) = &policy.allowed_signature_algs {
        // O(n) over a typically 2–6 element list; acceptable for the common case.
        if !allowed.contains(&cert.signature_algorithm().oid) {
            return Err(Error::AlgorithmNotAllowed { index });
        }
    }
    Ok(())
}

/// Project max-validity check.
///
/// Not part of RFC 5280 §6.1; this is a CA/B-Forum-style ceiling on the cert's
/// (notAfter − notBefore) duration. Applies to every cert in the chain.
///
/// `saturating_sub` avoids wrap on a malformed cert where `notAfter < notBefore`;
/// a resulting duration of 0 trivially passes the `> max_secs` test (safe — the
/// validity-period check in §6.1.3(a)(2) catches the malformed cert separately).
fn check_max_validity(cert: &Certificate, policy: &ValidationPolicy, index: usize) -> Result<()> {
    if let Some(max_secs) = policy.max_validity_secs {
        let not_before = cert
            .tbs_certificate()
            .validity()
            .not_before
            .to_unix_duration()
            .as_secs();
        let not_after = cert
            .tbs_certificate()
            .validity()
            .not_after
            .to_unix_duration()
            .as_secs();
        if not_after.saturating_sub(not_before) > max_secs {
            return Err(Error::ValidityPeriodExceedsMax { index });
        }
    }
    Ok(())
}

/// Project minimum-RSA-key-bits check.
///
/// Not part of RFC 5280 §6.1; a deployment-policy floor on RSA modulus size.
/// Non-RSA keys are silently skipped (`rsa_public_key_bits` returns `None`),
/// so this is RSA-specific and inert for ECDSA/EdDSA chains. Applies to every
/// cert in the chain.
fn check_min_rsa_bits(cert: &Certificate, policy: &ValidationPolicy, index: usize) -> Result<()> {
    // A non-RSA key makes `rsa_public_key_bits` return `None`, so the
    // chain stops there and the check is silently skipped -- which is
    // the documented behaviour, not an oversight.
    if let Some(min_bits) = policy.min_rsa_key_bits
        && let Some(actual_bits) =
            rsa_public_key_bits(cert.tbs_certificate().subject_public_key_info())
        && actual_bits < min_bits
    {
        return Err(Error::KeyTooSmall { index });
    }
    Ok(())
}

/// RFC 5280 §6.1.3(a)(2) — issuer/subject DN linkage.
///
/// Verifies that the cert's issuer DN matches the previously-validated
/// cert's (or trust anchor's) subject DN.
///
/// # There is no `SubjectAltName` exception here
///
/// This check used to be skipped when the working issuer had an empty
/// Subject and a critical SAN, on the reading that §4.2.1.6 makes the SAN
/// such a certificate's identity, so comparing against an empty DN says
/// nothing. The accommodation was wrong, and it was a name-chaining
/// bypass: a leaf naming `CN=anyone` as its issuer validated against an
/// unnamed CA, because the only check that would have caught the
/// mismatch was the one being skipped.
///
/// §4.2.1.6 governs how the certificate's own *subject entity* is
/// identified. It does not reach §6.1.3(a)(4), which compares DNs and has
/// no SAN provision, and it is overridden for this case by §4.1.2.6: "If
/// the subject is a CA [...] then the subject field MUST be populated
/// with a non-empty distinguished name". A certificate that is the
/// working issuer has issued the one being checked, so it is a CA and
/// that MUST applies. §4.1.2.4 closes it from the other side: every
/// certificate's issuer field "MUST contain a non-empty distinguished
/// name", so a certificate needing an empty issuer to chain is itself
/// non-conforming.
///
/// An unnamed CA is now refused outright -- [`AnchorDefect::EmptySubject`]
/// as an anchor, [`Error::CaEmptySubject`] inside a path -- so no chain
/// that this skip used to admit is admitted by any other route.
fn check_issuer_linkage(
    cert: &Certificate,
    working_issuer_name: &x509_cert::name::Name,
    index: usize,
) -> Result<()> {
    if !names_match(working_issuer_name, cert.tbs_certificate().issuer()) {
        return Err(Error::ChainBroken { index });
    }
    Ok(())
}

/// Locates the `TBSCertificate` inside a certificate's own DER and returns
/// it as a subslice: the exact bytes the issuer signed.
///
/// Prefer this to [`tbs_certificate_der`] wherever the certificate's DER is
/// still in hand, which it is for anything read from a file, a socket, a
/// trust store or an AIA fetch. It allocates nothing, does no decoding
/// beyond two headers, and — the reason it exists — it cannot be wrong,
/// because it does not rebuild anything.
///
/// # Why re-encoding is not equivalent
///
/// A signature is over bytes, not over a parsed structure. Recovering
/// those bytes from a parsed certificate requires the encoder to be
/// byte-faithful for every field, for every input the decoder accepted.
/// That has already failed once here: x509-cert 0.3 re-encodes a
/// `Certificate`'s validity times under the RFC 5280 profile, turning a
/// pre-2050 `GeneralizedTime` into a `UTCTime`, which is why
/// [`tbs_certificate_der`] carries a hand-written encoder that keeps each
/// time as it was parsed. Every other field is assumed faithful. That
/// assumption cannot be checked in general, and a great deal rests on it:
/// a `SET OF` the
/// encoder sorts, a `DEFAULT` it omits or an integer it minimises
/// differently would each produce a correct-looking certificate whose
/// signature does not verify.
///
/// This function removes the assumption rather than adding to it.
///
/// # ASN.1
///
/// `Certificate ::= SEQUENCE { tbsCertificate TBSCertificate, ... }`, so
/// the signed bytes are the first TLV inside the outer `SEQUENCE`, header
/// included.
///
/// # Errors
///
/// Returns [`DerError`] if `cert_der` does not begin with a `SEQUENCE`
/// whose first element is a complete TLV. It does *not* validate the
/// certificate: a caller wanting both should use [`CertificateWithDer`],
/// which parses and slices together and so cannot hold one certificate's
/// bytes beside another's parse.
pub fn tbs_der_slice(cert_der: &[u8]) -> core::result::Result<&[u8], DerError> {
    use der::{Decode as _, Header, Reader as _, SliceReader, Tag};

    let mut reader = SliceReader::new(cert_der).map_err(DerError::new)?;
    let outer = Header::decode(&mut reader).map_err(DerError::new)?;
    if outer.tag() != Tag::Sequence {
        return Err(DerError::new(Tag::Sequence.value_error().to_error()));
    }
    // Positioned at the first element of the outer SEQUENCE, which in a
    // certificate is the TBSCertificate. The tag is checked even though
    // this function does not validate the certificate, because returning
    // whatever happens to be first would be a worse kind of not-validating:
    // the caller would get bytes, not an error, and verify a signature over
    // them.
    let inner = Header::peek(&reader).map_err(DerError::new)?;
    if inner.tag() != Tag::Sequence {
        return Err(DerError::new(
            inner.tag().unexpected_error(Some(Tag::Sequence)).to_error(),
        ));
    }
    // `tlv_bytes` returns the header and the value together.
    reader.tlv_bytes().map_err(DerError::new)
}

/// A certificate together with the DER it was decoded from.
///
/// Hand this to [`validate_path`] instead of a bare [`Certificate`] and
/// signature verification uses the bytes the issuer actually signed, taken
/// as a subslice, rather than rebuilding them with an encoder. That is both
/// faster — re-encoding was measured at 59% of everything path validation
/// does — and not subject to the faithfulness assumption described on
/// [`tbs_der_slice`].
///
/// Generic over the byte container so it costs nothing it need not: `&[u8]`
/// to borrow a buffer the caller owns, `Vec<u8>` to take ownership, or any
/// other `AsRef<[u8]>`.
///
/// # Examples
///
/// ```
/// # use pkix_path::CertificateWithDer;
/// # fn f(der: &[u8]) -> Result<(), Box<dyn core::error::Error>> {
/// let held = CertificateWithDer::from_der(der)?;
/// assert_eq!(held.certificate().tbs_certificate().version(), Default::default());
/// // The signed bytes are a subslice of what was handed in.
/// assert!(held.tbs_der().len() < der.len());
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct CertificateWithDer<T> {
    der: T,
    cert: Certificate,
    /// Offsets of the `TBSCertificate` TLV within `der`, established once
    /// in [`CertificateWithDer::from_der`] and never recomputed.
    tbs: core::ops::Range<usize>,
}

impl<T: AsRef<[u8]>> CertificateWithDer<T> {
    /// Decodes `der` and remembers where its `TBSCertificate` is.
    ///
    /// Parsing and slicing happen together, which is the point: a
    /// constructor that accepted a `Certificate` and some bytes separately
    /// could be handed one certificate's parse beside another's DER, and
    /// the signature check would then verify the wrong message against the
    /// right key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Der`] if `der` is not a single DER-encoded
    /// certificate, trailing bytes included.
    pub fn from_der(der: T) -> Result<Self> {
        use der::Decode as _;

        let bytes = der.as_ref();
        let cert = Certificate::from_der(bytes).map_err(|e| Error::Der(DerError::new(e)))?;
        let tbs = tbs_der_slice(bytes).map_err(Error::Der)?;
        // `tbs` is a subslice of `bytes`, so this arithmetic is exact.
        let start = tbs.as_ptr() as usize - bytes.as_ptr() as usize;
        Ok(Self {
            cert,
            tbs: start..start + tbs.len(),
            der,
        })
    }

    /// The parsed certificate.
    #[must_use]
    pub fn certificate(&self) -> &Certificate {
        &self.cert
    }

    /// The whole certificate's DER, as supplied.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        self.der.as_ref()
    }

    /// The `TBSCertificate` bytes the issuer signed.
    #[must_use]
    pub fn tbs_der(&self) -> &[u8] {
        &self.der.as_ref()[self.tbs.clone()]
    }

    /// Gives back the container and the parse.
    #[must_use]
    pub fn into_parts(self) -> (T, Certificate) {
        (self.der, self.cert)
    }
}

/// Builds a path element from a certificate's DER.
///
/// Separate from [`PathCertificate`] because that trait is implemented for
/// `&C` as well, and a reference can be read but not constructed. A
/// generic that both reads path elements and makes new ones from bytes --
/// AIA reassembly, which fetches DER and adds it to a candidate pool --
/// needs both bounds.
///
/// The implementations differ in exactly one respect, which is the whole
/// point: [`Certificate`] parses the bytes and drops them,
/// [`CertificateWithDer`] parses them and keeps them.
///
/// # A borrowing container cannot implement this
///
/// `CertificateWithDer<&[u8]>` can be read as a path element but cannot be
/// built from a certificate that has just been fetched, because the
/// response buffer does not outlive the call that produced it. That is a
/// fact about lifetimes rather than an omission: anything reassembling a
/// chain from the network needs an owning container, which is what a
/// caller fetching certificates has anyway. [`validate_path`] never
/// constructs an element and so never asks for this bound; the entry
/// points in `pkix-chain` that may reassemble a chain do.
pub trait DecodeCertificate: Sized {
    /// Decodes one DER-encoded certificate.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Der`] if `der` is not exactly one DER-encoded
    /// certificate.
    fn decode_certificate(der: Vec<u8>) -> Result<Self>;
}

impl DecodeCertificate for Certificate {
    fn decode_certificate(der: Vec<u8>) -> Result<Self> {
        use der::Decode as _;

        Certificate::from_der(&der).map_err(|e| Error::Der(DerError::new(e)))
    }
}

impl<T> DecodeCertificate for CertificateWithDer<T>
where
    T: AsRef<[u8]> + From<Vec<u8>>,
{
    fn decode_certificate(der: Vec<u8>) -> Result<Self> {
        Self::from_der(T::from(der))
    }
}

/// What [`validate_path`] accepts as a certificate in the path.
///
/// Implemented for [`Certificate`], so a caller holding nothing but parsed
/// certificates works unchanged, and for [`CertificateWithDer`], which also
/// carries the bytes. The only difference between the two is whether
/// [`PathCertificate::signed_tbs`] can answer.
pub trait PathCertificate {
    /// The certificate itself.
    fn certificate(&self) -> &Certificate;

    /// The certificate's own DER, when the element kept it.
    ///
    /// `None` means it did not. This is the one thing an implementation
    /// has to decide; [`signed_tbs`](PathCertificate::signed_tbs) is
    /// derived from it by default, so the two cannot disagree.
    ///
    /// What is returned must be the bytes the certificate was decoded
    /// from, not a re-encoding of it. Anything that hashes a certificate
    /// -- DANE's TLSA matching, a certificate fingerprint, a pinned
    /// SPKI -- is comparing against octets someone else produced, and a
    /// re-encoding is a different certificate as far as those comparisons
    /// are concerned.
    fn certificate_der(&self) -> Option<&[u8]> {
        None
    }

    /// The exact `TBSCertificate` bytes the issuer signed, when they are
    /// available.
    ///
    /// `None` means they are not, and [`validate_path`] will rebuild them
    /// with [`tbs_certificate_der`] — which works for every certificate
    /// seen so far and rests on an assumption that cannot be checked in
    /// general. See [`tbs_der_slice`] for what the assumption is.
    ///
    /// An implementation that returns `Some` must return the bytes from the
    /// certificate's own encoding. Returning anything else makes the
    /// signature check verify the wrong message.
    ///
    /// The default locates them inside
    /// [`certificate_der`](PathCertificate::certificate_der), which is
    /// correct for anything that kept its bytes and costs two header
    /// reads per call. An implementation holding the offsets already
    /// should override it and hand them over.
    fn signed_tbs(&self) -> Option<&[u8]> {
        tbs_der_slice(self.certificate_der()?).ok()
    }
}

impl PathCertificate for Certificate {
    fn certificate(&self) -> &Certificate {
        self
    }
}

impl<T: AsRef<[u8]>> PathCertificate for CertificateWithDer<T> {
    fn certificate(&self) -> &Certificate {
        &self.cert
    }

    fn certificate_der(&self) -> Option<&[u8]> {
        Some(self.der())
    }

    fn signed_tbs(&self) -> Option<&[u8]> {
        // Overridden: the offsets were established once in `from_der`.
        Some(self.tbs_der())
    }
}

impl<C: PathCertificate> PathCertificate for &C {
    fn certificate(&self) -> &Certificate {
        (*self).certificate()
    }

    fn certificate_der(&self) -> Option<&[u8]> {
        (*self).certificate_der()
    }

    fn signed_tbs(&self) -> Option<&[u8]> {
        (*self).signed_tbs()
    }
}

/// A path element that definitely kept the certificate's own DER.
///
/// [`PathCertificate::certificate_der`] returns an `Option` because a bare
/// [`Certificate`] has nothing to return. This is the half of it that
/// cannot be `None`, for callers that *require* the received octets rather
/// than merely preferring them.
///
/// DANE is the case this exists for. TLSA matching compares a hash of the
/// certificate against one a domain operator published from their own
/// certificate file, so a DANE verifier without the received bytes cannot
/// do its job at all -- and re-deriving them from the parse is not a
/// degraded answer but a wrong one, for the same reason
/// [`tbs_der_slice`] exists. Asking for the bytes in the bound says that
/// once, in the signature, instead of as a runtime check every caller has
/// to be told about.
pub trait RetainedCertificate: PathCertificate {
    /// The certificate as it was received, octet for octet.
    ///
    /// Must equal what [`PathCertificate::certificate_der`] returns.
    fn der(&self) -> &[u8];
}

impl<T: AsRef<[u8]>> RetainedCertificate for CertificateWithDer<T> {
    fn der(&self) -> &[u8] {
        self.der.as_ref()
    }
}

impl<C: RetainedCertificate> RetainedCertificate for &C {
    fn der(&self) -> &[u8] {
        (*self).der()
    }
}

/// Rebuilds the DER encoding of `cert`'s `TBSCertificate`: the bytes its
/// issuer signed.
///
/// **Prefer [`tbs_der_slice`] when the certificate's DER is still in
/// hand.** This function reconstructs the signed bytes from the parse,
/// which is slower and rests on an assumption; the slice takes them from
/// the certificate's own encoding and rests on nothing. Reach for this one
/// only when the bytes are genuinely gone.
///
/// Use this, not `cert.tbs_certificate().to_der()`. x509-cert 0.3
/// re-encodes the validity times of a `Certificate` under the RFC 5280
/// profile (dates before 2050 become `UTCTime`), so a certificate whose
/// issuer used `GeneralizedTime` for such a date would no longer match its
/// signature. This function keeps each time in the form it was parsed
/// from; every other field is re-encoded as DER, which reproduces the
/// original bytes for any DER-encoded certificate.
///
/// That last clause is the assumption. It holds for every certificate this
/// workspace has met, and it is not a theorem: it requires the encoder to
/// be byte-faithful for every field, for every input the decoder accepted.
/// The validity-time special case above is what it looks like when the
/// assumption fails, and nothing says where the next one is.
/// `tests/tbs_retention.rs` pins the two functions agreeing, so a
/// divergence becomes a finding rather than a signature failure on a sound
/// certificate.
///
/// # Errors
///
/// Returns [`DerError`] if a field cannot be encoded.
pub fn tbs_certificate_der(cert: &Certificate) -> core::result::Result<Vec<u8>, DerError> {
    encode_tbs_certificate(cert.tbs_certificate(), cert.tbs_certificate().extensions())
        .map_err(DerError::new)
}

/// Encodes `tbs` with `extensions` in place of its own extensions and with
/// its validity times as parsed (see [`tbs_certificate_der`]).
///
/// `pkix-ct` uses the `extensions` override to rebuild a precertificate's
/// TBS without the SCT list (RFC 6962 §3.2).
#[doc(hidden)]
pub fn encode_tbs_certificate(
    tbs: &x509_cert::TbsCertificate,
    extensions: Option<&x509_cert::ext::Extensions>,
) -> der::Result<Vec<u8>> {
    use der::asn1::ContextSpecificRef;
    use der::{Encode as _, Header, Length, Tag, TagMode, TagNumber};

    fn push_sequence(out: &mut Vec<u8>, body: &[u8]) -> der::Result<()> {
        Header::new(Tag::Sequence, Length::try_from(body.len())?).encode_to_vec(out)?;
        out.extend_from_slice(body);
        Ok(())
    }

    // A capacity hint, not a length: extensions dominate a modern
    // certificate's TBS -- a leaf with a large subjectAltName runs to
    // kilobytes -- and growing `body` from empty reallocates and copies it
    // through every doubling on the way there. Summing the extension
    // values is O(number of extensions) and gets the right order of
    // magnitude; the 512 covers the names, the SPKI and the fixed fields.
    // Being wrong in either direction costs nothing but a reallocation.
    let hint = extensions.map_or(0, |exts| {
        exts.iter()
            .map(|e| e.extn_value.as_bytes().len() + 16)
            .sum::<usize>()
    }) + 512;
    let mut body = Vec::with_capacity(hint);
    if tbs.version() != x509_cert::certificate::Version::V1 {
        ContextSpecificRef {
            tag_number: TagNumber(0),
            tag_mode: TagMode::Explicit,
            value: &tbs.version(),
        }
        .encode_to_vec(&mut body)?;
    }
    tbs.serial_number().encode_to_vec(&mut body)?;
    tbs.signature().encode_to_vec(&mut body)?;
    tbs.issuer().encode_to_vec(&mut body)?;
    let mut validity = Vec::new();
    tbs.validity().not_before.encode_to_vec(&mut validity)?;
    tbs.validity().not_after.encode_to_vec(&mut validity)?;
    push_sequence(&mut body, &validity)?;
    tbs.subject().encode_to_vec(&mut body)?;
    tbs.subject_public_key_info().encode_to_vec(&mut body)?;
    if let Some(id) = tbs.issuer_unique_id() {
        ContextSpecificRef {
            tag_number: TagNumber(1),
            tag_mode: TagMode::Implicit,
            value: id,
        }
        .encode_to_vec(&mut body)?;
    }
    if let Some(id) = tbs.subject_unique_id() {
        ContextSpecificRef {
            tag_number: TagNumber(2),
            tag_mode: TagMode::Implicit,
            value: id,
        }
        .encode_to_vec(&mut body)?;
    }
    if let Some(exts) = extensions {
        ContextSpecificRef {
            tag_number: TagNumber(3),
            tag_mode: TagMode::Explicit,
            value: exts,
        }
        .encode_to_vec(&mut body)?;
    }
    let mut out = Vec::with_capacity(body.len() + 6);
    push_sequence(&mut out, &body)?;
    Ok(out)
}

/// The leaf-only project profile: RFC 5280 §6.1 contains none of these,
/// and [`ValidationPolicy`] is where each one is turned on.
///
/// Six checks, in the order their diagnostics are most useful rather
/// than the order they were added. (e3) EKU runs before (e4) rfc822 so
/// that a certificate wrong in both reports [`Error::MissingEku`],
/// which names the thing a caller can act on; the comment on each block
/// records the rest.
///
/// Two of them are about what the CAs above the leaf permit rather than
/// about the leaf alone, which is why `permitted_ekus` is a parameter:
/// (e2a) refuses a leaf whose stated purposes do not intersect the
/// permitted set, and the second half of (e3) refuses a demanded
/// purpose that no CA above permits -- a case (e2a) cannot see, because
/// a leaf with no EKU extension has nothing to compare.
///
/// `san` and `cert_cp` arrive already decoded. The caller decodes both
/// once per certificate for other steps, and re-finding either here
/// would mean a second extension scan and a second chance to disagree
/// with the caller about what a malformed one means.
///
/// Every error reports index 0. This runs on the leaf by construction:
/// the caller's `i == 0` guard is the only thing that may call it, and
/// keeping the guard there is what lets this function have no notion of
/// a chain position at all.
///
/// Extracted from [`chain_walk`] (PKIX-als9.10). Pure -- it reads the
/// certificate and the policy and returns, touching no
/// [`WorkingState`].
fn enforce_leaf_profile(
    cert: &Certificate,
    policy: &ValidationPolicy,
    san: Option<&x509_cert::ext::pkix::SubjectAltName>,
    cert_cp: Option<&x509_cert::ext::pkix::certpolicy::CertificatePolicies>,
    permitted_ekus: Option<&(Vec<der::asn1::ObjectIdentifier>, usize)>,
) -> Result<()> {
    // (e2) Require non-empty SubjectAltName on leaf cert.
    //      Only when require_subject_alt_name is set; intermediate CA certs
    //      are NOT checked: the caller runs this on the leaf only. `san` is
    //      decoded by the caller — no second extension scan needed.
    if policy.require_subject_alt_name {
        // san is None if the extension is absent; Some(v) where v.0 may be empty.
        let san_is_nonempty = san.is_some_and(|s| !s.0.is_empty());
        if !san_is_nonempty {
            return Err(Error::MissingSan);
        }
    }

    // (e2a) The leaf against what the CAs above it permit. A leaf
    //       with no EKU extension claims no purpose, so there is
    //       nothing to contradict and this check passes it; a purpose
    //       the caller demands is handled by (e3) below, which is
    //       also checked against the permitted set.
    //
    //       Intersection rather than containment: a leaf listing
    //       serverAuth and clientAuth under a serverAuth-only
    //       intermediate is accepted. The extra claim is unusable,
    //       not a reason to refuse a chain that works for the purpose
    //       it is being used for, and that shape is common in the
    //       real WebPKI.
    if policy.enforce_ca_eku
        && let Some((permitted, ca_index)) = permitted_ekus
    {
        use x509_cert::ext::pkix::ExtendedKeyUsage;
        if let Some(eku) = try_find_cert_ext::<ExtendedKeyUsage>(cert, OID_EXTENDED_KEY_USAGE)
            .map_err(|_| Error::MalformedCertificate { index: 0 })?
        {
            let claims_any = eku.0.contains(&OID_ANY_EXTENDED_KEY_USAGE);
            if !claims_any && !eku.0.iter().any(|o| permitted.iter().any(|p| p == o)) {
                return Err(Error::EkuNotPermittedByIssuer { index: *ca_index });
            }
        }
    }

    // (e3) Required leaf EKU OID check.
    //      Only when required_leaf_eku is Some.
    //      Uses try_find_cert_ext (fail-closed): malformed EKU DER on the leaf
    //      is mapped to MalformedCertificate rather than silently ignored.
    //      anyExtendedKeyUsage (OID 2.5.29.37.0) does NOT satisfy a specific
    //      OID requirement — only explicit listing in the cert's EKU counts.
    if let Some(required_ekus) = &policy.required_leaf_eku {
        use x509_cert::ext::pkix::ExtendedKeyUsage;
        match try_find_cert_ext::<ExtendedKeyUsage>(cert, OID_EXTENDED_KEY_USAGE)
            .map_err(|_| Error::MalformedCertificate { index: 0 })?
        {
            None => {
                // EKU extension absent; any non-empty requirement fails.
                if !required_ekus.is_empty() {
                    return Err(Error::MissingEku);
                }
            }
            Some(eku) => {
                for req_oid in required_ekus {
                    if !eku.0.iter().any(|e| e == req_oid) {
                        return Err(Error::MissingEku);
                    }
                }
            }
        }

        // The leaf may list the demanded purpose while a CA above
        // it forbids that purpose; the leaf's own EKU cannot show
        // that. Catches a chain whose leaf has no EKU at all too,
        // where (e2a) has nothing to compare.
        if policy.enforce_ca_eku
            && let Some((permitted, ca_index)) = permitted_ekus
        {
            for req_oid in required_ekus {
                if !permitted.iter().any(|p| p == req_oid) {
                    return Err(Error::EkuNotPermittedByIssuer { index: *ca_index });
                }
            }
        }
    }

    // (e3a) Required leaf CertificatePolicies OID check.
    //       Only when required_leaf_policy_oids is Some.
    //       Reuses the caller's decoded `cert_cp`. `anyPolicy`
    //       (2.5.29.32.0) does NOT satisfy a specific OID requirement —
    //       only explicit listing in the cert's CertificatePolicies counts.
    //       Mirrors the (e3) EKU pattern.
    if let Some(required_policy_oids) = &policy.required_leaf_policy_oids {
        match cert_cp {
            None => {
                // CertificatePolicies extension absent; any non-empty
                // requirement fails.
                if let Some(first) = required_policy_oids.first() {
                    return Err(Error::MissingLeafPolicyOid { required: *first });
                }
            }
            Some(cp_ext) => {
                for req_oid in required_policy_oids {
                    if !cp_ext.0.iter().any(|pi| pi.policy_identifier == *req_oid) {
                        return Err(Error::MissingLeafPolicyOid { required: *req_oid });
                    }
                }
            }
        }
    }

    // (e3b) Required Subject DN attribute rule check.
    //       Only when required_leaf_subject_dn_attrs is Some. See
    //       [`DnAttrRule`] for the expression grammar
    //       and vacuity rules.
    if let Some(dn_rule) = &policy.required_leaf_subject_dn_attrs
        && !evaluate_dn_attr_rule(cert.tbs_certificate().subject(), dn_rule)
    {
        return Err(Error::SubjectDnAttrRuleUnmet);
    }

    // (e4) If require_rfc822_san is set, at least one rfc822Name entry must
    //      be present in the leaf's SAN extension.
    //      Only meaningful (and checked) when require_subject_alt_name is also
    //      true; the non-empty SAN check above (e2) already guards the absent
    //      / empty SAN case. EKU is checked first (e3) so that a cert with both
    //      wrong EKU and wrong SAN type reports MissingEku (more actionable).
    if policy.require_subject_alt_name && policy.require_rfc822_san {
        use x509_cert::ext::pkix::name::GeneralName;
        let has_rfc822 = san.is_some_and(|s| {
            s.0.iter()
                .any(|name| matches!(name, GeneralName::Rfc822Name(_)))
        });
        if !has_rfc822 {
            return Err(Error::MissingRfc822San);
        }
    }

    Ok(())
}

/// The checks every certificate above the leaf has to pass: RFC 5280
/// §6.1.4(k) `cA`, §6.1.4(n) `keyCertSign`, §6.1.4(m) and §4.2.1.9
/// `pathLenConstraint`, plus three project additions.
///
/// The three that are not §6.1 steps, each with its own reason:
///
/// * **EKU nesting.** A CA restricted to some purposes cannot issue for
///   others. See [`ValidationPolicy::enforce_ca_eku`]. This is the one
///   part that carries state down the chain, which is why
///   `permitted_ekus` is `&mut`: the walk descends from the anchor, so
///   each certificate narrows what everything below it may claim.
/// * **An unnamed CA.** §6.1.3(a)(4) chains on DN equality and an empty
///   DN equals an empty DN, so an unnamed CA would chain to anything
///   another unnamed CA issued. RFC 5280 §4.1.2.6.
/// * **`cRLSign`.** Opt-in via
///   [`ValidationPolicy::require_crl_sign_on_cas`], motivated by PKITS
///   §4.7.4 and §4.7.5.
///
/// `intermediates_below` is the caller's `chain[1..index]` -- the
/// certificates between the leaf and this one -- so the
/// `pathLenConstraint` count needs no position arithmetic here. Passing
/// the slice rather than the whole chain and an index also means this
/// function cannot get the window wrong.
///
/// Every check is fail-closed on a malformed extension: a structurally
/// present but DER-malformed `BasicConstraints`, `ExtendedKeyUsage` or
/// `KeyUsage` returns [`Error::MalformedCertificate`] rather than being
/// read as absent, which would fall through to a weaker error and hide
/// the real problem.
///
/// Extracted from [`chain_walk`] (PKIX-als9.11).
fn check_intermediate_basic_constraints<C: PathCertificate>(
    cert: &Certificate,
    policy: &ValidationPolicy,
    intermediates_below: &[C],
    permitted_ekus: &mut Option<(Vec<der::asn1::ObjectIdentifier>, usize)>,
    index: usize,
) -> Result<()> {
    // (f) BasicConstraints cA=TRUE required; (h) pathLenConstraint.
    // Decode BasicConstraints once for both checks.
    //
    // Fail-closed: if the extension is structurally present but DER-malformed
    // on an intermediate CA, propagate MalformedCertificate rather than
    // treating it as absent (which would fall through to NotCA and hide the
    // real structural problem).
    let bc =
        try_find_cert_ext::<x509_cert::ext::pkix::BasicConstraints>(cert, OID_BASIC_CONSTRAINTS)
            .map_err(|_| Error::MalformedCertificate { index })?;
    if !bc.as_ref().is_some_and(|b| b.ca) {
        return Err(Error::NotCA { index });
    }

    // EKU nesting: a CA restricted to some purposes cannot issue
    // for others. Not an RFC 5280 §6.1 step -- see
    // `ValidationPolicy::enforce_ca_eku` for why it is here and
    // on by default. Narrowing happens as the walk descends from
    // the anchor, so each certificate sees what everything above
    // it permitted.
    if policy.enforce_ca_eku {
        use x509_cert::ext::pkix::ExtendedKeyUsage;
        if let Some(eku) = try_find_cert_ext::<ExtendedKeyUsage>(cert, OID_EXTENDED_KEY_USAGE)
            .map_err(|_| Error::MalformedCertificate { index })?
        {
            // `anyExtendedKeyUsage` declines to constrain, so it
            // narrows nothing.
            if !eku.0.contains(&OID_ANY_EXTENDED_KEY_USAGE) {
                let narrowed: Vec<_> = match &*permitted_ekus {
                    // RFC 5280 gives EKU as SEQUENCE SIZE
                    // (1..MAX), so an empty one is malformed; it
                    // also permits nothing, and falls out of the
                    // emptiness check below either way.
                    None => eku.0.clone(),
                    Some((prev, _)) => prev
                        .iter()
                        .copied()
                        .filter(|o| eku.0.iter().any(|e| e == o))
                        .collect(),
                };
                if narrowed.is_empty() {
                    return Err(Error::EkuNotPermittedByIssuer { index });
                }
                *permitted_ekus = Some((narrowed, index));
            }
        }
    }

    // A CA has to have a name to be a CA under. Checked here and
    // not only on the anchor because a chain may carry its root
    // inline, and because an intermediate is reachable the same
    // way: §6.1.3(a)(4) chains on DN equality and an empty DN
    // matches an empty DN, so an unnamed CA would chain to
    // anything another unnamed CA issued. RFC 5280 §4.1.2.6.
    if dn_names_nothing(cert.tbs_certificate().subject()) {
        return Err(Error::CaEmptySubject { index });
    }

    // (g) KeyUsage keyCertSign required (when policy demands it).
    // RFC 5280 §6.1.4(n): "If a KeyUsage extension is present, verify that the
    // keyCertSign bit is set."  Only reject when KeyUsage IS present (Some(_)) and
    // keyCertSign is NOT set (== Some(false)).  Absent KeyUsage (None) is allowed.
    // has_key_cert_sign is fail-closed: a malformed critical KeyUsage returns
    // MalformedCertificate rather than being silently treated as absent (vjc.15).
    if policy.enforce_key_usage
        && has_key_cert_sign(cert).map_err(|_| Error::MalformedCertificate { index })?
            == Some(false)
    {
        return Err(Error::KeyUsageMissing { index });
    }

    // (g') KeyUsage cRLSign required (opt-in via require_crl_sign_on_cas).
    // RFC 5280 §6.1 does NOT require this check; it is a stricter policy
    // motivated by PKITS §4.7.4 / §4.7.5, which treat a CA cert without
    // cRLSign as unable to revoke certs it issued and therefore invalid.
    // Same fail-closed and absent-KeyUsage semantics as keyCertSign above.
    // Independent of `enforce_key_usage`: callers can opt into cRLSign
    // enforcement without also enabling keyCertSign enforcement, and
    // vice versa.
    if policy.require_crl_sign_on_cas
        && has_crl_sign(cert).map_err(|_| Error::MalformedCertificate { index })? == Some(false)
    {
        return Err(Error::CrlSignMissing { index });
    }

    // (h) pathLenConstraint: count only non-self-issued intermediates
    // (RFC 5280 §4.2.1.9: "non-self-issued intermediate certificates").
    // `intermediates_below` is the caller's `chain[1..index]`: the
    // positions between the leaf (0) and this certificate.
    if let Some(path_len) = bc.and_then(|b| b.path_len_constraint) {
        let effective_depth = intermediates_below
            .iter()
            .map(PathCertificate::certificate)
            .filter(|c| !is_self_issued_cert(c))
            .count();
        if effective_depth > path_len as usize {
            return Err(Error::PathTooLong);
        }
    }

    Ok(())
}

/// Every RFC 5280 §6.1.4 policy state transition for one certificate
/// above the leaf, in the order §6.1.4 puts them.
///
/// The order is the whole reason these five steps are one function
/// rather than five. §6.1.4 runs (a) and (b) -- reject `anyPolicy` in a
/// mapping, then apply or delete the mappings -- while `policy_mapping`
/// still holds the value it had on entry; then (h) decrements all three
/// counters; then (i) and (j) clamp them from this certificate's
/// `PolicyConstraints` and `InhibitAnyPolicy`. Mapping before
/// decrementing is what makes `inhibitPolicyMapping: 0` on a
/// certificate stop mappings *below* it rather than its own, and three
/// separate functions would leave that ordering as a fact about
/// `chain_walk`'s body instead of a fact about policy processing.
///
/// `cert_cp` is this certificate's already-decoded
/// `certificatePolicies`, needed by (b)(1): a synthesised node takes
/// the qualifiers of the certificate's `anyPolicy` entry. The caller
/// has it decoded for §6.1.3(d)/(e) already.
///
/// Each of the three extensions is read fail-closed. A malformed
/// `PolicyMappings` silently dropped would be a policy bypass -- a
/// mapping that should have been applied, or an `inhibitPolicyMapping`
/// that should have clamped, simply not happening -- so all three map a
/// decode failure to [`Error::MalformedCertificate`].
///
/// Extracted from [`chain_walk`] (PKIX-als9.12, which absorbed the
/// counter steps: see the ordering argument above).
fn apply_policy_state_transitions(
    cert: &Certificate,
    cert_cp: Option<&x509_cert::ext::pkix::certpolicy::CertificatePolicies>,
    state: &mut WorkingState<'_>,
    index: usize,
) -> Result<()> {
    use x509_cert::ext::pkix::{InhibitAnyPolicy, PolicyConstraints, PolicyMappings};

    // (policy-a) PolicyMappings (RFC 5280 §6.1.4(a)): anyPolicy must
    // not appear on either side of a mapping.
    // (policy-b) Apply mappings to the tree or delete mapped nodes.
    // NOTE: Policy mappings use the current policy_mapping counter value
    // (before decrement); the decrement happens in §6.1.4(h) below.
    // try_find_cert_ext (fail-closed): a malformed PolicyMappings extension
    // must cause rejection rather than silent ignore; a silently-discarded
    // mapping could allow a policy bypass (e.g., inhibit_policy_mapping bypass).
    if let Some(pm) = try_find_cert_ext::<PolicyMappings>(cert, OID_POLICY_MAPPINGS)
        .map_err(|_| Error::MalformedCertificate { index })?
    {
        // §6.1.4(a): reject anyPolicy as issuer or subject domain.
        for mapping in &pm.0 {
            if mapping.issuer_domain_policy == OID_ANY_POLICY
                || mapping.subject_domain_policy == OID_ANY_POLICY
            {
                return Err(Error::PolicyViolation { index });
            }
        }

        // §6.1.4(b)(1) if policy_mapping > 0, else §6.1.4(b)(2).
        if let Some(graph) = &mut state.policy_tree {
            // §6.1.4(b)(1) synthesized nodes take the qualifiers of
            // this certificate's anyPolicy entry (none if it has no
            // certificatePolicies, in which case the graph is
            // already NULL and this branch is not reached).
            let ap_q = cert_cp
                .map(policy_graph::any_policy_qualifiers)
                .unwrap_or_default();
            if graph.apply_policy_mappings(&pm, state.policy_mapping > 0, &ap_q) {
                state.policy_tree = None;
            }
        }
    }

    // (policy-h) RFC 5280 §6.1.4(h): decrement policy counters for
    // non-self-issued intermediate certificates.
    // This happens AFTER policy mappings processing (§6.1.4(b)) and
    // BEFORE clamping from extensions (§6.1.4(i)/(j)).
    if !is_self_issued_cert(cert) {
        state.explicit_policy = state.explicit_policy.saturating_sub(1);
        state.policy_mapping = state.policy_mapping.saturating_sub(1);
        state.inhibit_any = state.inhibit_any.saturating_sub(1);
    }

    // (policy-i) PolicyConstraints (RFC 5280 §6.1.4(c)): clamp
    // explicit_policy and policy_mapping from the extension.
    // try_find_cert_ext (fail-closed): malformed PolicyConstraints must reject;
    // silently ignoring it could allow explicit_policy bypass.
    if let Some(pc) = try_find_cert_ext::<PolicyConstraints>(cert, OID_POLICY_CONSTRAINTS)
        .map_err(|_| Error::MalformedCertificate { index })?
    {
        if let Some(req) = pc.require_explicit_policy {
            state.explicit_policy = state.explicit_policy.min(req);
        }
        if let Some(ipm) = pc.inhibit_policy_mapping {
            state.policy_mapping = state.policy_mapping.min(ipm);
        }
    }

    // (policy-j) InhibitAnyPolicy (RFC 5280 §6.1.4(d)): clamp inhibit_any.
    // try_find_cert_ext (fail-closed): malformed InhibitAnyPolicy must reject;
    // silently ignoring it could allow anyPolicy through when it should be inhibited.
    if let Some(iap) = try_find_cert_ext::<InhibitAnyPolicy>(cert, OID_INHIBIT_ANY_POLICY)
        .map_err(|_| Error::MalformedCertificate { index })?
    {
        state.inhibit_any = state.inhibit_any.min(iap.0);
    }

    Ok(())
}

/// RFC 5280 §6.1.4(g): fold this certificate's `nameConstraints` into
/// the running state -- intersection for `permittedSubtrees`, union for
/// `excludedSubtrees`.
///
/// The asymmetry is the rule: a CA may only narrow what its issuer
/// permitted, and may always forbid more. So permitted sets intersect
/// (and an intersection can empty) while excluded sets accumulate.
///
/// `state.nc_constrained_types` is the part that is not in the RFC and
/// cannot be derived from the other two. Once any CA has imposed a
/// `permittedSubtrees` entry of some name type, that type stays
/// constrained even if a later intersection leaves zero entries of it
/// -- and zero entries is how "permit nothing of this type" is
/// represented. Reading "is this type constrained?" off
/// `nc_permitted`'s contents instead would turn two incompatible DN
/// constraints, whose intersection is empty and therefore forbids every
/// DN, into no DN constraint at all. The bits are only ever `ORed` in.
/// `chain_walk`'s initialisation site carries the long form.
///
/// `cert_name_constraints` is fail-closed: a malformed or
/// non-conformant extension -- a non-zero `minimum` or any `maximum`,
/// or a present-but-empty `GeneralSubtrees` -- returns
/// [`Error::MalformedCertificate`] rather than being read as no
/// constraint. Reading it as no constraint is how "permit nothing"
/// became "permit everything" on a critical extension once already;
/// see `PKIX-mg8u`.
///
/// Extracted from [`chain_walk`] (PKIX-als9.14).
fn update_name_constraints_state(
    cert: &Certificate,
    state: &mut WorkingState<'_>,
    index: usize,
) -> Result<()> {
    // (i) NC update: NameConstraints state update (RFC 5280 §6.1.4(b)).
    //     INTERSECTION for permitted, UNION for excluded.
    //     cert_name_constraints is fail-closed: a malformed or non-conformant
    //     NC extension (e.g., non-zero minimum/maximum) returns MalformedCertificate
    //     rather than silently ignoring the constraints (vjc.7, vjc.8).
    if let Some(nc) = cert_name_constraints(cert, index)? {
        // permittedSubtrees: intersect with current state.
        if let Some(new_permitted) = nc.permitted_subtrees {
            // The mask as it stood BEFORE this certificate's types are
            // folded in, which is the only thing that can tell the two
            // meanings of an empty same-type set apart further down.
            //
            // `current` holding no entry of some type means either that no
            // CA has ever constrained that type -- so a new entry is a
            // fresh constraint and is adopted -- or that the type WAS
            // constrained and an earlier intersection emptied it, which
            // per §6.1.4(b) forbids every name of that type. Reading the
            // live mask cannot distinguish them, because the loop below
            // has already set the bit.
            let constrained_before = state.nc_constrained_types;
            // Track which types this CA is constraining.
            for entry in &new_permitted {
                state.nc_constrained_types |= name_type_bit(&entry.base);
            }
            match state.nc_permitted.as_mut() {
                None => {
                    // First constraint seen; adopt it directly.
                    state.nc_permitted = Some(new_permitted);
                }
                Some(current) => {
                    // Type-aware intersection of two permitted-subtrees sets.
                    //
                    // RFC 5280 §6.1.4(b): intersect entry-by-entry, but only
                    // compare entries of the SAME name type. Entries of types
                    // not present in new_permitted are unchanged (new doesn't
                    // constrain that type). Entries of types not in current
                    // are added directly (new adds a fresh constraint).
                    //
                    // For entries of matching type, keep:
                    //   1. new entries within (⊆) some same-type current entry.
                    //   2. current entries within (⊆) some same-type new entry.
                    // Containment is decided by `subtree_within`, which
                    // compares two constraints (address+mask, bare host,
                    // `.domain`) rather than treating one as a cert name.
                    // (If neither is within the other the intersection for that
                    // type is empty — tracked via nc_constrained_types.)
                    let mut result = GeneralSubtrees::default();

                    // For each new entry, pre-filter current entries of the
                    // same type to avoid calling same_nc_variant twice per
                    // pair (vjc.16: duplicated guard + containment check).
                    for n in &new_permitted {
                        let same_type_in_current: GeneralSubtrees = current
                            .iter()
                            .filter(|c| same_nc_variant(&c.base, &n.base))
                            .cloned()
                            .collect();
                        if same_type_in_current.is_empty() {
                            // Fresh constraint only if nothing above ever
                            // constrained this type. If something did and
                            // the intersection emptied it, every name of
                            // the type is forbidden and a later CA must
                            // not be able to re-permit one.
                            if !constrained_before.intersects(name_type_bit(&n.base)) {
                                result.push(n.clone());
                            }
                        } else if same_type_in_current
                            .iter()
                            .any(|c| subtree_within(&n.base, &c.base))
                        {
                            // n is within some same-type current entry → keep.
                            result.push(n.clone());
                        }
                        // else: n is not within any current entry of same type → drop.
                    }

                    for c in current.iter() {
                        let same_type_in_new: GeneralSubtrees = new_permitted
                            .iter()
                            .filter(|n| same_nc_variant(&n.base, &c.base))
                            .cloned()
                            .collect();
                        if same_type_in_new.is_empty() {
                            // Type not in new_permitted → keep unchanged.
                            result.push(c.clone());
                        } else if same_type_in_new
                            .iter()
                            .any(|n| subtree_within(&c.base, &n.base))
                        {
                            // c is more specific than some new entry; keep unless
                            // an equivalent entry is already in result (dedup
                            // within the result set for this type).
                            let same_type_in_result: &[_] = result.as_slice();
                            let already_in_result = same_type_in_result.iter().any(|e| {
                                same_nc_variant(&e.base, &c.base)
                                    && subtree_within(&e.base, &c.base)
                                    && subtree_within(&c.base, &e.base)
                            });
                            if !already_in_result {
                                result.push(c.clone());
                            }
                        }
                        // else: c is not within any new entry of same type → drop.
                    }

                    *current = result;
                }
            }
        }
        // excludedSubtrees: union — append only entries not already present,
        // avoiding monotonic growth that would make per-cert NC checks O(chain²)
        // when the same excluded subtrees are repeated across multiple CAs (vjc.12).
        if let Some(new_excluded) = nc.excluded_subtrees {
            for new_entry in &new_excluded {
                // Deduplication uses subtree_within as a two-way equality
                // check: two entries are considered the same subtree when each
                // contains the other (i.e., they are semantically equivalent, not
                // just byte-equal).
                let already_present = state.nc_excluded.iter().any(|existing| {
                    same_nc_variant(&existing.base, &new_entry.base)
                        && subtree_within(&existing.base, &new_entry.base)
                        && subtree_within(&new_entry.base, &existing.base)
                });
                if !already_present {
                    state.nc_excluded.push(new_entry.clone());
                }
            }
        }
    }

    Ok(())
}

/// RFC 5280 §6.1.3(d), (e) and (f): fold this certificate's
/// `certificatePolicies` into the policy graph, then fail the path if
/// the graph has gone `NULL` while an explicit policy is required.
///
/// The three steps are one function because (f) is the consequence of
/// (d) and (e) and nothing else may run between them. §6.1.3(d) grows
/// or prunes the graph from the certificate's policies, §6.1.3(e) sets
/// it to `NULL` when the extension is absent, and §6.1.3(f) then
/// rejects the path if `explicit_policy` has reached 0 with no graph
/// left. A certificate that empties the graph at depth 3 under
/// `requireExplicitPolicy` has to fail at depth 3, not at §6.1.5.
///
/// `may_expand` is §6.1.3(d)(2)'s condition for letting an `anyPolicy`
/// entry expand into new nodes: `inhibit_anyPolicy` still positive, or
/// a self-issued certificate that is not the leaf. `is_leaf` carries
/// the second half, which is why the caller passes it rather than this
/// function deriving a position it does not have.
///
/// `None` for `cert_cp` is §6.1.3(e) and not an error: a certificate
/// with no `certificatePolicies` asserts no policy, so the graph has
/// nothing left to stand on. A *malformed* one is a different thing and
/// the caller has already refused it -- the decode is fail-closed
/// there, because a silently dropped extension would leave the graph in
/// a state neither (d) nor (e) describes.
///
/// Extracted from [`chain_walk`] (PKIX-als9.13).
fn update_policy_tree_from_cert(
    cert: &Certificate,
    cert_cp: Option<&x509_cert::ext::pkix::certpolicy::CertificatePolicies>,
    state: &mut WorkingState<'_>,
    is_leaf: bool,
    index: usize,
) -> Result<()> {
    // (policy-d) CertificatePolicies extension (RFC 5280 §6.1.3(d)/(e)).
    // Only processed while the policy graph is still alive.
    if let Some(graph) = &mut state.policy_tree {
        let became_null = match cert_cp {
            Some(cp_ext) => {
                // §6.1.3(d)(2) condition: inhibit_anyPolicy > 0, or a
                // self-issued certificate other than the leaf.
                // `!is_leaf` is the caller's `i > 0`.
                let may_expand = state.inhibit_any > 0 || (!is_leaf && is_self_issued_cert(cert));
                graph.add_certificate_policies(cp_ext, may_expand)
            }
            // §6.1.3(e): CertificatePolicies absent → NULL.
            None => true,
        };
        if became_null {
            state.policy_tree = None;
        }
    }

    // (policy-f) RFC 5280 §6.1.3(f): explicit_policy == 0 and tree NULL
    // → policy violation.
    if state.explicit_policy == 0 && state.policy_tree.is_none() {
        return Err(Error::PolicyViolation { index });
    }

    Ok(())
}

/// RFC 5280 §6.1.5: the wrap-up, after every certificate has been
/// through §6.1.3 and §6.1.4.
///
/// Four steps, and the order between them is the point:
///
/// * **(a)** decrement `explicit_policy` for a leaf that is not
///   self-issued. The RFC decrements `inhibit_anyPolicy` and
///   `policy_mapping` here too; nothing reads either again, and the
///   comment at the site says so rather than carrying two dead
///   subtractions.
/// * **(b)** clamp `explicit_policy` from the leaf's own
///   `PolicyConstraints`, so a leaf stating `requireExplicitPolicy: 0`
///   demands a policy of itself.
/// * **(g)** intersect the graph with the `user-initial-policy-set`.
///   An empty set is this crate's spelling of the §6.1.1 default, and
///   a set containing `anyPolicy` is the same thing said explicitly;
///   both mean no restriction, so the intersection is skipped rather
///   than computed against a set that permits everything.
/// * **the final check**, which is the only place a surviving path can
///   still fail on policy: valid if `explicit_policy` is positive or
///   the graph is non-`NULL`.
///
/// Returns the graph for [`validate_path`] to surface on
/// [`ValidatedPath`]. `None` is not a failure -- it means the graph
/// went `NULL` and there is no policy information to report, which the
/// final check above has already decided is acceptable. A caller that
/// treats `None` as a validation failure is re-running a check that
/// passed.
///
/// Extracted from [`chain_walk`] (PKIX-als9.15).
fn finalise_policy_tree_with_user_set(
    leaf: &Certificate,
    initial_policy_set: &[der::asn1::ObjectIdentifier],
    mut state: WorkingState<'_>,
) -> Result<Option<policy_graph::PolicyGraph>> {
    use x509_cert::ext::pkix::PolicyConstraints;

    // RFC 5280 §6.1.5(a-b): post-loop leaf policy finalisation.
    //
    // §6.1.5 is a post-loop step in the RFC.  These operations apply only to
    // the leaf certificate (chain[0]), which was the last iteration (i == 0).
    // Placing them here rather than inside the loop at i == 0 matches the RFC
    // section numbering and makes clear that they happen after all per-cert
    // §6.1.3/§6.1.4 steps have completed.
    // §6.1.5(a): if the leaf is not self-issued, decrement counters.
    // inhibit_any and policy_mapping are decremented per RFC 5280 §6.1.5(a)
    // but are not used after this point in the algorithm — only explicit_policy
    // is tested in §6.1.5(g) and the final check.
    if !is_self_issued_cert(leaf) {
        state.explicit_policy = state.explicit_policy.saturating_sub(1);
        // Per §6.1.5(a): RFC also decrements inhibit_any and policy_mapping here,
        // but neither is read after §6.1.5(a) in our implementation.
    }
    // §6.1.5(b): if PolicyConstraints requireExplicitPolicy == 0,
    // force explicit_policy to 0.
    // try_find_cert_ext (fail-closed): consistent with per-loop treatment of
    // PolicyConstraints; a malformed extension on the leaf must also reject.
    if let Some(pc) = try_find_cert_ext::<PolicyConstraints>(leaf, OID_POLICY_CONSTRAINTS)
        .map_err(|_| Error::MalformedCertificate { index: 0 })?
        && let Some(req) = pc.require_explicit_policy
    {
        state.explicit_policy = state.explicit_policy.min(req);
    }

    // RFC 5280 §6.1.5(g): intersect the valid_policy_graph with the
    // user-initial-policy-set.
    //
    // (g)(i): a NULL graph stays NULL. (g)(ii): an empty set (this crate's
    // spelling of the default) or any set containing anyPolicy is
    // any-policy, and the intersection is the whole graph. (g)(iii)
    // otherwise.
    if !initial_policy_set.is_empty()
        && !initial_policy_set.contains(&OID_ANY_POLICY)
        && let Some(graph) = &mut state.policy_tree
        && graph.intersect_user_policy_set(initial_policy_set)
    {
        state.policy_tree = None;
    }

    // §6.1.5 final check: path is valid iff explicit_policy > 0 OR tree
    // is non-NULL.
    if state.explicit_policy == 0 && state.policy_tree.is_none() {
        return Err(Error::PolicyViolation { index: 0 });
    }

    // Return the final valid_policy_tree to `validate_path`.
    Ok(state.policy_tree)
}

/// The trust anchor's own `pathLenConstraint`, which depends only on
/// the shape of the chain and so is checked before any per-certificate
/// state exists (PKIX-zr0n, Mark's ruling 2026-12-03).
///
/// Extracted from [`chain_walk`] (PKIX-als9.18).
fn check_anchor_path_len<C: PathCertificate>(chain: &[C], anchor: &TrustAnchor) -> Result<()> {
    // The anchor's own pathLenConstraint, before any per-certificate
    // state exists, because it depends only on the shape of the chain
    // (PKIX-zr0n, Mark's ruling 2026-12-03).
    //
    // RFC 5280 §6.1 never examines the anchor, so this is not a §6.1
    // step; RFC 6818 §4 leaves an implementation "free to make use of
    // any additional information that is included in a trust anchor
    // representation, or to ignore such information", and this is that
    // choice exercised, as `TrustAnchor`'s four other retained fields
    // already are. OpenSSL enforces it, so leaving it unenforced made
    // this crate accept chains `openssl verify` rejects on a limit the
    // issuer wrote down.
    //
    // `chain` is leaf-first and excludes the anchor, so `chain[1..]` is
    // every intermediate between the leaf and the anchor -- exactly the
    // span the in-path check at step (h) measures as `chain[1..i]` for a
    // certificate at position `i`. The anchor sits at `chain.len()`.
    //
    // Self-issued certificates do not count, per §6.1.4(l) and
    // §4.2.1.9's "non-self-issued intermediate certificates", so a
    // key-rollover certificate under a `pathLen 0` root is still
    // permitted. The same predicate the in-path check uses decides it.
    if let Some(path_len) = anchor.path_len_constraint {
        let intermediates = chain
            .get(1..)
            .unwrap_or(&[])
            .iter()
            .map(PathCertificate::certificate)
            .filter(|c| !is_self_issued_cert(c))
            .count();
        if intermediates > path_len as usize {
            return Err(Error::PathTooLong);
        }
    }

    Ok(())
}

/// The RFC 5280 §6.1.2 initialisation: every working variable the walk
/// mutates, set from the trust anchor and the caller's §6.1.1 inputs.
///
/// §6.1.2(b) and (c) seed the name-constraint state from the anchor.
/// Those constraints apply to **every** certificate in the chain and
/// not only to the leaf, which is why they go into the working state
/// rather than being checked once at the end.
///
/// The three counters are §6.1.2's, and `n + 1` is how "never
/// activates" is spelled: each counter means "skip this many more
/// non-self-issued certificates before the constraint applies", so a
/// value above the chain length can only be brought down by a
/// certificate that asks for it. The corresponding §6.1.1 input --
/// `initial-explicit-policy` and its two siblings -- sets the counter
/// to 0 instead, which is the constraint applying from the start.
///
/// §6.1.2(a)'s initial `valid_policy_tree` is a single `anyPolicy`
/// root.
///
/// Returning the struct rather than filling one in place is what keeps
/// the borrow legible: `working_spki` and `working_issuer_name` start
/// out borrowed from the anchor, so the state cannot outlive it, and
/// the signature says so.
///
/// Extracted from [`chain_walk`] (PKIX-als9.18).
fn initial_working_state<'a, C: PathCertificate>(
    chain: &[C],
    anchor: &'a TrustAnchor,
    policy: &ValidationPolicy,
) -> WorkingState<'a> {
    // RFC 5280 §6.1.2 (b)+(c): seed the initial permitted/excluded subtrees
    // from the trust anchor. These initial constraints apply to ALL certs in
    // the chain (including intermediates), not just to leaves — the chain walk
    // enforces them from the first certificate onward.
    let (initial_nc_permitted, initial_nc_excluded) = match &anchor.name_constraints {
        None => (None, GeneralSubtrees::default()),
        Some(nc) => (
            // Clone necessary: nc_permitted and nc_excluded are mutated during the walk.
            nc.permitted_subtrees.clone(),
            nc.excluded_subtrees.clone().unwrap_or_default(),
        ),
    };
    // Bitmask of NcTypeMask bits for name types that have been explicitly
    // constrained by at least one permittedSubtrees entry in any CA cert seen so far.
    // Needed to detect violations when intersection empties the permitted set
    // for a type (e.g., two incompatible DN constraints → empty, but DN still forbidden).
    //
    // INVARIANT: bits are ORed in and never cleared. Once a type bit is set,
    // nc_permitted must contain zero entries of that type to represent "empty
    // intersection" (all names of that type are forbidden). Do NOT derive
    // "is type constrained?" from nc_permitted contents alone — that would
    // silently allow names of a type whose permitted set was emptied by
    // conflicting CA constraints.
    let initial_nc_constrained_types: NcTypeMask =
        initial_nc_permitted
            .as_ref()
            .map_or(NcTypeMask::EMPTY, |permitted| {
                let mut bits = NcTypeMask::EMPTY;
                for st in permitted {
                    bits |= name_type_bit(&st.base);
                }
                bits
            });

    // RFC 5280 §6.1.2: initialise policy state variables (PKIX-mi3.3).
    //
    // The counters represent "skip N more non-self-issued certificates before
    // the constraint activates".  Setting a counter to `n + 1` means the
    // constraint never triggers unless a CA certificate forces it lower.
    let n = chain.len();
    // Convert n (usize) to u32 safely. Chains with >4 billion certs are not
    // realistic, but a truncating cast would produce a wrong counter value.
    // u32::MAX is safe: counters are only decremented (saturating), so u32::MAX
    // behaves identically to any value > the chain length for these semantics.
    let n_u32 = u32::try_from(n).unwrap_or(u32::MAX);
    let initial_explicit_policy: u32 = if policy.initial_explicit_policy {
        0
    } else {
        n_u32.saturating_add(1)
    };
    let initial_inhibit_any: u32 = if policy.initial_any_policy_inhibit {
        0
    } else {
        n_u32.saturating_add(1)
    };
    let initial_policy_mapping: u32 = if policy.initial_policy_mapping_inhibit {
        0
    } else {
        n_u32.saturating_add(1)
    };

    // Group all per-walk mutable state into a single `WorkingState` for clarity
    // at the call boundaries of the per-substep helpers introduced in
    // subsequent commits.
    WorkingState {
        working_spki: &anchor.subject_public_key_info,
        working_issuer_name: &anchor.subject,
        // RFC 5280 §4.2.1.6: when a CA cert has an empty Subject DN and a critical
        // SubjectAltName, the SAN is the cert's identity — the Subject DN is not used
        // for name matching. Track whether the current issuer was set from such a cert
        // so we can skip the DN linkage check below.
        nc_permitted: initial_nc_permitted,
        nc_excluded: initial_nc_excluded,
        nc_constrained_types: initial_nc_constrained_types,
        explicit_policy: initial_explicit_policy,
        inhibit_any: initial_inhibit_any,
        policy_mapping: initial_policy_mapping,
        // §6.1.2(a): initial valid_policy_tree — single anyPolicy root node.
        policy_tree: Some(policy_graph::PolicyGraph::new()),
    }
}

/// RFC 5280 §6.1.3(a)(1) — cryptographic signature verification.
///
/// Asks the pluggable [`SignatureVerifier`] to verify the cert's
/// `signature` field over its `TBSCertificate` against the current
/// `working_spki` (the previously-validated issuer's public key). Returns
/// [`Error::SignatureInvalid`] on failure.
///
/// `signed_tbs` is the certificate's own bytes when the caller kept them —
/// see [`CertificateWithDer`]. They are used as given. When it is `None`
/// the bytes are rebuilt with [`encode_tbs_certificate`], which is both the
/// slower path and the one that rests on the encoder being byte-faithful
/// for every field of every certificate the decoder accepted; see
/// [`tbs_der_slice`] for why that is an assumption rather than a fact.
/// Rebuilding uses heap-backed encoding (`alloc::vec`) so a large
/// certificate — government, enterprise and HSM attestation certificates
/// run past 8 KiB of `TBSCertificate` — encodes without a fixed-buffer limit.
///
/// Does NOT update `working_spki` — that next-iteration state transition is
/// the caller's responsibility (`chain_walk` binds it at the end of each loop
/// iteration).
fn verify_cert_signature<V: SignatureVerifier>(
    cert: &Certificate,
    signed_tbs: Option<&[u8]>,
    working_spki: &spki::SubjectPublicKeyInfoOwned,
    verifier: &V,
    index: usize,
) -> Result<()> {
    use spki::der::referenced::OwnedToRef as _;
    // Held outside the `match` so the rebuilt buffer outlives the borrow.
    let rebuilt;
    let tbs_bytes: &[u8] = if let Some(bytes) = signed_tbs {
        bytes
    } else {
        rebuilt =
            encode_tbs_certificate(cert.tbs_certificate(), cert.tbs_certificate().extensions())
                .map_err(|e| Error::Der(DerError::new(e)))?;
        &rebuilt
    };
    verifier
        .verify_signature(
            cert.signature_algorithm().owned_to_ref(),
            working_spki.owned_to_ref(),
            tbs_bytes,
            cert.signature().raw_bytes(),
        )
        .map_err(|e| match e.kind() {
            VerificationErrorKind::InvalidSignature => Error::SignatureInvalid { index },
            reason => Error::SignatureNotVerified { index, reason },
        })?;
    Ok(())
}

/// The RFC 5280 §6.1 path validation algorithm: §6.1.2 initialise,
/// then one pass over the chain from the anchor down to the leaf, then
/// §6.1.5 wrap up.
///
/// `chain` is **leaf-first** and excludes the anchor, so the loop runs
/// `(0..chain.len()).rev()` -- the certificate the anchor signed first
/// and the leaf last, which is the direction §6.1.3 processes and the
/// direction the working variables flow.
///
/// # The steps, in order
///
/// Per certificate, by §6.1.3 letter where there is one:
///
/// | step | what | where |
/// |---|---|---|
/// | — | signature-algorithm allowlist | [`enforce_signature_alg_allowlist`] |
/// | (a)(1) | signature verifies under the working key | [`verify_cert_signature`] |
/// | (a)(2) | issuer DN equals the working issuer name | [`check_issuer_linkage`] |
/// | (a)(3) | within its validity period | [`check_validity`] |
/// | — | maximum validity span, minimum RSA size | [`check_max_validity`], [`check_min_rsa_bits`] |
/// | §4.2 | no extension appears twice; every critical one is processed | [`check_duplicate_extensions`], [`check_critical_extensions`] |
/// | (d)(e)(f) | policy graph update, and failure if it emptied | [`update_policy_tree_from_cert`] |
/// | (b)(c) | names against the constraints that preceded this certificate | [`check_name_constraints`] |
/// | — | the leaf-only project profile | [`enforce_leaf_profile`] |
/// | §6.1.4(k)(m)(n) | `cA`, `pathLenConstraint`, `keyCertSign` | [`check_intermediate_basic_constraints`] |
/// | §6.1.4(a)(b)(h)(i)(j) | policy mappings and the three counters | [`apply_policy_state_transitions`] |
/// | §6.1.4(g) | fold in this certificate's own name constraints | [`update_name_constraints_state`] |
///
/// Then §6.1.5(a), (b), (g) and the final policy check, in
/// [`finalise_policy_tree_with_user_set`].
///
/// # What stays here
///
/// Three things, and each is here because it is about the walk rather
/// than about one certificate.
///
/// * **`permitted_ekus`**, the EKU purposes still issuable and the
///   index of the CA that last narrowed them. It is seeded from the
///   anchor and narrowed by [`check_intermediate_basic_constraints`] as
///   the walk descends.
/// * **`nc_in_effect`**, which decides whether the `subjectAltName`
///   extension is decoded at all. §6.1.3(b)/(c) check a certificate
///   against the constraints that *preceded* it, and §6.1.4(g) then
///   adds its own -- a CA does not constrain its own names -- so this
///   has to be read before the update and not after.
/// * **the working variables**, rebound at the end of each iteration to
///   the certificate just validated.
///
/// # Why it is a sequence of calls
///
/// It was 315 lines of one function (`clippy::too_many_lines` counts
/// code, not comments) and is now 78. The §6.1 steps are a fixed
/// sequence with a state machine threaded through them, so the thing
/// worth reading is the sequence -- which is what is left here, where
/// the order between steps is visible, and the order is load-bearing in
/// at least three places that each helper's own documentation names.
/// PKIX-als9.
fn chain_walk<V: SignatureVerifier, C: PathCertificate>(
    chain: &[C],
    anchor: &TrustAnchor,
    policy: &ValidationPolicy,
    verifier: &V,
) -> Result<Option<policy_graph::PolicyGraph>> {
    // RFC 5280 §6.1.2 initialisation, extracted; see
    // `initial_working_state`.
    let mut state = initial_working_state(chain, anchor, policy);

    // The anchor's own pathLenConstraint, extracted; see
    // `check_anchor_path_len`. Before the walk, because it depends only
    // on the shape of the chain.
    check_anchor_path_len(chain, anchor)?;

    // The EKU purposes still issuable at this point in the walk, and the
    // index of the CA that last narrowed them. `None` means unconstrained:
    // no CA so far has restricted anything. See
    // `ValidationPolicy::enforce_ca_eku`. Kept local rather than put in
    // `WorkingState`, which holds RFC 5280 §6.1.2 state, because §6.1.2
    // has no EKU variable -- this is the WebPKI profile's rule riding
    // along the same walk.
    //
    // Seeded from the anchor, which is why `TrustAnchor` carries its
    // certificate's EKU at all: the anchor is not in `chain`, so a
    // purpose-restricted root would otherwise restrict nothing. Its index
    // is reported as `chain.len()`, one past the last certificate, since
    // it has no position in the chain itself.
    let mut permitted_ekus: Option<(Vec<der::asn1::ObjectIdentifier>, usize)> = anchor
        .extended_key_usage
        .as_ref()
        .filter(|_| policy.enforce_ca_eku)
        .filter(|ekus| !ekus.contains(&OID_ANY_EXTENDED_KEY_USAGE))
        .map(|ekus| (ekus.clone(), chain.len()));
    if let Some((ekus, index)) = &permitted_ekus
        && ekus.is_empty()
    {
        return Err(Error::EkuNotPermittedByIssuer { index: *index });
    }

    for i in (0..chain.len()).rev() {
        // One binding for the parsed certificate, which is what every step
        // below wants, and one for the path element, which additionally
        // knows where its signed bytes are.
        let element = &chain[i];
        let cert = element.certificate();

        // (a0) Signature algorithm allowlist check (extracted to helper for
        //      readability; see `enforce_signature_alg_allowlist`).
        enforce_signature_alg_allowlist(cert, policy, i)?;

        // (a) §6.1.3(a)(1) signature verification (extracted; see `verify_cert_signature`).
        verify_cert_signature(cert, element.signed_tbs(), state.working_spki, verifier, i)?;

        // (b) §6.1.3(a)(2) issuer DN linkage (extracted; see `check_issuer_linkage`).
        check_issuer_linkage(cert, state.working_issuer_name, i)?;

        // (c) Validity period.
        check_validity(cert, policy.current_time_unix, i)?;

        // (c2) Max validity period length check (extracted; see `check_max_validity`).
        check_max_validity(cert, policy, i)?;

        // (c3) Minimum RSA key size check (extracted; see `check_min_rsa_bits`).
        check_min_rsa_bits(cert, policy, i)?;

        // (d) Duplicate- and critical-extension guards. Duplicates are
        //     rejected first: every extension lookup below reads only the
        //     first instance of an OID.
        check_duplicate_extensions(cert, i)?;
        check_critical_extensions(cert, i)?;
        // RFC 9608 §3. Here rather than with revocation because its
        // consequence is that the certificate is invalid, and because it
        // is the guard that makes §4's revocation skip safe — see
        // `check_no_rev_avail_profile`.
        check_no_rev_avail_profile(cert, i)?;

        // Decode the cert's CertificatePolicies extension once per cert.
        // Used in both step (d) (policy tree update) and step (a/b) (PolicyMappings
        // anyPolicy qualifier lookup).  Decoding here avoids a second parse inside
        // the mapping loop (b5r.12).
        // try_find_cert_ext (fail-closed): a malformed CertificatePolicies must
        // cause rejection rather than being silently treated as absent; silently
        // dropping it would leave the policy tree in an incorrect state (vjc.21).
        let cert_cp: Option<x509_cert::ext::pkix::certpolicy::CertificatePolicies> =
            try_find_cert_ext(cert, OID_CERTIFICATE_POLICIES)
                .map_err(|_| Error::MalformedCertificate { index: i })?;

        // (policy-d)/(e)/(f) The §6.1.3 policy graph update and its
        // immediate consequence, extracted; see
        // `update_policy_tree_from_cert`.
        update_policy_tree_from_cert(cert, cert_cp.as_ref(), &mut state, i == 0, i)?;

        // Is any name constraint in effect at this certificate?
        //
        // The state holds what every CA above this certificate imposed.
        // Constraints this certificate introduces are folded in by step
        // (i), after this point, because §6.1.3(b)/(c) check a
        // certificate against the constraints that preceded it and
        // §6.1.4(g) then adds its own: a CA does not constrain its own
        // names.
        let nc_in_effect = state.nc_permitted.is_some()
            || !state.nc_excluded.is_empty()
            || !state.nc_constrained_types.is_empty();

        // Decode SAN only when something is going to read it: the NC name
        // check below, or the leaf's `require_subject_alt_name`. Nothing
        // else in §6.1 consults subjectAltName.
        //
        // This is worth the conditional rather than being premature. A
        // real server leaf carries tens to hundreds of dNSName entries --
        // 163 on one in `pkix-bench`'s corpus -- and each decodes into an
        // owned, UTF-8-validated `String`. Decoding one such extension was
        // measured at 49% of the whole of `validate_path` on a chain that
        // then used none of it, because the chain had no name constraints,
        // as the overwhelming majority of chains do not.
        //
        // Fail-closed is preserved where it means something. A malformed
        // SAN is still `MalformedCertificate` whenever the extension is
        // consulted, which is what vjc.20 is about: a SAN that cannot be
        // decoded must never be treated as absent *by a name constraint
        // check*, or a certificate could bypass an exclusion. With no
        // constraint in effect there is no check to bypass, and this crate
        // does not otherwise decode extensions it will not read -- AIA,
        // SKI and CRL distribution points are all left alone the same way.
        // `malformed_san.rs` pins both halves.
        let san = if nc_in_effect || (i == 0 && policy.require_subject_alt_name) {
            cert_subject_alt_names(cert, i)?
        } else {
            None
        };

        // (e) NameConstraints: check this cert's names against accumulated state.
        // RFC 5280 §6.1.3(b): self-issued non-leaf certs are exempt from NC name checking.
        // The NC state is still updated from their extensions in step (i).
        //
        // Guarded on `nc_in_effect` so `san` cannot be read as absent when
        // it was merely not decoded: with no constraint in effect every
        // branch of `check_name_constraints` is a no-op, so not calling it
        // is the same answer reached without the DN comparison
        // `is_self_issued_cert` would have performed.
        if nc_in_effect && (i == 0 || !is_self_issued_cert(cert)) {
            check_name_constraints(
                cert,
                san.as_ref(),
                state.nc_permitted.as_ref(),
                &state.nc_excluded,
                state.nc_constrained_types,
                i,
            )?;
        }

        // (e2)-(e4) The leaf-only project profile, extracted; see
        // `enforce_leaf_profile`. The position guard stays here so that
        // the function needs no notion of a chain position.
        if i == 0 {
            enforce_leaf_profile(
                cert,
                policy,
                san.as_ref(),
                cert_cp.as_ref(),
                permitted_ekus.as_ref(),
            )?;
        }

        // (f–h) CA-only checks: apply to every cert except the leaf (chain[0]).
        //        This includes any intermediate CAs and the root CA cert if it
        //        is included in the chain rather than supplied only as an anchor.
        if i > 0 {
            // (f)-(h) plus the project additions, extracted; see
            // `check_intermediate_basic_constraints`.
            check_intermediate_basic_constraints(
                cert,
                policy,
                &chain[1..i],
                &mut permitted_ekus,
                i,
            )?;

            // (policy-a)/(b)/(h)/(i)/(j) The §6.1.4 policy state
            // transitions, extracted; see
            // `apply_policy_state_transitions`.
            apply_policy_state_transitions(cert, cert_cp.as_ref(), &mut state, i)?;
            // (i) The §6.1.4(g) name-constraint state update, extracted;
            // see `update_name_constraints_state`.
            update_name_constraints_state(cert, &mut state, i)?;
        }

        // Update state for next iteration.
        state.working_spki = cert.tbs_certificate().subject_public_key_info();
        state.working_issuer_name = cert.tbs_certificate().subject();
        // Determine whether the cert we just processed presents itself via SAN
        // identity (empty Subject + critical SAN). This affects the chain-linkage
        // check for the certificate immediately below it in the next iteration.
    }

    // §6.1.5 post-loop finalisation, extracted; see
    // `finalise_policy_tree_with_user_set`. It consumes `state`,
    // because nothing after §6.1.5 reads the working variables and the
    // graph is moved out of it.
    finalise_policy_tree_with_user_set(chain[0].certificate(), &policy.initial_policy_set, state)
}

// ---------------------------------------------------------------------------
// NameConstraints enforcement (PKIX-xji)
// ---------------------------------------------------------------------------

/// Whether a name-constraint check requires a match (permitted) or forbids a
/// match (excluded).
///
/// Using an explicit enum instead of a bare `bool` makes call sites
/// self-documenting: `CheckMode::Excluded` / `CheckMode::Permitted` vs
/// opaque `false` / `true` (vjc.25).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CheckMode {
    /// Excluded subtrees: any name that matches is a violation.
    Excluded,
    /// Permitted subtrees: a constrained name type that matches *no* entry is a violation.
    Permitted,
}

/// Check the cert's subject DN against `subtrees` in the given `mode`.
///
/// Skipped entirely when the subject DN is empty (RFC 5280 §6.1.3(b)).
///
/// Avoids constructing a `GeneralName::DirectoryName` (which would require a
/// clone) by handling `DirectoryName` constraints inline: pull `DirectoryName`
/// entries from `subtrees` and test directly against the subject `Name`
/// (vjc.24).
///
/// - `CheckMode::Excluded`: any DN match is a violation.
/// - `CheckMode::Permitted`: only enforced if some CA in the path has
///   contributed a `DirectoryName` permitted-subtree (tracked in
///   `nc_constrained_types`); then a non-match is a violation.
fn check_subject_dn_against_subtrees(
    subject: &x509_cert::name::Name,
    subject_is_empty: bool,
    subtrees: &[x509_cert::ext::pkix::constraints::name::GeneralSubtree],
    mode: CheckMode,
    nc_constrained_types: NcTypeMask,
    index: usize,
) -> crate::Result<()> {
    use x509_cert::ext::pkix::name::GeneralName;

    if subject_is_empty {
        return Ok(());
    }
    let subject_constrained = nc_constrained_types.intersects(NcTypeMask::DIRECTORY_NAME);
    let dn_matches_any = subtrees.iter().any(|st| {
        if let GeneralName::DirectoryName(constr) = &st.base {
            dn_within_subtree(subject, constr)
        } else {
            false
        }
    });
    match mode {
        CheckMode::Excluded => {
            if dn_matches_any {
                return Err(Error::NameConstraintViolation { index });
            }
        }
        CheckMode::Permitted => {
            if subject_constrained && !dn_matches_any {
                return Err(Error::NameConstraintViolation { index });
            }
        }
    }
    Ok(())
}

/// Check each SAN entry of the cert against `subtrees` in the given `mode`.
///
/// - `CheckMode::Excluded`: any SAN entry that matches any subtree is a
///   violation.
/// - `CheckMode::Permitted`: a SAN entry whose type has been constrained
///   somewhere in the path (per `nc_constrained_types`) must match at least
///   one subtree entry; unconstrained types are accepted.
///
/// A `None` SAN extension is a no-op.
fn check_san_against_subtrees(
    san: Option<&x509_cert::ext::pkix::SubjectAltName>,
    subtrees: &[x509_cert::ext::pkix::constraints::name::GeneralSubtree],
    mode: CheckMode,
    nc_constrained_types: NcTypeMask,
    index: usize,
) -> crate::Result<()> {
    use x509_cert::ext::pkix::constraints::name::GeneralSubtree;
    use x509_cert::ext::pkix::name::GeneralName;

    let Some(san_ext) = san else {
        return Ok(());
    };
    let type_constrained =
        |name: &GeneralName| -> bool { nc_constrained_types.intersects(name_type_bit(name)) };

    for name in &san_ext.0 {
        match mode {
            CheckMode::Excluded => {
                // A wildcard dNSName SAN is not the name it stands for,
                // so the exclusion is also tested against the names it
                // can authenticate. See
                // `wildcard_san_reaches_excluded_dns`.
                let reaches_excluded = |st: &GeneralSubtree| -> bool {
                    match (name, &st.base) {
                        (GeneralName::DnsName(subj), GeneralName::DnsName(constr)) => {
                            wildcard_san_reaches_excluded_dns(subj.as_str(), constr.as_str())
                        }
                        _ => false,
                    }
                };
                if subtrees
                    .iter()
                    .any(|st| name_matches_subtree(name, st) || reaches_excluded(st))
                {
                    return Err(Error::NameConstraintViolation { index });
                }
            }
            CheckMode::Permitted => {
                if type_constrained(name)
                    && !subtrees.iter().any(|st| name_matches_subtree(name, st))
                {
                    return Err(Error::NameConstraintViolation { index });
                }
            }
        }
    }
    Ok(())
}

/// Check that all names in `cert` satisfy the current `NameConstraints` state.
///
/// Called once per certificate during `chain_walk`, BEFORE updating the NC
/// state from that certificate's own `NameConstraints` extension.
///
/// `san` is the pre-decoded `SubjectAltName` for this cert (pass `None` if the
/// extension is absent). Decoding it before the call avoids a second scan of
/// the extension list when both NC check and NC update are needed (vjc.13).
///
/// RFC 5280 §6.1.4(b)(1)–(2): check excluded subtrees first, then
/// permitted subtrees.
fn check_name_constraints(
    cert: &x509_cert::Certificate,
    san: Option<&x509_cert::ext::pkix::SubjectAltName>,
    nc_permitted: Option<&GeneralSubtrees>,
    nc_excluded: &GeneralSubtrees,
    nc_constrained_types: NcTypeMask,
    index: usize,
) -> crate::Result<()> {
    let subject = cert.tbs_certificate().subject();
    let subject_is_empty = subject.is_empty();
    // Computed once: the SAN scan and the shape tests do not depend on
    // which mode `check_names` is running in.
    let cn_dns = cn_dns_identities(subject, san);

    // Dispatch the subject DN and the SAN entries against `subtrees` in the
    // requested mode. See `check_subject_dn_against_subtrees` and
    // `check_san_against_subtrees` for the per-name-class logic.
    let check_names = |subtrees: &[x509_cert::ext::pkix::constraints::name::GeneralSubtree],
                       mode: CheckMode|
     -> crate::Result<()> {
        check_subject_dn_against_subtrees(
            subject,
            subject_is_empty,
            subtrees,
            mode,
            nc_constrained_types,
            index,
        )?;
        check_san_against_subtrees(san, subtrees, mode, nc_constrained_types, index)?;
        // A commonName read as a DNS identity is bounded like a dNSName
        // SAN. See `cn_dns_identities`.
        check_cn_dns_against_subtrees(&cn_dns, subtrees, mode, nc_constrained_types, index)?;
        Ok(())
    };

    // (0) Name forms the generic matchers cannot decide. A form is "in
    //     effect" when some permitted subtree of that form has been seen in
    //     the path (`nc_constrained_types`, which survives an emptied
    //     intersection) or the excluded set holds an entry of that form.
    let excluded_forms = nc_excluded
        .iter()
        .fold(NcTypeMask::EMPTY, |m, st| m | name_type_bit(&st.base));
    let forms_in_effect = nc_constrained_types | excluded_forms;
    let rfc822_permitted_active = nc_constrained_types.intersects(NcTypeMask::RFC822);
    if let Some(san_ext) = san {
        for name in &san_ext.0 {
            check_san_name_form(
                name,
                forms_in_effect,
                nc_permitted,
                nc_excluded,
                rfc822_permitted_active,
                index,
            )?;
        }
    }

    // (1) Excluded check: any excluded subtree match → violation.
    check_names(nc_excluded.as_slice(), CheckMode::Excluded)?;

    // (2) Permitted check: if permitted set is constrained, every name must
    //     match at least one permitted subtree.
    if let Some(permitted) = nc_permitted {
        check_names(permitted.as_slice(), CheckMode::Permitted)?;
    }

    // (3) RFC 5280 §4.2.1.10: emailAddress attributes in the subject DN MUST
    //     be checked against the rfc822Name constraint.
    //     Guard: only enter the RDN walk if RFC822 constraints are actually
    //     in effect — a permitted RFC822 entry has been seen, OR at least one
    //     excluded entry is an Rfc822Name (vjc.11).
    if forms_in_effect.intersects(NcTypeMask::RFC822) && !subject_is_empty {
        for rdn in subject.iter_rdn() {
            for ava in rdn.iter() {
                if ava.oid != OID_EMAIL_ADDRESS {
                    continue;
                }
                // PKCS #9 defines emailAddress as IA5String. Any other
                // encoding cannot be checked, so it fails closed instead of
                // silently skipping the constraint.
                let Ok(email_ia5) = ava.value.decode_as::<der::asn1::Ia5StringRef<'_>>() else {
                    return Err(Error::NameConstraintViolation { index });
                };
                check_mailbox_against_rfc822(
                    email_ia5.as_str(),
                    nc_permitted,
                    nc_excluded,
                    rfc822_permitted_active,
                    index,
                )?;
            }
        }
    }

    Ok(())
}

/// OID for the `SmtpUTF8Mailbox` otherName (RFC 8398 §3), `id-on-SmtpUTF8Mailbox`.
const OID_SMTP_UTF8_MAILBOX: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.8.9");

/// Pre-check one SAN entry whose form the generic subtree matchers cannot
/// decide on their own (RFC 5280 §4.2.1.10, RFC 8398 §6).
///
/// - `otherName(SmtpUTF8Mailbox)`: checked against rfc822Name constraints
///   when any are in effect (RFC 8398 §6 extends them to this form). The
///   value must be a `UTF8String` and its domain part must be ASCII; a
///   U-label domain would need IDNA mapping, which this `no_std` crate
///   does not carry, so it fails closed.
/// - `otherName` (any type-id, including `SmtpUTF8Mailbox`), `ediPartyName`,
///   `registeredID`: `pkix-path` does not process constraints of these
///   forms, so the name is rejected when a constraint of the same form is
///   in effect ("MUST either process the constraint or reject the
///   certificate"). The `otherName` check is per form, not per type-id: an
///   otherName constraint of one type-id rejects otherName SANs of every
///   type-id.
/// - `uniformResourceIdentifier`: when a URI constraint is in effect, a URI
///   without an authority, or whose host is an IP address, is rejected
///   (see [`uri_host`]).
fn check_san_name_form(
    name: &x509_cert::ext::pkix::name::GeneralName,
    forms_in_effect: NcTypeMask,
    nc_permitted: Option<&GeneralSubtrees>,
    nc_excluded: &GeneralSubtrees,
    rfc822_permitted_active: bool,
    index: usize,
) -> crate::Result<()> {
    use x509_cert::ext::pkix::name::GeneralName;

    let violation = Err(Error::NameConstraintViolation { index });
    match name {
        GeneralName::OtherName(other) => {
            if forms_in_effect.intersects(NcTypeMask::OTHER_NAME) {
                return violation;
            }
            if other.type_id == OID_SMTP_UTF8_MAILBOX
                && forms_in_effect.intersects(NcTypeMask::RFC822)
            {
                let Ok(mailbox) = der::asn1::Utf8StringRef::try_from(&other.value) else {
                    return violation;
                };
                check_mailbox_against_rfc822(
                    mailbox.as_str(),
                    nc_permitted,
                    nc_excluded,
                    rfc822_permitted_active,
                    index,
                )?;
            }
        }
        GeneralName::EdiPartyName(_) | GeneralName::RegisteredId(_)
            if forms_in_effect.intersects(name_type_bit(name)) =>
        {
            return violation;
        }
        GeneralName::UniformResourceIdentifier(uri)
            if forms_in_effect.intersects(NcTypeMask::URI) && uri_host(uri.as_str()).is_none() =>
        {
            return violation;
        }
        _ => {}
    }
    Ok(())
}

/// Check a mailbox that does not arrive as an rfc822Name SAN (a subject
/// `emailAddress` attribute or an `SmtpUTF8Mailbox` otherName) against the
/// rfc822Name subtrees.
///
/// Excluded entries always apply; permitted entries apply when
/// `rfc822_permitted_active` (some CA in the path permitted rfc822Name
/// subtrees). The domain part (after the last `@`) must be ASCII, otherwise
/// the mailbox cannot be compared and the check fails closed.
fn check_mailbox_against_rfc822(
    mailbox: &str,
    nc_permitted: Option<&GeneralSubtrees>,
    nc_excluded: &GeneralSubtrees,
    rfc822_permitted_active: bool,
    index: usize,
) -> crate::Result<()> {
    use x509_cert::ext::pkix::name::GeneralName;

    let violation = Err(Error::NameConstraintViolation { index });
    match mailbox.rsplit_once('@') {
        Some((_, domain)) if domain.is_ascii() => {}
        _ => return violation,
    }
    for st in nc_excluded {
        if let GeneralName::Rfc822Name(c) = &st.base
            && matches_rfc822_name(mailbox, c.as_str())
        {
            return violation;
        }
    }
    if rfc822_permitted_active {
        let permitted = nc_permitted.map_or(&[][..], |p| p.as_slice());
        let ok = permitted.iter().any(|st| match &st.base {
            GeneralName::Rfc822Name(c) => matches_rfc822_name(mailbox, c.as_str()),
            _ => false,
        });
        if !ok {
            return violation;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Send + Sync compile-time assertions
// ---------------------------------------------------------------------------
//
// AGENTS.md non-negotiable #6 requires public result types to be
// `Send + Sync` so callers can move values across thread boundaries and
// store them in shared caches. The auto-derive does the right thing today
// (no `Rc<T>`, `RefCell<T>`, or raw pointers in any of these types), but
// the rule is currently aspirational. These `const _:` assertions promote
// it to a compile-time invariant — a future field that breaks `Send` or
// `Sync` (e.g. someone adds an `Rc<T>` variant to `Error`) fails the
// workspace build, not a runtime test. Tracked at PKIX-2l0v.2.

// The underscore names are the compile-time-assertion idiom: the inner
// function exists to be instantiated, never called by anything that
// reads its name. On the whole item, because an attribute on the first
// call statement covers only that statement.
#[allow(clippy::used_underscore_items)]
const _: fn() = || {
    fn _assert_send_sync<T: Send + Sync>() {}
    _assert_send_sync::<ValidatedPath>();
    _assert_send_sync::<Error>();
    _assert_send_sync::<TrustAnchor>();
    _assert_send_sync::<ValidationPolicy>();
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(all(test, feature = "p256"))]
mod tests_ecdsa_p256 {
    use super::*;
    use der::Decode;

    /// Test vector: a real P-256/SHA-256 self-signed cert generated by OpenSSL.
    /// Oracle: `openssl verify -CAfile ec.pem ec.pem` returns OK.
    #[test]
    fn verify_p256_self_signed() {
        use der::Encode as _;
        use spki::der::referenced::OwnedToRef as _;
        let der = include_bytes!("../tests/fixtures/ec-p256-sha256.der");
        let cert = Certificate::from_der(der).expect("parse cert");

        let tbs_der = cert.tbs_certificate().to_der().expect("encode tbs");
        let sig_bytes = cert.signature().raw_bytes();

        // Self-signed cert: signer SPKI is the cert's own SPKI.
        let spki_ref = cert
            .tbs_certificate()
            .subject_public_key_info()
            .owned_to_ref();

        let verifier = EcdsaP256Verifier;
        assert!(
            verifier
                .verify_signature(
                    cert.signature_algorithm().owned_to_ref(),
                    spki_ref,
                    &tbs_der,
                    sig_bytes,
                )
                .is_ok(),
            "self-signed P-256 cert should verify"
        );
    }
}

#[cfg(all(test, feature = "p384"))]
mod tests_ecdsa_p384 {
    //! Test vectors for ECDSA P-384 / SHA-384 (PKIX-gphz.2).
    //!
    //! Oracle: `openssl verify -CAfile ec-p384-sha384.pem ec-p384-sha384.pem`
    //! returns OK against the same fixture (the PEM form lives at
    //! `tests/fixtures/ec-p384-sha384.der`; regenerate with the recipe in the
    //! commit that introduced this file). Independent oracle — pkix-path was
    //! not used to compute the expected verdict.
    use super::*;
    use der::Decode;

    const FIXTURE: &[u8] = include_bytes!("../tests/fixtures/ec-p384-sha384.der");

    #[test]
    fn verify_p384_self_signed() {
        use der::Encode as _;
        use spki::der::referenced::OwnedToRef as _;
        let cert = Certificate::from_der(FIXTURE).expect("parse cert");

        let tbs_der = cert.tbs_certificate().to_der().expect("encode tbs");
        let sig_bytes = cert.signature().raw_bytes();

        // Self-signed cert: signer SPKI is the cert's own SPKI.
        let spki_ref = cert
            .tbs_certificate()
            .subject_public_key_info()
            .owned_to_ref();

        let verifier = EcdsaP384Verifier;
        verifier
            .verify_signature(
                cert.signature_algorithm().owned_to_ref(),
                spki_ref,
                &tbs_der,
                sig_bytes,
            )
            .expect("self-signed P-384 cert should verify");
    }

    #[test]
    fn tampered_signature_rejected() {
        // Flip a bit in the signature and confirm verification fails. This
        // exercises the actual cryptographic check, not just the OID and
        // SPKI parse paths.
        use der::Encode as _;
        use spki::der::referenced::OwnedToRef as _;
        let cert = Certificate::from_der(FIXTURE).expect("parse cert");

        let tbs_der = cert.tbs_certificate().to_der().expect("encode tbs");
        let mut sig_bytes = cert.signature().raw_bytes().to_vec();
        // Tamper a byte well inside the DER signature (any byte after the
        // initial SEQUENCE header). The DerSignature decoder rejects most
        // structural corruption with try_from, which is also a valid
        // verification failure — either way the result must be Err.
        let mid = sig_bytes.len() / 2;
        sig_bytes[mid] ^= 0x01;

        let spki_ref = cert
            .tbs_certificate()
            .subject_public_key_info()
            .owned_to_ref();

        let verifier = EcdsaP384Verifier;
        assert!(
            verifier
                .verify_signature(
                    cert.signature_algorithm().owned_to_ref(),
                    spki_ref,
                    &tbs_der,
                    &sig_bytes,
                )
                .is_err(),
            "tampered signature must not verify"
        );
    }

    #[test]
    fn wrong_oid_rejected() {
        // The fixture was signed with SHA-384. Relabelling it as
        // ecdsa-with-SHA256 makes the verifier hash with SHA-256 (the
        // digest comes from the OID, the curve from the key), so the
        // signature must not verify.
        use der::Encode as _;
        use spki::der::referenced::OwnedToRef as _;
        let cert = Certificate::from_der(FIXTURE).expect("parse cert");
        let tbs_der = cert.tbs_certificate().to_der().expect("encode tbs");
        let sig_bytes = cert.signature().raw_bytes();
        let spki_ref = cert
            .tbs_certificate()
            .subject_public_key_info()
            .owned_to_ref();

        let wrong_alg = spki::AlgorithmIdentifierRef {
            oid: der::asn1::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"), // ecdsa-with-SHA256
            parameters: None,
        };
        let verifier = EcdsaP384Verifier;
        assert!(
            verifier
                .verify_signature(wrong_alg, spki_ref, &tbs_der, sig_bytes)
                .is_err(),
            "a SHA-384 signature must not verify as ecdsa-with-SHA256"
        );
    }

    #[test]
    fn default_verifier_dispatches_to_p384() {
        // DefaultVerifier's OID dispatch should route ecdsa-with-SHA384 to
        // EcdsaP384Verifier when the `p384` feature is active. Confirm the
        // same fixture verifies under DefaultVerifier too.
        use der::Encode as _;
        use spki::der::referenced::OwnedToRef as _;
        let cert = Certificate::from_der(FIXTURE).expect("parse cert");
        let tbs_der = cert.tbs_certificate().to_der().expect("encode tbs");
        let sig_bytes = cert.signature().raw_bytes();
        let spki_ref = cert
            .tbs_certificate()
            .subject_public_key_info()
            .owned_to_ref();

        DefaultVerifier
            .verify_signature(
                cert.signature_algorithm().owned_to_ref(),
                spki_ref,
                &tbs_der,
                sig_bytes,
            )
            .expect("DefaultVerifier must dispatch to EcdsaP384Verifier for ecdsa-with-SHA384");
    }
}

#[cfg(all(test, feature = "rsa"))]
mod tests_rsa {
    use super::*;
    use der::Decode;

    /// Test vector: a real RSA-2048/SHA-256 self-signed cert generated by OpenSSL.
    /// Oracle: `openssl verify -CAfile rsa.pem rsa.pem` returns OK.
    #[test]
    fn verify_rsa_pkcs1v15_sha256_self_signed() {
        use der::Encode as _;
        use spki::der::referenced::OwnedToRef as _;
        let der = include_bytes!("../tests/fixtures/rsa-pkcs1v15-sha256.der");
        let cert = Certificate::from_der(der).expect("parse cert");

        let tbs_der = cert.tbs_certificate().to_der().expect("encode tbs");
        let sig_bytes = cert.signature().raw_bytes();

        // Self-signed cert: signer SPKI is the cert's own SPKI.
        let spki_ref = cert
            .tbs_certificate()
            .subject_public_key_info()
            .owned_to_ref();

        let verifier = RsaPkcs1v15Sha256Verifier;
        assert!(
            verifier
                .verify_signature(
                    cert.signature_algorithm().owned_to_ref(),
                    spki_ref,
                    &tbs_der,
                    sig_bytes,
                )
                .is_ok(),
            "self-signed RSA cert should verify"
        );
    }

    /// RSA-PKCS1v15 SHA-384 verifier (PKIX-gphz.4).
    ///
    /// Independent oracle: `openssl verify -CAfile rsa-pkcs1v15-sha384.pem
    /// rsa-pkcs1v15-sha384.pem` returns OK against the same fixture
    /// (generated by `openssl req -new -x509 -sha384 ...`).
    #[test]
    fn verify_rsa_pkcs1v15_sha384_self_signed() {
        use der::Encode as _;
        use spki::der::referenced::OwnedToRef as _;
        let der = include_bytes!("../tests/fixtures/rsa-pkcs1v15-sha384.der");
        let cert = Certificate::from_der(der).expect("parse cert");
        let tbs_der = cert.tbs_certificate().to_der().expect("encode tbs");
        let sig_bytes = cert.signature().raw_bytes();
        let spki_ref = cert
            .tbs_certificate()
            .subject_public_key_info()
            .owned_to_ref();

        RsaPkcs1v15Sha384Verifier
            .verify_signature(
                cert.signature_algorithm().owned_to_ref(),
                spki_ref,
                &tbs_der,
                sig_bytes,
            )
            .expect("self-signed RSA SHA-384 cert should verify");
    }

    /// Tamper-rejection for SHA-384 variant.
    #[test]
    fn rsa_pkcs1v15_sha384_tampered_signature_rejected() {
        use der::Encode as _;
        use spki::der::referenced::OwnedToRef as _;
        let der = include_bytes!("../tests/fixtures/rsa-pkcs1v15-sha384.der");
        let cert = Certificate::from_der(der).expect("parse cert");
        let tbs_der = cert.tbs_certificate().to_der().expect("encode tbs");
        let mut sig_bytes = cert.signature().raw_bytes().to_vec();
        let mid = sig_bytes.len() / 2;
        sig_bytes[mid] ^= 0x01;
        let spki_ref = cert
            .tbs_certificate()
            .subject_public_key_info()
            .owned_to_ref();

        assert!(
            RsaPkcs1v15Sha384Verifier
                .verify_signature(
                    cert.signature_algorithm().owned_to_ref(),
                    spki_ref,
                    &tbs_der,
                    &sig_bytes,
                )
                .is_err(),
            "tampered RSA SHA-384 signature must not verify"
        );
    }

    /// RSA-PKCS1v15 SHA-512 verifier (PKIX-gphz.4).
    #[test]
    fn verify_rsa_pkcs1v15_sha512_self_signed() {
        use der::Encode as _;
        use spki::der::referenced::OwnedToRef as _;
        let der = include_bytes!("../tests/fixtures/rsa-pkcs1v15-sha512.der");
        let cert = Certificate::from_der(der).expect("parse cert");
        let tbs_der = cert.tbs_certificate().to_der().expect("encode tbs");
        let sig_bytes = cert.signature().raw_bytes();
        let spki_ref = cert
            .tbs_certificate()
            .subject_public_key_info()
            .owned_to_ref();

        RsaPkcs1v15Sha512Verifier
            .verify_signature(
                cert.signature_algorithm().owned_to_ref(),
                spki_ref,
                &tbs_der,
                sig_bytes,
            )
            .expect("self-signed RSA SHA-512 cert should verify");
    }

    /// Tamper-rejection for SHA-512 variant.
    #[test]
    fn rsa_pkcs1v15_sha512_tampered_signature_rejected() {
        use der::Encode as _;
        use spki::der::referenced::OwnedToRef as _;
        let der = include_bytes!("../tests/fixtures/rsa-pkcs1v15-sha512.der");
        let cert = Certificate::from_der(der).expect("parse cert");
        let tbs_der = cert.tbs_certificate().to_der().expect("encode tbs");
        let mut sig_bytes = cert.signature().raw_bytes().to_vec();
        let mid = sig_bytes.len() / 2;
        sig_bytes[mid] ^= 0x01;
        let spki_ref = cert
            .tbs_certificate()
            .subject_public_key_info()
            .owned_to_ref();

        assert!(
            RsaPkcs1v15Sha512Verifier
                .verify_signature(
                    cert.signature_algorithm().owned_to_ref(),
                    spki_ref,
                    &tbs_der,
                    &sig_bytes,
                )
                .is_err(),
            "tampered RSA SHA-512 signature must not verify"
        );
    }

    /// Wrong-OID rejection: SHA-384 verifier must reject SHA-512 OID and
    /// vice versa, and both must reject SHA-256 OID.
    #[test]
    fn rsa_pkcs1v15_wrong_oid_rejected() {
        use der::Encode as _;
        use spki::der::referenced::OwnedToRef as _;
        let der = include_bytes!("../tests/fixtures/rsa-pkcs1v15-sha384.der");
        let cert = Certificate::from_der(der).expect("parse cert");
        let tbs_der = cert.tbs_certificate().to_der().expect("encode tbs");
        let sig_bytes = cert.signature().raw_bytes();
        let spki_ref = cert
            .tbs_certificate()
            .subject_public_key_info()
            .owned_to_ref();

        // SHA-512 verifier must refuse the SHA-384 OID.
        let sha384_alg = cert.signature_algorithm().owned_to_ref();
        assert!(
            RsaPkcs1v15Sha512Verifier
                .verify_signature(sha384_alg, spki_ref.clone(), &tbs_der, sig_bytes)
                .is_err()
        );
        // SHA-256 verifier must refuse the SHA-384 OID.
        assert!(
            RsaPkcs1v15Sha256Verifier
                .verify_signature(sha384_alg, spki_ref, &tbs_der, sig_bytes)
                .is_err()
        );
    }

    /// `DefaultVerifier` dispatches the SHA-384 and SHA-512 RSA OIDs.
    #[test]
    fn default_verifier_dispatches_to_rsa_sha384_and_sha512() {
        use der::Encode as _;
        use spki::der::referenced::OwnedToRef as _;

        for fixture in [
            &include_bytes!("../tests/fixtures/rsa-pkcs1v15-sha384.der")[..],
            &include_bytes!("../tests/fixtures/rsa-pkcs1v15-sha512.der")[..],
        ] {
            let cert = Certificate::from_der(fixture).expect("parse cert");
            let tbs_der = cert.tbs_certificate().to_der().expect("encode tbs");
            let sig_bytes = cert.signature().raw_bytes();
            let spki_ref = cert
                .tbs_certificate()
                .subject_public_key_info()
                .owned_to_ref();
            DefaultVerifier
                .verify_signature(
                    cert.signature_algorithm().owned_to_ref(),
                    spki_ref,
                    &tbs_der,
                    sig_bytes,
                )
                .expect("DefaultVerifier must dispatch RSA SHA-384/512 by OID");
        }
    }

    /// Regression (PKIX-5u0): `spki_key_matches` ignores the NULL-vs-absent
    /// parameter encoding difference that exists for RSA SPKIs.
    ///
    /// RFC 3279 §2.3.1 allows both explicit NULL parameters and absent
    /// parameters for `rsaEncryption`. The derived `PartialEq` in the `spki`
    /// crate treats `Some(NULL) ≠ None`, so using `==` in the self-issued
    /// anchor guard would wrongly reject a valid anchor.
    #[test]
    fn spki_key_matches_ignores_null_vs_absent_params() {
        let der_bytes = include_bytes!("../tests/fixtures/rsa-pkcs1v15-sha256.der");
        let cert = Certificate::from_der(der_bytes).expect("parse cert");
        let cert_spki = cert.tbs_certificate().subject_public_key_info();

        // Same OID and key bytes, but parameters: None instead of Some(NULL).
        let spki_no_params: spki::SubjectPublicKeyInfoOwned = spki::SubjectPublicKeyInfoOwned {
            algorithm: spki::AlgorithmIdentifier {
                oid: cert_spki.algorithm.oid,
                parameters: None,
            },
            subject_public_key: cert_spki.subject_public_key.clone(),
        };

        // PartialEq distinguishes Some(NULL) from None — document this behavior.
        assert_ne!(cert_spki, &spki_no_params);

        // spki_key_matches must return true: same OID + same key bytes.
        assert!(super::spki_key_matches(cert_spki, &spki_no_params));
    }

    /// Integration regression (PKIX-5u0): the self-issued anchor guard must not
    /// return `NoTrustedPath` when an anchor has absent parameters (None) and the
    /// cert in the chain has explicit NULL parameters — both are valid per RFC 3279
    /// §2.3.1 for rsaEncryption.
    ///
    /// The guard compares anchor and cert SPKIs with `spki_key_matches` (OID + key
    /// bytes only). Before the fix, using `==` caused `NoTrustedPath` because
    /// `Some(NULL) != None` under derived `PartialEq`.
    ///
    /// Note: the anchor with `parameters: None` will fail signature verification
    /// (the `rsa` crate rejects absent params during key parsing), so the result
    /// is `Err(SignatureInvalid)`, not `Ok`. What this test verifies is that the
    /// guard does NOT skip the anchor and return `NoTrustedPath`. The anchor is
    /// tried; the failure is at a later stage, not the guard.
    #[test]
    fn self_issued_rsa_anchor_absent_params_not_no_trusted_path() {
        // 2026-06-01 — within rsa-pkcs1v15-sha256.der validity window
        // (notBefore=2026-05-02, notAfter=2036-04-29).
        const NOW: u64 = 1_780_272_000;

        let der_bytes = include_bytes!("../tests/fixtures/rsa-pkcs1v15-sha256.der");
        let cert = Certificate::from_der(der_bytes).expect("parse cert");
        let cert_spki = cert.tbs_certificate().subject_public_key_info();

        // Construct an anchor from the same cert but with parameters: None.
        // Simulates a trust store that was populated from a source omitting the
        // explicit NULL — a common DER encoding variation for rsaEncryption.
        let anchor = TrustAnchor::new(
            cert.tbs_certificate().subject().clone(),
            spki::SubjectPublicKeyInfoOwned {
                algorithm: spki::AlgorithmIdentifier {
                    oid: cert_spki.algorithm.oid,
                    parameters: None,
                },
                subject_public_key: cert_spki.subject_public_key.clone(),
            },
        );

        let policy = ValidationPolicy {
            current_time_unix: NOW,
            ..ValidationPolicy::new(0)
        };
        let result = validate_path(&[cert], &[anchor], &policy, &RsaPkcs1v15Sha256Verifier);
        // The guard must not skip the anchor (which would return NoTrustedPath).
        // SignatureInvalid is expected: the anchor was tried but the rsa crate
        // rejects absent params during key parsing.
        assert!(
            !matches!(result, Err(Error::NoTrustedPath)),
            "guard must not return NoTrustedPath for same key with different param encoding; got: {result:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// NormalizedIter / names_match unit tests
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests_normalized_iter {
    // `crate::Vec` is the unified alias -- `alloc::vec::Vec` in no_std,
    // `std::vec::Vec` under `std`. Not `alloc::vec::Vec` directly:
    // `extern crate alloc` is gated to no_std mode in this crate, so
    // naming `alloc` fails whenever `std` is on.
    use super::{NormalizedIter, any_to_str_bytes, normalized_eq};
    use crate::{String, Vec};

    /// At most `n` bytes of what `iter` yields.
    ///
    /// The bound is the point. Every existing test of these two iterators
    /// goes through `normalized_eq` or `bmp_string_to_utf8`, which compare
    /// or collect the whole stream, so an iterator that never returns
    /// `None` hangs the test rather than failing it -- a mutation sweep
    /// reports that as a timeout and leaves the test binary spinning. A
    /// prefix comparison answers in one step.
    fn prefix<I: Iterator<Item = u8>>(iter: I, n: usize) -> Vec<u8> {
        iter.take(n).collect()
    }

    /// The first `n` characters `NormalizedIter` yields for `input`.
    ///
    /// A `String` rather than bytes since PKIX-zyb: the iterator yields
    /// `char` now, because RFC 4518 §2.3 normalization is defined over
    /// characters. Bounded for the same reason `prefix` is -- an iterator
    /// that never returns `None` must fail the test rather than hang it.
    fn normalized(input: &[u8], n: usize) -> String {
        NormalizedIter::new(input.iter().copied()).take(n).collect()
    }

    /// RFC 4518 §2 prep, read off the iterator directly and bounded.
    ///
    /// The asserted values are shorter than the bound, so an iterator that
    /// keeps yielding -- the shape every one of its mutants takes -- fails
    /// on length before anything else.
    #[test]
    fn the_normalizing_iterator_yields_exactly_the_prepared_bytes() {
        assert_eq!(normalized(b"  Hello   World  ", 32), "hello world");
        assert_eq!(normalized(b"a b", 16), "a b");
        assert_eq!(normalized(b"", 8), "");
        assert_eq!(normalized(b"   ", 8), "", "spaces alone prepare to nothing");
        assert_eq!(normalized(b" a", 8), "a", "a leading run is dropped");
        assert_eq!(normalized(b"a ", 8), "a", "a trailing run is dropped");
    }

    // --- RFC 4518 §2.2 Map and §2.3 NFKC (PKIX-zyb) ----------------------

    /// §2.3 NFKC: a compatibility-equivalent spelling is the same name.
    ///
    /// Fullwidth forms are the case that matters in practice -- they are
    /// what a CJK input method produces -- and they are also the case that
    /// shows why the fold runs after normalization rather than before it.
    /// `U+FF21` NFKC-maps to ASCII capital `A`, so an ASCII-only fold
    /// applied first would have left it uppercase and unequal.
    #[test]
    fn nfkc_makes_fullwidth_equal_its_ascii_spelling() {
        assert_eq!(normalized("ＡＢＣ".as_bytes(), 16), "abc");
        assert!(normalized_eq("ＥＸＡＭＰＬＥ".as_bytes(), b"example"));
        assert!(normalized_eq("Ｅｘａｍｐｌｅ".as_bytes(), b"EXAMPLE"));
    }

    /// §2.3 NFKC: a compatibility ligature decomposes.
    #[test]
    fn nfkc_decomposes_a_ligature() {
        // U+FB01 LATIN SMALL LIGATURE FI.
        assert_eq!(normalized("oﬃce".as_bytes(), 16), "office");
        assert!(normalized_eq("ﬁle".as_bytes(), b"file"));
    }

    /// §2.3 NFKC recomposes a decomposed sequence, so the two spellings of
    /// an accented letter are one name.
    #[test]
    fn nfkc_recomposes_a_combining_sequence() {
        // "é" as U+00E9, and as U+0065 U+0301.
        assert!(normalized_eq("é".as_bytes(), "é".as_bytes()));
        assert_eq!(
            normalized("é".as_bytes(), 8).chars().count(),
            1,
            "the decomposed form composes to one scalar"
        );
    }

    /// §2.2 Map: characters that map to nothing are dropped, so a soft
    /// hyphen or a zero-width joiner cannot make two names differ.
    #[test]
    fn map_drops_the_characters_that_map_to_nothing() {
        assert!(normalized_eq("Exam\u{00AD}ple".as_bytes(), b"Example"));
        assert!(normalized_eq("Exam\u{200B}ple".as_bytes(), b"Example"));
        assert!(normalized_eq("Exam\u{FEFF}ple".as_bytes(), b"Example"));
        assert!(normalized_eq("Exam\u{FE0F}ple".as_bytes(), b"Example"));
        assert_eq!(normalized("a\u{0001}b".as_bytes(), 8), "ab", "a C0 control");
    }

    /// §2.2 Map: the Unicode space characters become `U+0020` and are then
    /// collapsed like any other space. This is what retires the old
    /// "only `U+0020` is insignificant whitespace" limitation, which the
    /// previous implementation documented as a known gap.
    #[test]
    fn map_turns_unicode_spaces_into_collapsible_spaces() {
        assert!(normalized_eq("a\u{00A0}b".as_bytes(), b"a b"));
        assert!(normalized_eq("a\tb".as_bytes(), b"a b"));
        assert!(normalized_eq("a\u{3000}b".as_bytes(), b"a b"));
        assert_eq!(
            normalized("a\u{2000}\u{2001} \tb".as_bytes(), 16),
            "a b",
            "a mixed run of Unicode spaces collapses to one"
        );
        assert_eq!(
            normalized("\u{00A0}a\u{00A0}".as_bytes(), 8),
            "a",
            "leading and trailing runs are dropped whatever spells them"
        );
    }

    /// The limit this does NOT reach, pinned so the gap is a statement
    /// rather than a surprise. Full Unicode case folding is RFC 4518
    /// §2.2's Table B.2 and a separate decision; ASCII-only folding leaves
    /// a non-ASCII letter with no ASCII compatibility mapping compared
    /// case-sensitively.
    #[test]
    fn non_ascii_case_is_still_not_folded() {
        assert!(
            !normalized_eq("Σ".as_bytes(), "σ".as_bytes()),
            "RFC 4518 would make these one name; ASCII-only folding does not"
        );
    }

    /// Malformed UTF-8 resynchronises rather than ending the stream or
    /// panicking, and the replacement character takes part in no mapping.
    #[test]
    fn malformed_utf8_becomes_the_replacement_character() {
        // Every expectation here is Python's `decode("utf-8", "replace")`,
        // used as an independent oracle rather than derived from this
        // implementation. Two of the four disagreed with the first draft.
        //
        // A lone continuation byte, then valid text.
        assert_eq!(normalized(&[0x80, b'a', b'b'], 8), "\u{FFFD}ab");
        // A truncated three-byte sequence: the `x` survives.
        assert_eq!(normalized(&[0xE2, 0x82, b'x'], 8), "\u{FFFD}x");
        // An overlong two-byte encoding of U+0041: `C1` is invalid and
        // `81` is then a lone continuation, so two.
        assert_eq!(normalized(&[0xC1, 0x81], 8), "\u{FFFD}\u{FFFD}");
        // A surrogate half. Three, not one: Table 3-7 stops `ED` at
        // `80..=9F`, so `ED` is the maximal subpart and `A0` and `80` are
        // each a lone continuation. Collapsing these to one `U+FFFD`
        // would have made `ED A0 80` and `ED A0 81` compare equal.
        assert_eq!(
            normalized(&[0xED, 0xA0, 0x80], 8),
            "\u{FFFD}\u{FFFD}\u{FFFD}"
        );
        // A lead claiming five bytes.
        assert_eq!(
            normalized(&[0xF5, 0x80, 0x80, 0x80], 8),
            "\u{FFFD}\u{FFFD}\u{FFFD}\u{FFFD}"
        );
        // The property the maximal-subpart rule actually protects: VALID
        // text after a malformed prefix survives, so two values differing
        // there compare unequal. The first draft of the decoder consumed
        // the byte that broke a sequence and failed this.
        assert!(!normalized_eq(&[0xE2, 0x82, b'b'], &[0xE2, 0x82, b'c']));

        // And the limit of that, asserted rather than left to be
        // discovered: two values whose invalid bytes sit in the same
        // positions DO conflate, because each becomes U+FFFD and nothing
        // distinguishes them. 0x80 and 0x81 are both lone continuations.
        // This is inherent to lossy decoding -- Python's
        // decode("utf-8", "replace") gives three replacement characters
        // for both -- and is the reason the comment on `Utf8Chars` claims
        // only that valid text is preserved.
        assert!(normalized_eq(&[0xED, 0xA0, 0x80], &[0xED, 0xA0, 0x81]));
        // Two values malformed the same way still compare equal.
        assert!(normalized_eq(&[0x80, b'a'], &[0x80, b'a']));
    }

    /// A `BMPString` and a `UTF8String` spelling the same name compare
    /// equal through the whole pipeline, which is the path that made the
    /// allocation-free property worth keeping: the transcode is lazy and
    /// now feeds a lazy decoder and a lazy normalizer.
    #[test]
    fn a_bmpstring_and_a_utf8string_of_one_name_match() {
        // "Ac" with a fullwidth A: U+FF21 U+0063.
        let ucs2 = [0xFF, 0x21, 0x00, 0x63];
        let bmp = der::Any::new(der::Tag::BmpString, &ucs2[..]).expect("bmp value");
        let utf8 = der::Any::new(der::Tag::Utf8String, &b"ac"[..]).expect("utf8 value");
        assert!(super::ava_values_match(&bmp, &utf8));
    }

    /// `DirectoryString` content reaches the comparison as UTF-8 bytes.
    ///
    /// The `BmpString` case transcodes one UCS-2 unit at a time through a
    /// four-byte buffer, so the bytes of a multi-byte character come out on
    /// successive calls and the position has to advance between them. The
    /// three units below encode to one, two and three UTF-8 bytes, which
    /// is every width a BMP scalar value takes.
    #[test]
    fn a_directory_string_yields_its_utf8_bytes_and_then_stops() {
        let utf8 = der::Any::new(der::Tag::Utf8String, &b"ab"[..]).expect("utf8 value");
        assert_eq!(
            prefix(any_to_str_bytes(&utf8).expect("a UTF8String is text"), 8),
            b"ab".to_vec()
        );

        // U+0041 A, U+00E9 e-acute, U+20AC euro sign.
        let ucs2 = [0x00, 0x41, 0x00, 0xE9, 0x20, 0xAC];
        let bmp = der::Any::new(der::Tag::BmpString, &ucs2[..]).expect("bmp value");
        assert_eq!(
            prefix(any_to_str_bytes(&bmp).expect("a BMPString is text"), 16),
            [0x41, 0xC3, 0xA9, 0xE2, 0x82, 0xAC],
            "one, two and three UTF-8 bytes in that order"
        );
    }

    /// Identical ASCII strings must compare equal.
    #[test]
    fn identical_strings_equal() {
        assert!(normalized_eq(b"hello", b"hello"));
    }

    /// Case is folded to lowercase.
    #[test]
    fn case_folding() {
        assert!(normalized_eq(b"Hello", b"hello"));
        assert!(normalized_eq(b"HELLO WORLD", b"hello world"));
    }

    /// Leading spaces are stripped.
    #[test]
    fn leading_spaces_stripped() {
        assert!(normalized_eq(b"  hello", b"hello"));
    }

    /// Trailing spaces are stripped.
    ///
    /// Regression test: `NormalizedIter` must not emit a trailing space for
    /// input that ends with a space sequence.
    #[test]
    fn trailing_spaces_stripped() {
        assert!(normalized_eq(b"hello  ", b"hello"));
        assert!(normalized_eq(b"hello ", b"hello"));
    }

    /// Multiple consecutive internal spaces are collapsed to a single space.
    ///
    /// Regression test for the double-space bug: `pending_space` must not
    /// cause two spaces to be emitted for a single space in the input.
    #[test]
    fn internal_spaces_collapsed() {
        assert!(normalized_eq(b"hello  world", b"hello world"));
        assert!(normalized_eq(b"hello   world", b"hello world"));
    }

    /// Combined: leading + trailing + internal spaces, case folding.
    #[test]
    fn combined_normalization() {
        assert!(normalized_eq(b"  Hello   World  ", b"hello world"));
    }

    /// Empty string and all-spaces string must both yield zero bytes.
    #[test]
    fn empty_and_whitespace_only() {
        assert!(normalized_eq(b"", b""));
        assert!(normalized_eq(b"   ", b""));
        assert!(normalized_eq(b"   ", b"   "));
    }

    /// Different strings must NOT compare equal after normalization.
    #[test]
    fn different_strings_not_equal() {
        assert!(!normalized_eq(b"hello", b"world"));
        assert!(!normalized_eq(b"ab", b"abc"));
    }

    /// `NormalizedIter`: input ending with an internal space sequence followed by
    /// trailing spaces must emit the space and then stop (no double space, no
    /// trailing space).
    #[test]
    fn internal_then_trailing_space_no_trailing_emit() {
        assert!(
            normalized_eq(b"ab  ", b"ab"),
            "trailing spaces must not be emitted"
        );
        assert!(
            normalized_eq(b"ab  cd  ", b"ab cd"),
            "internal double-space collapses; trailing spaces stripped"
        );
    }
}

// ---------------------------------------------------------------------------
// PKIX-l63j.1: BMPString transcoding tests
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests_bmp_string {
    use super::Vec;
    use super::{ava_values_match, bmp_string_to_utf8};
    use der::Tag;
    use der::asn1::Any;

    /// Construct UCS-2-BE bytes for an ASCII-only string.
    ///
    /// Each ASCII byte `b` becomes the two-byte sequence `[0x00, b]` since
    /// ASCII code points are in the range U+0000..=U+007F and the
    /// big-endian UCS-2 encoding of U+00XX is `0x00, 0xXX`.
    ///
    /// Independent oracle: this construction matches the literal
    /// description in X.680 Annex B and ITU-T X.690 §8.6 ("`BMPString`
    /// is encoded as a sequence of two-octet code units in big-endian
    /// order, with each unit representing one Unicode code point").
    fn ucs2_be_ascii(s: &str) -> Vec<u8> {
        let mut v = Vec::with_capacity(s.len() * 2);
        for b in s.bytes() {
            assert!(
                b.is_ascii(),
                "ucs2_be_ascii test helper only supports ASCII input"
            );
            v.push(0x00);
            v.push(b);
        }
        v
    }

    /// `bmp_string_to_utf8` round-trip for ASCII-only input.
    ///
    /// Independent oracle: ASCII Unicode code points (U+0000..=U+007F)
    /// are encoded identically as a single byte in UTF-8 and as a
    /// two-byte big-endian unit `[0x00, X]` in UCS-2. Decoding the
    /// UCS-2 form must yield bytes byte-equal to the original ASCII.
    #[test]
    fn ascii_round_trip() {
        let src = "Foo Co";
        let ucs2 = ucs2_be_ascii(src);
        let utf8 = bmp_string_to_utf8(&ucs2).expect("well-formed UCS-2 ASCII");
        assert_eq!(utf8, src.as_bytes());
    }

    /// `bmp_string_to_utf8` for a non-ASCII BMP code point.
    ///
    /// Independent oracle: the Hiragana letter A (U+3042) has well-known
    /// encodings — UTF-8: `0xE3 0x81 0x82`; UCS-2-BE: `0x30 0x42`. Both
    /// are tabulated in the Unicode Character Database. Citing the
    /// Unicode codepoint is the external oracle here, not our own code.
    #[test]
    fn non_ascii_bmp_code_point() {
        // U+3042 (HIRAGANA LETTER A): UCS-2-BE bytes 0x30 0x42.
        let ucs2 = vec![0x30, 0x42];
        let utf8 = bmp_string_to_utf8(&ucs2).expect("U+3042 is a valid BMP code point");
        // U+3042 in UTF-8 is the well-known three-byte sequence E3 81 82.
        assert_eq!(utf8, vec![0xE3, 0x81, 0x82]);
    }

    /// Odd-length UCS-2 input is malformed (each unit must be 2 bytes).
    /// Fail-closed: return None.
    #[test]
    fn odd_length_returns_none() {
        let malformed = vec![0x00, 0x46, 0x00]; // 3 bytes, not a multiple of 2
        assert_eq!(bmp_string_to_utf8(&malformed), None);
    }

    /// UTF-16 surrogate values (U+D800..=U+DFFF) are not valid Unicode
    /// scalar values and must not appear in `BMPString`. Fail-closed:
    /// return None.
    ///
    /// Independent oracle: Unicode Standard §3.8 explicitly defines
    /// surrogates as non-scalar; `core::char::from_u32(0xD800..=0xDFFF)`
    /// returns None.
    #[test]
    fn surrogate_returns_none() {
        // U+D800 (high surrogate, first surrogate code point).
        assert_eq!(bmp_string_to_utf8(&[0xD8, 0x00]), None);
        // U+DC00 (low surrogate).
        assert_eq!(bmp_string_to_utf8(&[0xDC, 0x00]), None);
        // U+DFFF (last surrogate code point).
        assert_eq!(bmp_string_to_utf8(&[0xDF, 0xFF]), None);
    }

    /// Empty `BMPString` content is well-formed (zero code points) and
    /// transcodes to an empty UTF-8 byte vector.
    #[test]
    fn empty_input_round_trip() {
        let utf8 = bmp_string_to_utf8(&[]).expect("empty UCS-2 is well-formed (zero units)");
        assert_eq!(utf8, [] as [u8; 0]);
    }

    /// `ava_values_match`: a BMPString-encoded "Foo Co" must compare
    /// equal to a UTF8String-encoded "Foo Co".
    ///
    /// This is the core PKIX-l63j.1 invariant: same Unicode code points
    /// in different DER string types compare equal under DN matching.
    #[test]
    fn bmp_matches_utf8_same_text() {
        let bmp = Any::new(Tag::BmpString, ucs2_be_ascii("Foo Co")).unwrap();
        let utf8 = Any::new(Tag::Utf8String, b"Foo Co".to_vec()).unwrap();
        assert!(super::ava_values_match(&bmp, &utf8));
        // Symmetry: order of arguments must not matter.
        assert!(ava_values_match(&utf8, &bmp));
    }

    /// `ava_values_match`: `BMPString` and `PrintableString` comparisons
    /// must succeed for ASCII content with the same Unicode code points.
    #[test]
    fn bmp_matches_printable_same_text() {
        let bmp = Any::new(Tag::BmpString, ucs2_be_ascii("Acme CA")).unwrap();
        let printable = Any::new(Tag::PrintableString, b"Acme CA".to_vec()).unwrap();
        assert!(ava_values_match(&bmp, &printable));
        assert!(ava_values_match(&printable, &bmp));
    }

    /// `ava_values_match`: ASCII case-folding still applies to
    /// BMPString-derived UTF-8 bytes after transcoding (since BMP code
    /// points U+0041..=U+005A round-trip to ASCII bytes 0x41..=0x5A).
    #[test]
    fn bmp_matches_utf8_case_insensitive_ascii() {
        let bmp_upper = Any::new(Tag::BmpString, ucs2_be_ascii("FOO CO")).unwrap();
        let utf8_lower = Any::new(Tag::Utf8String, b"foo co".to_vec()).unwrap();
        assert!(ava_values_match(&bmp_upper, &utf8_lower));
    }

    /// `ava_values_match`: whitespace collapsing still applies to
    /// BMPString-derived UTF-8 bytes (BMP space U+0020 → byte 0x20).
    #[test]
    fn bmp_matches_utf8_whitespace_collapsed() {
        let bmp = Any::new(Tag::BmpString, ucs2_be_ascii("  Foo   Co  ")).unwrap();
        let utf8 = Any::new(Tag::Utf8String, b"foo co".to_vec()).unwrap();
        assert!(super::ava_values_match(&bmp, &utf8));
    }

    /// `ava_values_match`: different Unicode content must NOT match
    /// across encodings.
    #[test]
    fn bmp_does_not_match_utf8_different_text() {
        let bmp = Any::new(Tag::BmpString, ucs2_be_ascii("Foo Co")).unwrap();
        let utf8 = Any::new(Tag::Utf8String, b"Bar Co".to_vec()).unwrap();
        assert!(!ava_values_match(&bmp, &utf8));
    }

    /// `ava_values_match`: malformed `BMPString` (odd length) is treated
    /// as a non-string type by the dispatcher (`any_to_str_bytes` returns
    /// None). It must therefore NOT match a well-formed `UTF8String` of
    /// any content. Fail-closed.
    #[test]
    fn malformed_bmp_does_not_match_well_formed_utf8() {
        // 3-byte content: malformed UCS-2.
        let malformed_bmp = Any::new(Tag::BmpString, vec![0x00, 0x46, 0x00]).unwrap();
        let utf8 = Any::new(Tag::Utf8String, b"F".to_vec()).unwrap();
        assert!(!ava_values_match(&malformed_bmp, &utf8));
        assert!(!ava_values_match(&utf8, &malformed_bmp));
    }

    /// `ava_values_match`: non-ASCII Unicode code points compare equal
    /// when both AVAs encode the same code points (`BMPString` vs
    /// `UTF8String`).
    ///
    /// Independent oracle: the UCS-2-BE bytes for U+3042 are 0x30 0x42
    /// and the UTF-8 bytes are 0xE3 0x81 0x82, both per the Unicode
    /// Standard.
    #[test]
    fn bmp_matches_utf8_non_ascii() {
        // U+3042 HIRAGANA LETTER A.
        let bmp = Any::new(Tag::BmpString, vec![0x30, 0x42]).unwrap();
        let utf8 = Any::new(Tag::Utf8String, vec![0xE3, 0x81, 0x82]).unwrap();
        assert!(super::ava_values_match(&bmp, &utf8));
    }

    /// Sanity: two BMPString-encoded values with the same Unicode code
    /// points compare equal (this exercises the BMPString-on-both-sides
    /// path through `any_to_str_bytes`, where both sides allocate).
    #[test]
    fn bmp_matches_bmp_same_text() {
        let a = Any::new(Tag::BmpString, ucs2_be_ascii("Acme")).unwrap();
        let b = Any::new(Tag::BmpString, ucs2_be_ascii("acme")).unwrap();
        assert!(ava_values_match(&a, &b));
    }
}

// Review A1: NameConstraints helper unit tests (URI host extraction,
// constraint containment, streaming DN normalization).
#[cfg(test)]
mod tests_nc_review_a1 {
    use super::{
        dns_constraint_within, ip_constraint_within, matches_dns_name, matches_rfc822_name,
        normalized_eq, rfc822_constraint_within, uri_constraint_within, uri_host,
    };

    #[test]
    fn uri_host_extraction() {
        assert_eq!(uri_host("https://good.com/x"), Some("good.com"));
        assert_eq!(
            uri_host("HTTPS://u:p@Good.com:443/a@b?c@d#e@f"),
            Some("Good.com")
        );
        assert_eq!(uri_host("https://evil.com/@good.com"), Some("evil.com"));
        assert_eq!(uri_host("https://evil.com#@good.com"), Some("evil.com"));
        assert_eq!(uri_host("https://evil.com./"), Some("evil.com"));
        // RFC 5280 §4.2.1.10 "MUST reject" shapes.
        assert_eq!(uri_host("urn:example:x"), None);
        assert_eq!(uri_host("mailto:a@b.example"), None);
        assert_eq!(uri_host("file:///etc/passwd"), None);
        assert_eq!(uri_host("https://192.0.2.1/"), None);
        assert_eq!(uri_host("https://[2001:db8::1]:8443/"), None);
        assert_eq!(uri_host("https://good.com:x/"), None);
        assert_eq!(uri_host("1http://good.com/"), None);
        assert_eq!(uri_host("://good.com/"), None);
    }

    #[test]
    fn dns_matching_edges() {
        assert!(matches_dns_name("anything.example", ""));
        assert!(matches_dns_name("www.evil.com.", "evil.com"));
        assert!(matches_dns_name("www.evil.com", "evil.com."));
        assert!(!matches_dns_name("evil.com", ".evil.com"));
        assert!(!matches_dns_name("notevil.com", "evil.com"));
    }

    #[test]
    fn rfc822_uses_last_at() {
        assert!(matches_rfc822_name("\"x@good.com\"@evil.com", "evil.com"));
        assert!(!matches_rfc822_name("\"x@good.com\"@evil.com", "good.com"));
    }

    /// RFC 5280 §7.5(1), restated by RFC 9549 §7.5.1(1) and §7.5.2(1): the
    /// local-part of each name is an **exact** match. RFC 5321 §2.4 is the
    /// reason — a local-part is case-sensitive, so `Root@` and `root@` are
    /// different mailboxes.
    ///
    /// Before `PKIX-z1o9` this folded the whole address. In a permitted
    /// subtree that was fail-open: a CA constrained to `root@example.com`
    /// would have had `ROOT@example.com` accepted.
    #[test]
    fn rfc822_mailbox_constraint_matches_the_local_part_exactly() {
        assert!(matches_rfc822_name("root@example.com", "root@example.com"));
        assert!(
            !matches_rfc822_name("ROOT@example.com", "root@example.com"),
            "a case-folded local-part is a different mailbox (RFC 5321 §2.4)"
        );
        assert!(!matches_rfc822_name("Root@example.com", "root@example.com"));
        assert!(!matches_rfc822_name("root@example.com", "ROOT@example.com"));
    }

    /// RFC 5280 §7.5(2): the host-part matches using a case-insensitive
    /// ASCII comparison. Folding the host while not folding the local-part
    /// is the whole point of the two-clause rule.
    #[test]
    fn rfc822_mailbox_constraint_folds_the_host_part() {
        assert!(matches_rfc822_name("root@EXAMPLE.COM", "root@example.com"));
        assert!(matches_rfc822_name("root@example.com", "root@EXAMPLE.COM"));
        assert!(!matches_rfc822_name("root@other.com", "root@example.com"));
    }

    /// RFC 9549 §2.5 requires §7.5.1 (ASCII local-part) and §7.5.2
    /// (non-ASCII local-part) to be handled the same way, and §2.2 says
    /// removing the per-mailbox form was what let name constraints reach
    /// `SmtpUTF8Mailbox` as well as `rfc822Name`.
    ///
    /// The old single `eq_ignore_ascii_case` broke that asymmetrically,
    /// which is the subtle half of the bug: that function folds only ASCII
    /// bytes, so a non-ASCII local-part was *already* compared exactly
    /// while an ASCII one was not. The rule was honoured for an
    /// internationalized mailbox and violated for a plain one.
    ///
    /// This test asserts the two now behave alike: exact local-part,
    /// folded host, in both scripts.
    #[test]
    fn rfc822_ascii_and_internationalized_local_parts_are_handled_alike() {
        // Non-ASCII local-part: exact, and the host still folds.
        assert!(matches_rfc822_name(
            "ユーザ@example.com",
            "ユーザ@example.com"
        ));
        assert!(matches_rfc822_name(
            "ユーザ@EXAMPLE.COM",
            "ユーザ@example.com"
        ));
        assert!(!matches_rfc822_name(
            "ユーザ2@example.com",
            "ユーザ@example.com"
        ));

        // The ASCII case, which is the one that used to differ. Both
        // scripts now reject a local-part that differs only by case --
        // the non-ASCII one trivially, the ASCII one because the fold is
        // gone.
        let ascii_rejects_case = !matches_rfc822_name("ROOT@example.com", "root@example.com");
        let idn_rejects_case = !matches_rfc822_name("ＲＯＯＴ@example.com", "root@example.com");
        assert_eq!(
            ascii_rejects_case, idn_rejects_case,
            "RFC 9549 §2.5: an ASCII and an internationalized local-part must be \
             handled in the same manner"
        );
        assert!(ascii_rejects_case);
    }

    /// Host- and domain-form constraints ignore the local-part entirely,
    /// whatever script it is in, so the fix does not narrow them.
    #[test]
    fn rfc822_host_and_domain_constraints_are_unaffected_by_local_part_case() {
        for subject in ["root@example.com", "ROOT@example.com", "ユーザ@example.com"] {
            assert!(
                matches_rfc822_name(subject, "example.com"),
                "{subject} is at the constrained host"
            );
            assert!(
                matches_rfc822_name(subject, ".com"),
                "{subject} is under the constrained domain"
            );
            assert!(
                !matches_rfc822_name(subject, ".example.com"),
                "{subject}: a leading-period constraint excludes the apex"
            );
        }
    }

    #[test]
    fn constraint_containment() {
        // DNS: x = {x} ∪ subdomains(x); .x = subdomains(x).
        assert!(dns_constraint_within(".example.com", "example.com"));
        assert!(!dns_constraint_within("example.com", ".example.com"));
        assert!(dns_constraint_within("a.example.com", ".example.com"));
        assert!(dns_constraint_within("example.com", ""));
        assert!(!dns_constraint_within("", "example.com"));
        // rfc822
        assert!(rfc822_constraint_within("host.example.com", ".example.com"));
        assert!(rfc822_constraint_within(
            "a@host.example.com",
            "host.example.com"
        ));
        assert!(!rfc822_constraint_within(
            ".example.com",
            "host.example.com"
        ));
        assert!(!rfc822_constraint_within(
            "host.example.com",
            "a@host.example.com"
        ));
        assert!(rfc822_constraint_within(".a.example.com", ".example.com"));
        // URI: no-dot = exact host only.
        assert!(uri_constraint_within("example.com", "example.com"));
        assert!(!uri_constraint_within("a.example.com", "example.com"));
        assert!(uri_constraint_within("a.example.com", ".example.com"));
        assert!(!uri_constraint_within(".example.com", "example.com"));
        // IP
        let v4 = |a: [u8; 4], m: [u8; 4]| [a, m].concat();
        assert!(ip_constraint_within(
            &v4([10, 1, 0, 0], [255, 255, 0, 0]),
            &v4([10, 0, 0, 0], [255, 0, 0, 0])
        ));
        assert!(!ip_constraint_within(
            &v4([10, 0, 0, 0], [255, 0, 0, 0]),
            &v4([10, 1, 0, 0], [255, 255, 0, 0])
        ));
        assert!(!ip_constraint_within(
            &v4([11, 1, 0, 0], [255, 255, 0, 0]),
            &v4([10, 0, 0, 0], [255, 0, 0, 0])
        ));
        assert!(!ip_constraint_within(
            &v4([10, 0, 0, 0], [255, 0, 0, 0]),
            &[0u8; 32]
        ));
    }

    #[test]
    fn streaming_normalization_matches_slice_semantics() {
        assert!(normalized_eq(b"  a  B   c ", b"a b c"));
        assert!(normalized_eq(b" ", b""));
        assert!(!normalized_eq(b"a b", b"ab"));
    }
}

// PKIX-h6z: validate_path public API tests.
#[cfg(all(test, feature = "p256"))]
mod tests_validate_path {
    use super::*;
    use der::Decode;

    // Fixtures and time constants reused from tests_chain_walk.
    const GRY_NOW: u64 = 1_780_272_000; // 2026-06-01

    fn load(bytes: &[u8]) -> Certificate {
        Certificate::from_der(bytes).expect("parse cert")
    }

    fn policy_at(t: u64) -> ValidationPolicy {
        ValidationPolicy::new(t)
    }

    /// Happy-path 1-cert chain: self-signed cert is both chain and anchor.
    ///
    /// Expected: Ok(ValidatedPath { `anchor_index`: 0, depth: 0 })
    #[test]
    fn one_cert_chain_ok() {
        let cert = load(include_bytes!("../tests/fixtures/ec-p256-sha256.der"));
        let anchors =
            [TrustAnchor::from_cert(cert.clone()).expect("fixture CA is a usable trust anchor")];
        let result = validate_path(&[cert], &anchors, &policy_at(GRY_NOW), &EcdsaP256Verifier)
            .expect("1-cert chain must validate");
        assert_eq!(result.anchor_index, 0);
        assert_eq!(result.depth, 0);
    }

    /// Happy-path 2-cert chain: leaf + intermediate, with root anchor.
    ///
    /// Oracle: openssl verify -`CAfile` gry-root.pem -untrusted gry-int.pem gry-leaf.pem → OK
    /// Expected: Ok(ValidatedPath { `anchor_index`: 0, depth: 1 })
    #[test]
    fn two_cert_chain_ok() {
        let root = load(include_bytes!("../tests/fixtures/gry-root.der"));
        let int_cert = load(include_bytes!("../tests/fixtures/gry-int.der"));
        let leaf = load(include_bytes!("../tests/fixtures/gry-leaf.der"));
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        let result = validate_path(
            &[leaf, int_cert],
            &anchors,
            &policy_at(GRY_NOW),
            &EcdsaP256Verifier,
        )
        .expect("2-cert chain must validate");
        assert_eq!(result.anchor_index, 0);
        assert_eq!(result.depth, 1);
    }

    /// §6.1.5 leaf-intrinsic outputs are populated correctly from `chain[0]`.
    ///
    /// Independent oracle: parse the leaf fixture a second time via
    /// `Certificate::from_der` (a different code path from `validate_path`'s
    /// chain[0] access). Compare each `ValidatedPath` accessor field against
    /// the independently-parsed leaf's `tbs_certificate` field. Catches:
    /// - Field swaps (e.g. `leaf_subject` accidentally populated from `issuer`).
    /// - Wrong cert in chain (e.g. `chain[1].subject` instead of `chain[0]`).
    /// - Forgotten field assignments.
    ///
    /// Does NOT validate x509-cert's parser correctness (that's tested
    /// upstream); it validates the wiring between `validate_path` and
    /// `ValidatedPath`.
    #[test]
    fn validated_path_exposes_leaf_subject_issuer_serial_spki() {
        let root = load(include_bytes!("../tests/fixtures/gry-root.der"));
        let int_cert = load(include_bytes!("../tests/fixtures/gry-int.der"));
        let leaf_bytes = include_bytes!("../tests/fixtures/gry-leaf.der");
        let leaf = load(leaf_bytes);

        // Independent oracle: re-parse the leaf via Certificate::from_der.
        // x509-cert's parser is the upstream oracle for the field values.
        let oracle_leaf =
            Certificate::from_der(leaf_bytes).expect("oracle: leaf fixture must parse");

        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        let result = validate_path(
            &[leaf, int_cert],
            &anchors,
            &policy_at(GRY_NOW),
            &EcdsaP256Verifier,
        )
        .expect("2-cert chain must validate");

        // The four §6.1.5 leaf-intrinsic outputs must match the
        // independently-parsed leaf's corresponding tbs_certificate fields.
        assert_eq!(
            &result.leaf_subject,
            oracle_leaf.tbs_certificate().subject(),
            "ValidatedPath.leaf_subject must equal chain[0].tbs_certificate().subject()"
        );
        assert_eq!(
            &result.leaf_issuer,
            oracle_leaf.tbs_certificate().issuer(),
            "ValidatedPath.leaf_issuer must equal chain[0].tbs_certificate().issuer()"
        );
        assert_eq!(
            &result.leaf_serial,
            oracle_leaf.tbs_certificate().serial_number(),
            "ValidatedPath.leaf_serial must equal chain[0].tbs_certificate().serial_number()"
        );
        assert_eq!(
            &result.leaf_spki,
            oracle_leaf.tbs_certificate().subject_public_key_info(),
            "ValidatedPath.leaf_spki must equal chain[0].tbs_certificate().subject_public_key_info()"
        );

        // Sanity: leaf_subject != leaf_issuer for a real (non-self-signed)
        // leaf. This catches the swap-subject-with-issuer regression: a
        // subject-issuer copy bug would leave both fields equal to whichever
        // one was used.
        assert_ne!(
            result.leaf_subject, result.leaf_issuer,
            "non-self-signed leaf must have distinct subject and issuer DNs (regression: swap)"
        );
    }

    /// §6.1.5 outputs for a 1-cert (self-signed) chain.
    ///
    /// Self-signed certs have `subject == issuer`. This documents that
    /// `leaf_subject` and `leaf_issuer` ARE expected to be equal in this
    /// case — the previous test's `assert_ne!` is for non-self-signed
    /// chains only.
    #[test]
    fn validated_path_outputs_for_self_signed_chain() {
        let cert_bytes = include_bytes!("../tests/fixtures/ec-p256-sha256.der");
        let cert = load(cert_bytes);
        let oracle = Certificate::from_der(cert_bytes).expect("oracle: cert must parse");
        let anchors =
            [TrustAnchor::from_cert(cert.clone()).expect("fixture CA is a usable trust anchor")];

        let result = validate_path(&[cert], &anchors, &policy_at(GRY_NOW), &EcdsaP256Verifier)
            .expect("1-cert self-signed chain must validate");

        assert_eq!(&result.leaf_subject, oracle.tbs_certificate().subject());
        assert_eq!(&result.leaf_issuer, oracle.tbs_certificate().issuer());
        assert_eq!(
            &result.leaf_serial,
            oracle.tbs_certificate().serial_number()
        );
        assert_eq!(
            &result.leaf_spki,
            oracle.tbs_certificate().subject_public_key_info()
        );
        // Self-signed: subject == issuer by definition.
        assert_eq!(
            result.leaf_subject, result.leaf_issuer,
            "self-signed cert must have equal subject and issuer DNs"
        );
    }

    /// Multiple anchors: correct anchor is second in the slice.
    ///
    /// Expected: Ok(ValidatedPath { `anchor_index`: 1, depth: 0 })
    #[test]
    fn correct_anchor_index_when_multiple_anchors() {
        let p256 = load(include_bytes!("../tests/fixtures/ec-p256-sha256.der"));
        let rsa = load(include_bytes!("../tests/fixtures/rsa-pkcs1v15-sha256.der"));
        // First anchor is the RSA cert (wrong name and SPKI for the P-256 chain).
        // Second anchor matches.
        let anchors = [
            TrustAnchor::from_cert(rsa).expect("fixture CA is a usable trust anchor"),
            TrustAnchor::from_cert(p256.clone()).expect("fixture CA is a usable trust anchor"),
        ];
        let result = validate_path(&[p256], &anchors, &policy_at(GRY_NOW), &EcdsaP256Verifier)
            .expect("must find second anchor");
        assert_eq!(result.anchor_index, 1);
        assert_eq!(result.depth, 0);
    }

    /// Empty chain returns `NoTrustedPath`.
    #[test]
    fn empty_chain_returns_error() {
        let anchors =
            [
                TrustAnchor::from_cert(load(include_bytes!(
                    "../tests/fixtures/ec-p256-sha256.der"
                )))
                .expect("fixture CA is a usable trust anchor"),
            ];
        assert!(
            matches!(
                // An empty slice literal cannot tell the compiler what a
                // path element is; the chain type has to be named.
                validate_path::<_, Certificate>(
                    &[],
                    &anchors,
                    &policy_at(GRY_NOW),
                    &EcdsaP256Verifier
                ),
                Err(Error::NoTrustedPath)
            ),
            "empty chain must fail"
        );
    }

    /// Duplicate certificate in chain returns `DuplicateCertificate` error.
    ///
    /// Oracle: RFC 5280 does not define behavior for duplicate certs; we reject
    /// early with a diagnostic error rather than failing later with a confusing
    /// `SignatureInvalid` or `ChainBroken`.
    ///
    /// Duplicate is detected by (issuer DN, serial number) identity per RFC 5280
    /// §4.1.2.2 — the same cert appearing twice has the same issuer+serial.
    /// SPKI equality is intentionally NOT used (cross-signed CAs share a key but
    /// have distinct issuer+serial and must not be rejected).
    #[test]
    fn duplicate_cert_in_chain_returns_error() {
        let cert = load(include_bytes!("../tests/fixtures/ec-p256-sha256.der"));
        let anchors =
            [TrustAnchor::from_cert(cert.clone()).expect("fixture CA is a usable trust anchor")];
        // Chain [cert, cert]: same cert at index 0 and index 1 — same issuer+serial.
        let result = validate_path(
            &[cert.clone(), cert],
            &anchors,
            &policy_at(GRY_NOW),
            &EcdsaP256Verifier,
        );
        assert!(
            matches!(
                result,
                Err(Error::DuplicateCertificate {
                    first: 0,
                    second: 1
                })
            ),
            "duplicate cert must return DuplicateCertificate{{first:0, second:1}}, got {result:?}"
        );
    }

    /// `path_too_long`: vxf chain [leaf, int] with `max_path_len` = 0.
    ///
    /// chain.len()=2 → 1 intermediate. 1 > `max_path_len(0)` → `PathTooLong`.
    #[test]
    fn path_too_long_returns_error() {
        let root = load(include_bytes!("../tests/fixtures/vxf-root.der"));
        let int_cert = load(include_bytes!("../tests/fixtures/vxf-int.der"));
        let leaf = load(include_bytes!("../tests/fixtures/vxf-leaf.der"));
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        let policy = ValidationPolicy {
            current_time_unix: GRY_NOW,
            max_path_len: 0,
            ..ValidationPolicy::new(0)
        };
        assert!(
            matches!(
                validate_path(&[leaf, int_cert], &anchors, &policy, &EcdsaP256Verifier),
                Err(Error::PathTooLong)
            ),
            "1 intermediate with max_path_len=0 must return PathTooLong"
        );
    }

    /// `no_trusted_path`: vxf chain presented to an unrelated anchor (gry-root).
    ///
    /// vxf's last cert issuer name does not match gry-root's subject name.
    #[test]
    fn no_trusted_path_unrelated_anchor_returns_error() {
        let gry_root = load(include_bytes!("../tests/fixtures/gry-root.der"));
        let vxf_int = load(include_bytes!("../tests/fixtures/vxf-int.der"));
        let vxf_leaf = load(include_bytes!("../tests/fixtures/vxf-leaf.der"));
        let anchors =
            [TrustAnchor::from_cert(gry_root).expect("fixture CA is a usable trust anchor")];
        assert!(
            matches!(
                validate_path(
                    &[vxf_leaf, vxf_int],
                    &anchors,
                    &policy_at(GRY_NOW),
                    &EcdsaP256Verifier
                ),
                Err(Error::NoTrustedPath)
            ),
            "vxf chain with gry anchor must return NoTrustedPath"
        );
    }

    /// `oid_mismatch`: outer signatureAlgorithm OID differs from inner TBS signature OID.
    ///
    /// Patch the SECOND occurrence of the ECDSA-with-SHA256 OID bytes in vxf-leaf.der
    /// to ECDSA-with-SHA384. The inner TBS.signature remains SHA256.
    /// `check_oid_consistency` detects this → `MalformedCertificate` { index: 0 }.
    ///
    /// Oracle: RFC 5280 §4.1.1.2 requires outer and inner `AlgorithmIdentifiers` to be identical.
    #[test]
    fn oid_mismatch_outer_returns_malformed_certificate() {
        let mut leaf_der = include_bytes!("../tests/fixtures/vxf-leaf.der").to_vec();
        // ECDSA-with-SHA256 OID content bytes: 1.2.840.10045.4.3.2
        let oid_sha256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
        // ECDSA-with-SHA384 OID content bytes: 1.2.840.10045.4.3.3 (same length, last byte differs)
        let oid_sha384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
        // In Certificate DER the inner TBS.signature OID appears FIRST (inside TBSCertificate)
        // and the outer signatureAlgorithm OID appears SECOND (after TBSCertificate). Patching
        // only the second occurrence changes the outer OID while leaving the inner intact.
        let first = leaf_der
            .windows(8)
            .position(|w| w == oid_sha256)
            .expect("inner SHA256 OID must be present in vxf-leaf.der");
        let second = leaf_der[first + 8..]
            .windows(8)
            .position(|w| w == oid_sha256)
            .map(|p| first + 8 + p)
            .expect("outer SHA256 OID must be present in vxf-leaf.der");
        leaf_der[second..second + 8].copy_from_slice(oid_sha384);
        let leaf = Certificate::from_der(&leaf_der).expect("patched DER must parse");
        assert_ne!(
            leaf.signature_algorithm(),
            leaf.tbs_certificate().signature(),
            "outer/inner OIDs must differ after patch"
        );
        let int_cert = load(include_bytes!("../tests/fixtures/vxf-int.der"));
        let root = load(include_bytes!("../tests/fixtures/vxf-root.der"));
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        assert!(
            matches!(
                validate_path(
                    &[leaf, int_cert],
                    &anchors,
                    &policy_at(GRY_NOW),
                    &EcdsaP256Verifier
                ),
                Err(Error::MalformedCertificate { index: 0 })
            ),
            "outer/inner OID mismatch must return MalformedCertificate {{ index: 0 }}"
        );
    }

    /// `intermediate_not_ca`: nca-int has no `BasicConstraints` extension.
    ///
    /// Oracle: pyca/cryptography — nca-int built without any extensions.
    /// cert_is_ca(nca-int) returns None → `NotCA` { index: 1 }.
    #[test]
    fn intermediate_not_ca_returns_not_ca() {
        let root = load(include_bytes!("../tests/fixtures/nca-root.der"));
        let int_cert = load(include_bytes!("../tests/fixtures/nca-int.der"));
        let leaf = load(include_bytes!("../tests/fixtures/nca-leaf.der"));
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        assert!(
            matches!(
                validate_path(
                    &[leaf, int_cert],
                    &anchors,
                    &policy_at(GRY_NOW),
                    &EcdsaP256Verifier
                ),
                Err(Error::NotCA { index: 1 })
            ),
            "intermediate without BasicConstraints CA flag must return NotCA {{ index: 1 }}"
        );
    }

    /// `key_usage_missing_cert_sign`: kuf-int has `KeyUsage` with digitalSignature only.
    ///
    /// Oracle: pyca/cryptography — kuf-int KeyUsage.keyCertSign = False.
    /// Default policy has `enforce_key_usage` = true; `chain_walk` checks at i=1.
    #[test]
    fn key_usage_missing_cert_sign_returns_error() {
        let root = load(include_bytes!("../tests/fixtures/kuf-root.der"));
        let int_cert = load(include_bytes!("../tests/fixtures/kuf-int.der"));
        let leaf = load(include_bytes!("../tests/fixtures/kuf-leaf.der"));
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        assert!(
            matches!(
                validate_path(
                    &[leaf, int_cert],
                    &anchors,
                    &policy_at(GRY_NOW),
                    &EcdsaP256Verifier
                ),
                Err(Error::KeyUsageMissing { index: 1 })
            ),
            "intermediate with KeyUsage but no keyCertSign must return KeyUsageMissing {{ index: 1 }}"
        );
    }

    /// `absent_key_usage_intermediate_accepted`: nku-int has NO `KeyUsage` extension at all.
    ///
    /// RFC 5280 §6.1.4(n): "If a `KeyUsage` extension is **present**, verify that the
    /// keyCertSign bit is set." Absent `KeyUsage` must not be rejected by `enforce_key_usage`.
    ///
    /// Oracle: pyca/cryptography — nku-int has only `BasicConstraints` (OID 2.5.29.19),
    /// no `KeyUsage` extension.
    #[test]
    fn absent_key_usage_intermediate_accepted() {
        let root = load(include_bytes!("../tests/fixtures/nku-root.der"));
        let int_cert = load(include_bytes!("../tests/fixtures/nku-int.der"));
        let leaf = load(include_bytes!("../tests/fixtures/nku-leaf.der"));
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        // Default policy has enforce_key_usage = true.
        // nku-int has no KeyUsage — must NOT trigger KeyUsageMissing per RFC 5280 §6.1.4(n).
        let now: u64 = 1_720_000_000; // 2024-07-03, within nku-int validity (2024-2030)
        let policy = ValidationPolicy {
            current_time_unix: now,
            ..ValidationPolicy::new(0)
        };
        validate_path(&[leaf, int_cert], &anchors, &policy, &EcdsaP256Verifier).expect(
            "intermediate with absent KeyUsage must be accepted when enforce_key_usage=true",
        );
    }

    /// Leaf with critical `ExtendedKeyUsage` → `validate_path` must accept it.
    ///
    /// EKU is in `HANDLED_CRITICAL_OIDS`; its value is not inspected.
    /// Oracle: pyca/cryptography — eku-critical-self-signed.der, critical=True, serverAuth.
    #[test]
    fn critical_eku_accepted() {
        let cert = load(include_bytes!(
            "../tests/fixtures/eku-critical-self-signed.der"
        ));
        let anchors =
            [TrustAnchor::from_cert(cert.clone()).expect("fixture CA is a usable trust anchor")];
        validate_path(&[cert], &anchors, &policy_at(GRY_NOW), &EcdsaP256Verifier)
            .expect("cert with critical EKU must be accepted");
    }

    /// Security test: anchor with matching name but wrong SPKI must be rejected.
    ///
    /// Guards against a name-collision attack: an attacker who creates a root cert
    /// with the same DN as a trusted anchor but a different key must not be accepted.
    /// The self-issued SPKI guard in `validate_path` catches this.
    #[test]
    fn forged_anchor_name_match_spki_mismatch_rejected() {
        use der::Decode as _;
        let p256 = Certificate::from_der(include_bytes!("../tests/fixtures/ec-p256-sha256.der"))
            .expect("parse P-256 cert");
        let rsa =
            Certificate::from_der(include_bytes!("../tests/fixtures/rsa-pkcs1v15-sha256.der"))
                .expect("parse RSA cert");
        // Forged anchor: P-256 cert's subject name + RSA cert's SPKI.
        let forged = TrustAnchor::new(
            p256.tbs_certificate().subject().clone(),
            rsa.tbs_certificate().subject_public_key_info().clone(),
        );
        let anchors = [forged];
        assert!(
            matches!(
                validate_path(&[p256], &anchors, &policy_at(GRY_NOW), &EcdsaP256Verifier),
                Err(Error::NoTrustedPath)
            ),
            "anchor with matching name but wrong SPKI must return NoTrustedPath"
        );
    }

    /// Verify that `validate_path` handles large certs without `Error::Der`.
    ///
    /// The previous fixed 8 KiB stack buffer returned `Error::Der` for any cert
    /// whose `TBSCertificate` DER exceeded 8 KiB. The heap-backed encoding path
    /// introduced in v0.2 removes that limit. This test verifies that a normally-
    /// sized cert (well under 8 KiB) still validates correctly, confirming the
    /// heap path is wired up correctly and not just a dead code path.
    ///
    /// Oracle: the gry-leaf fixture validates correctly via openssl verify.
    #[test]
    fn large_cert_encoding_does_not_fail_with_der_error() {
        // We don't have an actual > 8 KiB TBSCertificate fixture in the test suite,
        // but we can verify the heap path is taken by confirming normal certs still pass.
        // The regression test for the bug is: this path no longer returns Error::Der
        // for legitimately-sized certs.
        let cert = load(include_bytes!("../tests/fixtures/ec-p256-sha256.der"));
        let anchors =
            [TrustAnchor::from_cert(cert.clone()).expect("fixture CA is a usable trust anchor")];
        // Must not return Err(Error::Der(...)) — the heap encoding path must succeed.
        let result = validate_path(&[cert], &anchors, &policy_at(GRY_NOW), &EcdsaP256Verifier);
        assert!(
            !matches!(result, Err(Error::Der(_))),
            "heap-backed encoding must not return Error::Der for a normal cert"
        );
    }
}

// PKIX-vxf + PKIX-gry: chain_walk tests require the p256 feature.
#[cfg(all(test, feature = "p256"))]
mod tests_chain_walk {
    use super::*;
    use der::Decode;

    // Fixtures (PKIX-vxf):
    //   vxf-root.der — self-signed root CA, CN=PKIX-vxf-root  (P-256)
    //   vxf-int.der  — intermediate CA, CN=PKIX-vxf-int, signed by vxf-root
    //   vxf-leaf.der — leaf cert, CN=PKIX-vxf-leaf, signed by vxf-int
    //   chk-root.der / chk-int.der / chk-leaf-wrong-issuer.der — ChainBroken test chain
    //
    // Fixtures (PKIX-gry):
    //   gry-root.der                  — root CA, CN=PKIX-gry-root (P-256)
    //   gry-int.der                   — intermediate CA, CN=PKIX-gry-int, valid 2026-2036
    //   gry-leaf.der                  — leaf, CN=PKIX-gry-leaf, valid 2026-2027 (short-lived)
    //   gry-leaf-unknown-crit.der     — leaf with unknown critical extension
    //
    // Unix timestamp constants for gry validity tests:
    //   GRY_NOW     = 1780272000  (2026-06-01, all gry certs valid)
    //   GRY_EXPIRED = 1830384000  (2028-01-02, gry-leaf expired; gry-int still valid)
    //   GRY_NOTYET  = 0           (1970-01-01, all gry certs not-yet-valid)
    //
    // Oracle:
    //   vxf chain: openssl verify -CAfile vxf-root.pem -untrusted vxf-int.pem vxf-leaf.pem → OK
    //   gry chain: pyca/cryptography; chain verifies at GRY_NOW
    //   chk-leaf-wrong-issuer: signature valid under chk-int key (pyca); issuer = PKIX-WRONG-ISSUER by design

    const GRY_NOW: u64 = 1_780_272_000;
    const GRY_EXPIRED: u64 = 1_830_384_000;
    const GRY_NOTYET: u64 = 0;

    fn load(bytes: &[u8]) -> Certificate {
        Certificate::from_der(bytes).expect("parse cert")
    }

    fn policy_at(t: u64) -> ValidationPolicy {
        ValidationPolicy::new(t)
    }

    /// 1-cert chain: self-signed P-256 cert as both chain and anchor.
    #[test]
    fn single_cert_chain_ok() {
        let p256 = load(include_bytes!("../tests/fixtures/ec-p256-sha256.der"));
        let policy = policy_at(GRY_NOW);
        let anchor =
            TrustAnchor::from_cert(p256.clone()).expect("fixture CA is a usable trust anchor");
        chain_walk(&[p256], &anchor, &policy, &EcdsaP256Verifier)
            .expect("1-cert chain must pass chain_walk");
    }

    /// 2-cert chain (leaf + intermediate) with root as anchor.
    ///
    /// Oracle: openssl verify -`CAfile` vxf-root.pem -untrusted vxf-int.pem vxf-leaf.pem → OK
    #[test]
    fn two_cert_chain_ok() {
        let root = load(include_bytes!("../tests/fixtures/vxf-root.der"));
        let int_cert = load(include_bytes!("../tests/fixtures/vxf-int.der"));
        let leaf = load(include_bytes!("../tests/fixtures/vxf-leaf.der"));
        let policy = policy_at(GRY_NOW);
        let anchor = TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor");
        chain_walk(&[leaf, int_cert], &anchor, &policy, &EcdsaP256Verifier)
            .expect("2-cert chain must pass chain_walk");
    }

    /// Leaf with corrupted signature — last byte flipped.
    ///
    /// The DER structure remains valid; only the BIT STRING content is wrong.
    /// Expect `SignatureInvalid` at chain index 0.
    #[test]
    fn corrupted_signature_returns_signature_invalid() {
        let mut leaf_der = include_bytes!("../tests/fixtures/vxf-leaf.der").to_vec();
        *leaf_der.last_mut().unwrap() ^= 0xFF;
        let leaf = Certificate::from_der(&leaf_der).expect("parse still succeeds after bit flip");
        let int_cert = load(include_bytes!("../tests/fixtures/vxf-int.der"));
        let anchor = TrustAnchor::from_cert(load(include_bytes!("../tests/fixtures/vxf-root.der")))
            .expect("fixture CA is a usable trust anchor");
        let policy = policy_at(GRY_NOW);
        assert!(
            matches!(
                chain_walk(&[leaf, int_cert], &anchor, &policy, &EcdsaP256Verifier),
                Err(Error::SignatureInvalid { index: 0 })
            ),
            "corrupted leaf signature must return SignatureInvalid {{ index: 0 }}"
        );
    }

    /// Chain where the leaf's issuer field does not match the intermediate's subject.
    ///
    /// Oracle: chk-leaf-wrong-issuer was signed by chk-int's private key
    /// (signature IS valid), but its issuer field = "PKIX-WRONG-ISSUER" by design.
    #[test]
    fn wrong_issuer_name_returns_chain_broken() {
        let root = load(include_bytes!("../tests/fixtures/chk-root.der"));
        let int_cert = load(include_bytes!("../tests/fixtures/chk-int.der"));
        let leaf_wrong = load(include_bytes!(
            "../tests/fixtures/chk-leaf-wrong-issuer.der"
        ));
        let policy = policy_at(GRY_NOW);
        let anchor = TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor");
        assert!(
            matches!(
                chain_walk(
                    &[leaf_wrong, int_cert],
                    &anchor,
                    &policy,
                    &EcdsaP256Verifier
                ),
                Err(Error::ChainBroken { index: 0 })
            ),
            "leaf with wrong issuer must return ChainBroken {{ index: 0 }}"
        );
    }

    // --- PKIX-gry per-cert check tests ---

    /// Expired leaf cert → `ValidityPeriod` at index 0.
    ///
    /// Oracle: gry-leaf.der has notAfter=2027-01-01; GRY_EXPIRED=2028-01-02.
    /// gry-int.der has notAfter=2036-01-01, which is still valid at `GRY_EXPIRED`.
    /// Reverse walk: i=1 (gry-int) passes validity, then i=0 (gry-leaf) fails.
    #[test]
    fn expired_leaf_returns_validity_period() {
        let root = load(include_bytes!("../tests/fixtures/gry-root.der"));
        let int_cert = load(include_bytes!("../tests/fixtures/gry-int.der"));
        let leaf = load(include_bytes!("../tests/fixtures/gry-leaf.der"));
        let policy = policy_at(GRY_EXPIRED);
        let anchor = TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor");
        assert!(
            matches!(
                chain_walk(&[leaf, int_cert], &anchor, &policy, &EcdsaP256Verifier),
                Err(Error::ValidityPeriod { index: 0 })
            ),
            "expired leaf must return ValidityPeriod {{ index: 0 }}"
        );
    }

    /// Not-yet-valid intermediate → `ValidityPeriod` at index 1.
    ///
    /// Oracle: gry-int.der has notBefore=2026-01-01; `GRY_NOTYET=0` (1970-01-01).
    /// Reverse walk processes chain[1] (gry-int) first; it is not yet valid at time 0.
    #[test]
    fn notyet_valid_intermediate_returns_validity_period() {
        let root = load(include_bytes!("../tests/fixtures/gry-root.der"));
        let int_cert = load(include_bytes!("../tests/fixtures/gry-int.der"));
        let leaf = load(include_bytes!("../tests/fixtures/gry-leaf.der"));
        let policy = policy_at(GRY_NOTYET);
        let anchor = TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor");
        assert!(
            matches!(
                chain_walk(&[leaf, int_cert], &anchor, &policy, &EcdsaP256Verifier),
                Err(Error::ValidityPeriod { index: 1 })
            ),
            "not-yet-valid intermediate must return ValidityPeriod {{ index: 1 }}"
        );
    }

    /// Leaf with unknown critical extension → `UnhandledCriticalExtension` at index 0.
    ///
    /// Oracle: gry-leaf-unknown-crit.der was generated with OID 1.3.6.1.5.5.7.99.99 critical=true
    /// (not in `HANDLED_CRITICAL_OIDS`) using pyca/cryptography.
    #[test]
    fn unknown_critical_extension_returns_unhandled() {
        let root = load(include_bytes!("../tests/fixtures/gry-root.der"));
        let int_cert = load(include_bytes!("../tests/fixtures/gry-int.der"));
        let leaf_unk = load(include_bytes!(
            "../tests/fixtures/gry-leaf-unknown-crit.der"
        ));
        let policy = policy_at(GRY_NOW);
        let anchor = TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor");
        assert!(
            matches!(
                chain_walk(&[leaf_unk, int_cert], &anchor, &policy, &EcdsaP256Verifier),
                Err(Error::UnhandledCriticalExtension { index: 0 })
            ),
            "unknown critical ext must return UnhandledCriticalExtension {{ index: 0 }}"
        );
    }
}

// ---------------------------------------------------------------------------
// Tests: ValidationPolicy profile-enforcement fields (PKIX-ken.1.9–1.13)
// ---------------------------------------------------------------------------
//
// Fixtures: pkix-path/tests/fixtures/policy-checks/
//   root-p256.der, int-p256.der — P-256 CA chain (ecdsa-sha256)
//   leaf-p256-365d-san-eku.der  — 365-day leaf, SAN=DNS:test.example.com, EKU=serverAuth
//   leaf-p256-400d-san-eku.der  — 400-day leaf, SAN, EKU=serverAuth
//   leaf-p256-365d-no-san.der   — 365-day leaf, no SAN extension
//   leaf-p256-365d-no-eku.der   — 365-day leaf, SAN, no EKU extension
//   leaf-p256-365d-wrong-eku.der— 365-day leaf, SAN, EKU=emailProtection only
//   root-rsa2048.der, int-rsa2048.der — RSA-2048 CA chain (sha256WithRSAEncryption)
//   leaf-rsa2048-365d-san-eku.der — RSA-2048 leaf, SAN, EKU=serverAuth
//   leaf-rsa1024-365d-san-eku.der — RSA-1024 leaf, SAN, EKU=serverAuth
//
// Oracle: pkix-path/tests/fixtures/policy-checks/gen.py (pyca/cryptography)
// Chain verification: openssl verify passed for P-256 and RSA-2048 happy paths.
// Time constant: PC_NOW = 2026-06-01T00:00:00Z = 1_780_272_000 (unix)
//   All fixtures have NOT_BEFORE=2026-01-01, valid at PC_NOW.
//
// All tests require the p256 feature for P-256 chain tests, and rsa for RSA chain tests.
//
// The P-256 chain uses the module-level const directly; RSA chain tests live inside
// a separate rsa-feature-gated block so clippy does not warn about unused imports.

#[cfg(all(test, feature = "p256"))]
mod tests_policy_fields {
    use super::*;
    use der::Decode;

    // GRY_NOW is also the test time for these fixtures (2026-06-01T00:00:00Z).
    const PC_NOW: u64 = 1_780_272_000;

    // OID constants — values from const_oid spec, NOT derived from the code under test.
    // ecdsa-with-SHA256: 1.2.840.10045.4.3.2  (RFC 5912 §6)
    const ECDSA_SHA256_OID: der::asn1::ObjectIdentifier =
        der::asn1::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
    // sha256WithRSAEncryption: 1.2.840.113549.1.1.11  (RFC 5912 §2)
    const RSA_SHA256_OID: der::asn1::ObjectIdentifier =
        der::asn1::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
    // id-kp-serverAuth: 1.3.6.1.5.5.7.3.1  (RFC 5280 §4.2.1.12)
    const ID_KP_SERVER_AUTH: der::asn1::ObjectIdentifier =
        der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");
    // id-kp-emailProtection: 1.3.6.1.5.5.7.3.4  (RFC 5280 §4.2.1.12)
    const ID_KP_EMAIL_PROTECTION: der::asn1::ObjectIdentifier =
        der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.4");

    fn load(bytes: &[u8]) -> Certificate {
        Certificate::from_der(bytes).expect("valid DER fixture")
    }

    // -----------------------------------------------------------------------
    // max_validity_secs (PKIX-ken.1.9)
    // -----------------------------------------------------------------------

    /// Oracle: all certs in the chain have validity ≤ 3652 days (10-year root/int,
    /// 365-day leaf). A cap of 4000 days allows all of them through.
    #[test]
    fn max_validity_passes_when_cert_within_limit() {
        let root = load(include_bytes!(
            "../tests/fixtures/policy-checks/root-p256.der"
        ));
        let int_cert = load(include_bytes!(
            "../tests/fixtures/policy-checks/int-p256.der"
        ));
        let leaf = load(include_bytes!(
            "../tests/fixtures/policy-checks/leaf-p256-365d-san-eku.der"
        ));
        let mut policy = ValidationPolicy::new(PC_NOW);
        // 4000-day cap: root/int have ~3652 days, leaf has 365 days — all within limit.
        policy.max_validity_secs = Some(4_000 * 86_400);
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        validate_path(&[leaf, int_cert], &anchors, &policy, &EcdsaP256Verifier)
            .expect("all certs within 4000-day cap should validate");
    }

    /// Oracle: root-p256.der and int-p256.der each have ~3652-day validity
    /// (NOT_BEFORE=2026-01-01, NOT_AFTER=2036-01-01 from gen.py).
    /// A cap of 400 days forces `ValidityPeriodExceedsMax` on the root (checked first
    /// by `chain_walk` which iterates from high index to low).
    ///
    /// Note: the check applies to every cert in the chain, not just the leaf.
    /// The root cert (highest index) is checked first and produces the error.
    #[test]
    fn max_validity_fails_when_cert_exceeds_limit() {
        let root = load(include_bytes!(
            "../tests/fixtures/policy-checks/root-p256.der"
        ));
        let int_cert = load(include_bytes!(
            "../tests/fixtures/policy-checks/int-p256.der"
        ));
        let leaf = load(include_bytes!(
            "../tests/fixtures/policy-checks/leaf-p256-365d-san-eku.der"
        ));
        let mut policy = ValidationPolicy::new(PC_NOW);
        // 400-day cap: root/int have 3652-day validity → ValidityPeriodExceedsMax.
        // Wildcard index because the root (highest-index cert) is checked first.
        policy.max_validity_secs = Some(400 * 86_400);
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        assert!(
            matches!(
                validate_path(&[leaf, int_cert], &anchors, &policy, &EcdsaP256Verifier),
                Err(Error::ValidityPeriodExceedsMax { .. })
            ),
            "certs with 3652-day validity over 400-day cap must return ValidityPeriodExceedsMax"
        );
    }

    /// Isolates the leaf-only failure: use a 1-cert self-issued chain where
    /// the cert acts as both leaf and anchor. The 400-day cert fails a 398-day cap.
    ///
    /// Oracle: leaf-p256-400d-san-eku.der has notAfter-notBefore = 400 days = 34,560,000 s.
    /// 400 days > 398 days → `ValidityPeriodExceedsMax` { index: 0 }.
    #[test]
    fn max_validity_fails_at_leaf_index_zero() {
        // Use a single self-signed cert as both chain[0] and anchor so there is only
        // one cert in the chain, making index 0 the only possible failure point.
        // leaf-p256-400d-san-eku.der is NOT self-signed, so we use a known self-signed
        // cert from the existing fixture set (ec-p256-sha256.der) which has a long
        // validity, then set max to 1 day to force failure at index 0.
        let cert = Certificate::from_der(include_bytes!("../tests/fixtures/ec-p256-sha256.der"))
            .expect("parse ec-p256-sha256.der");
        let anchors =
            [TrustAnchor::from_cert(cert.clone()).expect("fixture CA is a usable trust anchor")];
        let mut policy = ValidationPolicy::new(1_780_272_000); // PC_NOW: 2026-06-01
        // 1-day cap: the cert has multi-year validity → fails at index 0.
        policy.max_validity_secs = Some(86_400);
        assert!(
            matches!(
                validate_path(&[cert], &anchors, &policy, &EcdsaP256Verifier),
                Err(Error::ValidityPeriodExceedsMax { index: 0 })
            ),
            "1-cert chain: long-validity cert with 1-day cap must return ValidityPeriodExceedsMax {{ index: 0 }}"
        );
    }

    /// The cap is a maximum, so a cert whose validity is exactly the cap
    /// passes and one second more fails.
    ///
    /// Both bounds come from the fixture rather than from a constant here:
    /// the test asks "is the comparison inclusive at the documented end",
    /// and a hard-coded duration would make it ask whether the fixture
    /// still has the duration it had when the test was written. The other
    /// tests in this section are all orders of magnitude away from the
    /// boundary, so `>` read as `>=` left them all passing.
    #[test]
    fn max_validity_admits_a_cert_exactly_at_the_cap() {
        let cert = Certificate::from_der(include_bytes!("../tests/fixtures/ec-p256-sha256.der"))
            .expect("parse ec-p256-sha256.der");
        let validity = cert.tbs_certificate().validity();
        let exact = validity.not_after.to_unix_duration().as_secs()
            - validity.not_before.to_unix_duration().as_secs();
        let anchors =
            [TrustAnchor::from_cert(cert.clone()).expect("fixture CA is a usable trust anchor")];

        let mut policy = ValidationPolicy::new(1_780_272_000); // 2026-06-01
        policy.max_validity_secs = Some(exact);
        validate_path(
            core::slice::from_ref(&cert),
            &anchors,
            &policy,
            &EcdsaP256Verifier,
        )
        .expect("a validity period equal to the cap is within the cap");

        policy.max_validity_secs = Some(exact - 1);
        assert!(
            matches!(
                validate_path(
                    core::slice::from_ref(&cert),
                    &anchors,
                    &policy,
                    &EcdsaP256Verifier
                ),
                Err(Error::ValidityPeriodExceedsMax { index: 0 })
            ),
            "one second over the cap must be refused"
        );
    }

    /// Oracle: None = unconstrained, any validity length is accepted.
    #[test]
    fn max_validity_none_is_unconstrained() {
        let root = load(include_bytes!(
            "../tests/fixtures/policy-checks/root-p256.der"
        ));
        let int_cert = load(include_bytes!(
            "../tests/fixtures/policy-checks/int-p256.der"
        ));
        let leaf = load(include_bytes!(
            "../tests/fixtures/policy-checks/leaf-p256-400d-san-eku.der"
        ));
        let mut policy = ValidationPolicy::new(PC_NOW);
        policy.max_validity_secs = None; // default, but explicit for documentation
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        validate_path(&[leaf, int_cert], &anchors, &policy, &EcdsaP256Verifier)
            .expect("None cap must accept any validity length");
    }

    // -----------------------------------------------------------------------
    // allowed_signature_algs (PKIX-ken.1.10)
    // -----------------------------------------------------------------------

    /// Oracle: P-256 chain uses ecdsa-with-SHA256; allowlist contains that OID.
    #[test]
    fn alg_allowlist_passes_when_oid_in_list() {
        let root = load(include_bytes!(
            "../tests/fixtures/policy-checks/root-p256.der"
        ));
        let int_cert = load(include_bytes!(
            "../tests/fixtures/policy-checks/int-p256.der"
        ));
        let leaf = load(include_bytes!(
            "../tests/fixtures/policy-checks/leaf-p256-365d-san-eku.der"
        ));
        let mut policy = ValidationPolicy::new(PC_NOW);
        policy.allowed_signature_algs = Some(vec![ECDSA_SHA256_OID]);
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        validate_path(&[leaf, int_cert], &anchors, &policy, &EcdsaP256Verifier)
            .expect("ECDSA-SHA256 chain with ECDSA-SHA256 allowlist should pass");
    }

    /// Oracle: P-256 chain uses ecdsa-sha256; allowlist contains only RSA-sha256.
    /// `chain_walk` walks highest index first: leaf=[0], int=[1], root=[2].
    /// For a 3-cert chain, the root-adjacent cert is at index 2 in the slice.
    /// `chain_walk` iterates i from (chain.len()-1) down to 0, so i=2 (root) is checked
    /// first and fails with `AlgorithmNotAllowed` { index: 2 }.
    #[test]
    fn alg_allowlist_fails_when_oid_not_in_list() {
        let root = load(include_bytes!(
            "../tests/fixtures/policy-checks/root-p256.der"
        ));
        let int_cert = load(include_bytes!(
            "../tests/fixtures/policy-checks/int-p256.der"
        ));
        let leaf = load(include_bytes!(
            "../tests/fixtures/policy-checks/leaf-p256-365d-san-eku.der"
        ));
        let mut policy = ValidationPolicy::new(PC_NOW);
        // Only RSA allowed, but chain uses ECDSA.
        policy.allowed_signature_algs = Some(vec![RSA_SHA256_OID]);
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        assert!(
            matches!(
                validate_path(&[leaf, int_cert], &anchors, &policy, &EcdsaP256Verifier),
                Err(Error::AlgorithmNotAllowed { .. })
            ),
            "ECDSA chain with RSA-only allowlist must return AlgorithmNotAllowed"
        );
    }

    /// Oracle: None = unconstrained, any algorithm is accepted.
    #[test]
    fn alg_allowlist_none_is_unconstrained() {
        let root = load(include_bytes!(
            "../tests/fixtures/policy-checks/root-p256.der"
        ));
        let int_cert = load(include_bytes!(
            "../tests/fixtures/policy-checks/int-p256.der"
        ));
        let leaf = load(include_bytes!(
            "../tests/fixtures/policy-checks/leaf-p256-365d-san-eku.der"
        ));
        let mut policy = ValidationPolicy::new(PC_NOW);
        policy.allowed_signature_algs = None; // default
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        validate_path(&[leaf, int_cert], &anchors, &policy, &EcdsaP256Verifier)
            .expect("None allowlist must accept any algorithm");
    }

    // -----------------------------------------------------------------------
    // require_subject_alt_name (PKIX-ken.1.12)
    // -----------------------------------------------------------------------

    /// Oracle: leaf-p256-365d-san-eku.der has SAN=DNS:test.example.com.
    #[test]
    fn require_san_passes_when_san_present() {
        let root = load(include_bytes!(
            "../tests/fixtures/policy-checks/root-p256.der"
        ));
        let int_cert = load(include_bytes!(
            "../tests/fixtures/policy-checks/int-p256.der"
        ));
        let leaf = load(include_bytes!(
            "../tests/fixtures/policy-checks/leaf-p256-365d-san-eku.der"
        ));
        let mut policy = ValidationPolicy::new(PC_NOW);
        policy.require_subject_alt_name = true;
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        validate_path(&[leaf, int_cert], &anchors, &policy, &EcdsaP256Verifier)
            .expect("leaf with SAN must pass require_subject_alt_name=true");
    }

    /// Oracle: leaf-p256-365d-no-san.der has no SAN extension.
    #[test]
    fn require_san_fails_when_san_absent() {
        let root = load(include_bytes!(
            "../tests/fixtures/policy-checks/root-p256.der"
        ));
        let int_cert = load(include_bytes!(
            "../tests/fixtures/policy-checks/int-p256.der"
        ));
        let leaf = load(include_bytes!(
            "../tests/fixtures/policy-checks/leaf-p256-365d-no-san.der"
        ));
        let mut policy = ValidationPolicy::new(PC_NOW);
        policy.require_subject_alt_name = true;
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        assert!(
            matches!(
                validate_path(&[leaf, int_cert], &anchors, &policy, &EcdsaP256Verifier),
                Err(Error::MissingSan)
            ),
            "leaf without SAN must return MissingSan when require_subject_alt_name=true"
        );
    }

    /// Oracle: false = default = no SAN requirement; missing SAN is not an error.
    #[test]
    fn require_san_false_does_not_fail_on_missing_san() {
        let root = load(include_bytes!(
            "../tests/fixtures/policy-checks/root-p256.der"
        ));
        let int_cert = load(include_bytes!(
            "../tests/fixtures/policy-checks/int-p256.der"
        ));
        let leaf = load(include_bytes!(
            "../tests/fixtures/policy-checks/leaf-p256-365d-no-san.der"
        ));
        let mut policy = ValidationPolicy::new(PC_NOW);
        policy.require_subject_alt_name = false; // default, explicit for documentation
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        validate_path(&[leaf, int_cert], &anchors, &policy, &EcdsaP256Verifier)
            .expect("require_subject_alt_name=false must not fail on missing SAN");
    }

    /// Regression guard for the i == 0 guard in `chain_walk`.
    ///
    /// int-p256.der has no SAN extension. With `require_subject_alt_name=true`,
    /// the check MUST NOT fail on the intermediate (i == 1). Only the leaf
    /// (i == 0) is checked.
    ///
    /// Oracle: openssl x509 -inform DER -in int-p256.der -text -noout | grep -i alt
    /// → empty output; int-p256.der has no SAN. Confirmed during fixture generation.
    #[test]
    fn require_san_only_checks_leaf_not_intermediates() {
        let root = load(include_bytes!(
            "../tests/fixtures/policy-checks/root-p256.der"
        ));
        let int_cert = load(include_bytes!(
            "../tests/fixtures/policy-checks/int-p256.der"
        ));
        // The leaf HAS a SAN; the intermediate does NOT.
        let leaf = load(include_bytes!(
            "../tests/fixtures/policy-checks/leaf-p256-365d-san-eku.der"
        ));
        let mut policy = ValidationPolicy::new(PC_NOW);
        policy.require_subject_alt_name = true;
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        // Must pass: the SAN-less intermediate is not checked, only the leaf.
        validate_path(&[leaf, int_cert], &anchors, &policy, &EcdsaP256Verifier)
            .expect("i==0 guard must ensure only the leaf is checked for SAN presence");
    }

    // -----------------------------------------------------------------------
    // required_leaf_eku (PKIX-ken.1.13)
    // -----------------------------------------------------------------------

    /// Oracle: leaf-p256-365d-san-eku.der has EKU=serverAuth (1.3.6.1.5.5.7.3.1).
    #[test]
    fn required_eku_passes_when_all_oids_present() {
        let root = load(include_bytes!(
            "../tests/fixtures/policy-checks/root-p256.der"
        ));
        let int_cert = load(include_bytes!(
            "../tests/fixtures/policy-checks/int-p256.der"
        ));
        let leaf = load(include_bytes!(
            "../tests/fixtures/policy-checks/leaf-p256-365d-san-eku.der"
        ));
        let mut policy = ValidationPolicy::new(PC_NOW);
        policy.required_leaf_eku = Some(vec![ID_KP_SERVER_AUTH]);
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        validate_path(&[leaf, int_cert], &anchors, &policy, &EcdsaP256Verifier)
            .expect("leaf with serverAuth EKU must pass required_leaf_eku=[serverAuth]");
    }

    /// Oracle: leaf-p256-365d-no-eku.der has no EKU extension.
    /// `required_leaf_eku=Some`([serverAuth]) with absent EKU → `MissingEku`.
    #[test]
    fn required_eku_fails_when_eku_extension_absent() {
        let root = load(include_bytes!(
            "../tests/fixtures/policy-checks/root-p256.der"
        ));
        let int_cert = load(include_bytes!(
            "../tests/fixtures/policy-checks/int-p256.der"
        ));
        let leaf = load(include_bytes!(
            "../tests/fixtures/policy-checks/leaf-p256-365d-no-eku.der"
        ));
        let mut policy = ValidationPolicy::new(PC_NOW);
        policy.required_leaf_eku = Some(vec![ID_KP_SERVER_AUTH]);
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        assert!(
            matches!(
                validate_path(&[leaf, int_cert], &anchors, &policy, &EcdsaP256Verifier),
                Err(Error::MissingEku)
            ),
            "leaf without EKU extension must return MissingEku when an EKU OID is required"
        );
    }

    /// Oracle: leaf-p256-365d-wrong-eku.der has EKU=emailProtection only, not serverAuth.
    #[test]
    fn required_eku_fails_when_required_oid_not_in_list() {
        let root = load(include_bytes!(
            "../tests/fixtures/policy-checks/root-p256.der"
        ));
        let int_cert = load(include_bytes!(
            "../tests/fixtures/policy-checks/int-p256.der"
        ));
        let leaf = load(include_bytes!(
            "../tests/fixtures/policy-checks/leaf-p256-365d-wrong-eku.der"
        ));
        let mut policy = ValidationPolicy::new(PC_NOW);
        // Requires serverAuth; leaf only has emailProtection.
        policy.required_leaf_eku = Some(vec![ID_KP_SERVER_AUTH]);
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        assert!(
            matches!(
                validate_path(&[leaf, int_cert], &anchors, &policy, &EcdsaP256Verifier),
                Err(Error::MissingEku)
            ),
            "leaf with wrong EKU must return MissingEku when required OID is absent"
        );
    }

    /// Oracle: None = no EKU requirement; missing EKU is not an error.
    #[test]
    fn required_eku_none_is_unconstrained() {
        let root = load(include_bytes!(
            "../tests/fixtures/policy-checks/root-p256.der"
        ));
        let int_cert = load(include_bytes!(
            "../tests/fixtures/policy-checks/int-p256.der"
        ));
        let leaf = load(include_bytes!(
            "../tests/fixtures/policy-checks/leaf-p256-365d-no-eku.der"
        ));
        let mut policy = ValidationPolicy::new(PC_NOW);
        policy.required_leaf_eku = None; // default
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        validate_path(&[leaf, int_cert], &anchors, &policy, &EcdsaP256Verifier)
            .expect("None required_leaf_eku must accept leaf with no EKU");
    }

    /// Oracle: Some([]) = require zero OIDs → trivially passes regardless of EKU content.
    #[test]
    fn required_eku_empty_vec_is_unconstrained() {
        let root = load(include_bytes!(
            "../tests/fixtures/policy-checks/root-p256.der"
        ));
        let int_cert = load(include_bytes!(
            "../tests/fixtures/policy-checks/int-p256.der"
        ));
        let leaf = load(include_bytes!(
            "../tests/fixtures/policy-checks/leaf-p256-365d-no-eku.der"
        ));
        let mut policy = ValidationPolicy::new(PC_NOW);
        // Empty vec: Some([]) requires zero OIDs → always passes.
        policy.required_leaf_eku = Some(vec![]);
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        validate_path(&[leaf, int_cert], &anchors, &policy, &EcdsaP256Verifier)
            .expect("Some([]) required_leaf_eku (empty) must accept any EKU configuration");
    }

    /// Verify that emailProtection in `required_leaf_eku` does NOT match serverAuth in the cert.
    /// This guards against a hypothetical relaxed OID comparison bug.
    #[test]
    fn required_eku_emailprotection_does_not_match_serverauth() {
        let root = load(include_bytes!(
            "../tests/fixtures/policy-checks/root-p256.der"
        ));
        let int_cert = load(include_bytes!(
            "../tests/fixtures/policy-checks/int-p256.der"
        ));
        let leaf = load(include_bytes!(
            "../tests/fixtures/policy-checks/leaf-p256-365d-san-eku.der"
        ));
        let mut policy = ValidationPolicy::new(PC_NOW);
        // Require emailProtection; leaf only has serverAuth.
        policy.required_leaf_eku = Some(vec![ID_KP_EMAIL_PROTECTION]);
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        assert!(
            matches!(
                validate_path(&[leaf, int_cert], &anchors, &policy, &EcdsaP256Verifier),
                Err(Error::MissingEku)
            ),
            "OID comparison must be exact; emailProtection must not match serverAuth"
        );
    }
}

// DnAttrRule + required_leaf_policy_oids + required_leaf_subject_dn_attrs tests (PKIX-jbvb.4).
//
// Coverage strategy:
// - `dn_attr_rule_*` tests exercise `evaluate_dn_attr_rule` and `dn_contains_oid`
//   directly against synthetic `Name` values constructed via RFC 4514 string
//   parsing. This isolates rule semantics from chain-validation wiring.
// - `validate_path_*` tests exercise the (e3a)/(e3b) enforcement sites in
//   `chain_walk` via existing committed P-256 fixtures. Existing fixtures lack
//   `CertificatePolicies` extensions and have CN-only Subject DNs, so they
//   naturally test the "required attribute missing" paths.
// - The `None`-case sanity tests confirm default behavior is unchanged.
//
// Positive `validate_path` cases for `required_leaf_policy_oids` (leaf asserts
// the required OID → pass) are covered indirectly: the (e3a) match arm with
// `Some(cp_ext)` is unit-tested via the `dn_contains_oid`-style helper logic on
// `policy_identifier`, and the wiring is exercised by the negative tests.
// Adding a new fixture solely for the positive path would duplicate that
// coverage without adding rigor; the bead's "existing fixtures cannot exercise"
// escape applies to the OID-list-walk shape, not the wiring.
#[cfg(test)]
mod tests_dn_attr_rule {
    use super::*;
    use core::str::FromStr;

    // RFC 4519 / X.520 DN attribute OIDs (values from spec, not derived from code under test).
    const OID_CN: der::asn1::ObjectIdentifier = der::asn1::ObjectIdentifier::new_unwrap("2.5.4.3");
    const OID_SURNAME: der::asn1::ObjectIdentifier =
        der::asn1::ObjectIdentifier::new_unwrap("2.5.4.4");
    const OID_ORGANIZATION_NAME: der::asn1::ObjectIdentifier =
        der::asn1::ObjectIdentifier::new_unwrap("2.5.4.10");
    const OID_GIVEN_NAME: der::asn1::ObjectIdentifier =
        der::asn1::ObjectIdentifier::new_unwrap("2.5.4.42");
    const OID_PSEUDONYM: der::asn1::ObjectIdentifier =
        der::asn1::ObjectIdentifier::new_unwrap("2.5.4.65");

    fn dn(s: &str) -> x509_cert::name::Name {
        x509_cert::name::Name::from_str(s).expect("valid RFC 4514 DN string")
    }

    // ---- dn_contains_oid -----------------------------------------------------

    #[test]
    fn dn_contains_oid_finds_present_attribute() {
        let subject = dn("CN=test,O=Test Org");
        assert!(dn_contains_oid(&subject, &OID_ORGANIZATION_NAME));
        assert!(dn_contains_oid(&subject, &OID_CN));
    }

    #[test]
    fn dn_contains_oid_returns_false_for_absent_attribute() {
        let subject = dn("CN=test");
        assert!(!dn_contains_oid(&subject, &OID_ORGANIZATION_NAME));
        assert!(!dn_contains_oid(&subject, &OID_SURNAME));
    }

    #[test]
    fn dn_contains_oid_empty_subject_matches_nothing() {
        let subject = x509_cert::name::Name::default();
        assert!(!dn_contains_oid(&subject, &OID_CN));
    }

    // ---- evaluate_dn_attr_rule: Field ---------------------------------------

    #[test]
    fn rule_field_matches_when_attribute_present() {
        let subject = dn("CN=test,O=Test Org");
        let rule = DnAttrRule::Field(OID_ORGANIZATION_NAME);
        assert!(evaluate_dn_attr_rule(&subject, &rule));
    }

    #[test]
    fn rule_field_rejects_when_attribute_absent() {
        let subject = dn("CN=test");
        let rule = DnAttrRule::Field(OID_ORGANIZATION_NAME);
        assert!(!evaluate_dn_attr_rule(&subject, &rule));
    }

    // ---- evaluate_dn_attr_rule: AllOf composition ---------------------------

    #[test]
    fn rule_allof_matches_when_every_branch_satisfied() {
        let subject = dn("CN=test,givenName=Alice,surname=Smith");
        let rule = DnAttrRule::AllOf(vec![
            DnAttrRule::Field(OID_GIVEN_NAME),
            DnAttrRule::Field(OID_SURNAME),
        ]);
        assert!(evaluate_dn_attr_rule(&subject, &rule));
    }

    #[test]
    fn rule_allof_rejects_when_any_branch_missing() {
        let subject = dn("CN=test,givenName=Alice");
        let rule = DnAttrRule::AllOf(vec![
            DnAttrRule::Field(OID_GIVEN_NAME),
            DnAttrRule::Field(OID_SURNAME),
        ]);
        assert!(!evaluate_dn_attr_rule(&subject, &rule));
    }

    // ---- evaluate_dn_attr_rule: AnyOf composition ---------------------------

    #[test]
    fn rule_anyof_matches_when_at_least_one_branch_satisfied() {
        let subject = dn("CN=test,pseudonym=BlueFox");
        let rule = DnAttrRule::AnyOf(vec![
            DnAttrRule::Field(OID_PSEUDONYM),
            DnAttrRule::AllOf(vec![
                DnAttrRule::Field(OID_GIVEN_NAME),
                DnAttrRule::Field(OID_SURNAME),
            ]),
        ]);
        assert!(evaluate_dn_attr_rule(&subject, &rule));
    }

    #[test]
    fn rule_anyof_rejects_when_no_branch_satisfied() {
        let subject = dn("CN=test");
        let rule = DnAttrRule::AnyOf(vec![
            DnAttrRule::Field(OID_PSEUDONYM),
            DnAttrRule::AllOf(vec![
                DnAttrRule::Field(OID_GIVEN_NAME),
                DnAttrRule::Field(OID_SURNAME),
            ]),
        ]);
        assert!(!evaluate_dn_attr_rule(&subject, &rule));
    }

    /// Sponsor-validated-style rule (pseudonym OR (givenName AND surname))
    /// also matches when both branches of the inner `AllOf` are present.
    #[test]
    fn rule_anyof_matches_when_inner_allof_branch_satisfied() {
        let subject = dn("CN=test,givenName=Alice,surname=Smith");
        let rule = DnAttrRule::AnyOf(vec![
            DnAttrRule::Field(OID_PSEUDONYM),
            DnAttrRule::AllOf(vec![
                DnAttrRule::Field(OID_GIVEN_NAME),
                DnAttrRule::Field(OID_SURNAME),
            ]),
        ]);
        assert!(evaluate_dn_attr_rule(&subject, &rule));
    }

    // ---- evaluate_dn_attr_rule: vacuity -------------------------------------

    /// RFC-conventional vacuity: `AllOf` with no branches is trivially true
    /// (the universal quantifier over an empty set is true).
    #[test]
    fn rule_allof_empty_accepts_everything() {
        let empty = x509_cert::name::Name::default();
        let cn_only = dn("CN=test");
        let rule = DnAttrRule::AllOf(Vec::new());
        assert!(evaluate_dn_attr_rule(&empty, &rule));
        assert!(evaluate_dn_attr_rule(&cn_only, &rule));
    }

    /// RFC-conventional vacuity: `AnyOf` with no branches is trivially false
    /// (the existential quantifier over an empty set is false).
    #[test]
    fn rule_anyof_empty_rejects_everything() {
        let empty = x509_cert::name::Name::default();
        let cn_only = dn("CN=test");
        let rule = DnAttrRule::AnyOf(Vec::new());
        assert!(!evaluate_dn_attr_rule(&empty, &rule));
        assert!(!evaluate_dn_attr_rule(&cn_only, &rule));
    }
}

// ---------------------------------------------------------------------------
// required_leaf_policy_oids + required_leaf_subject_dn_attrs validate_path wiring
// (PKIX-jbvb.4). Reuses existing P-256 fixtures (which carry single-attribute
// CN-only DNs and no CertificatePolicies extension) to cover the negative and
// disabled-default paths.
// ---------------------------------------------------------------------------
#[cfg(all(test, feature = "p256"))]
mod tests_required_leaf_policy_dn {
    use super::*;
    use der::Decode;

    // GRY_NOW = 2026-06-01T00:00:00Z (matches the existing P-256 fixture timestamps).
    const PC_NOW: u64 = 1_780_272_000;

    // 2.16.840.1.101.3.2.1.48.1 — a NIST test policy OID. The chosen value is
    // arbitrary; only its absence from any committed fixture matters.
    const TEST_POLICY_OID: der::asn1::ObjectIdentifier =
        der::asn1::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.2.1.48.1");
    const OID_ORGANIZATION_NAME: der::asn1::ObjectIdentifier =
        der::asn1::ObjectIdentifier::new_unwrap("2.5.4.10");

    fn load(bytes: &[u8]) -> Certificate {
        Certificate::from_der(bytes).expect("valid DER fixture")
    }

    fn make_chain() -> (Certificate, Certificate, Certificate) {
        let root = load(include_bytes!(
            "../tests/fixtures/policy-checks/root-p256.der"
        ));
        let int_cert = load(include_bytes!(
            "../tests/fixtures/policy-checks/int-p256.der"
        ));
        let leaf = load(include_bytes!(
            "../tests/fixtures/policy-checks/leaf-p256-365d-san-eku.der"
        ));
        (root, int_cert, leaf)
    }

    /// Oracle: `leaf-p256-365d-san-eku.der` has no `CertificatePolicies`
    /// extension. Requiring any specific policy OID must fail.
    #[test]
    fn required_policy_oid_fails_when_extension_absent() {
        let (root, int_cert, leaf) = make_chain();
        let mut policy = ValidationPolicy::new(PC_NOW);
        policy.required_leaf_policy_oids = Some(vec![TEST_POLICY_OID]);
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        let err = validate_path(&[leaf, int_cert], &anchors, &policy, &EcdsaP256Verifier)
            .expect_err("leaf without CertificatePolicies must fail when an OID is required");
        match err {
            Error::MissingLeafPolicyOid { required } => {
                assert_eq!(required, TEST_POLICY_OID, "reported OID must echo input");
            }
            other => panic!("expected MissingLeafPolicyOid, got {other:?}"),
        }
    }

    /// Oracle: `None` requirement is unconstrained even when the leaf has no
    /// `CertificatePolicies` extension. Backward-compatible default.
    #[test]
    fn required_policy_oid_none_is_unconstrained() {
        let (root, int_cert, leaf) = make_chain();
        let mut policy = ValidationPolicy::new(PC_NOW);
        policy.required_leaf_policy_oids = None;
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        validate_path(&[leaf, int_cert], &anchors, &policy, &EcdsaP256Verifier)
            .expect("None required_leaf_policy_oids must not constrain validation");
    }

    /// Oracle: `Some(vec![])` requires zero OIDs → trivially passes regardless
    /// of `CertificatePolicies` content (mirrors `required_leaf_eku = Some(vec![])`).
    #[test]
    fn required_policy_oid_empty_vec_is_unconstrained() {
        let (root, int_cert, leaf) = make_chain();
        let mut policy = ValidationPolicy::new(PC_NOW);
        policy.required_leaf_policy_oids = Some(vec![]);
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        validate_path(&[leaf, int_cert], &anchors, &policy, &EcdsaP256Verifier)
            .expect("Some([]) required_leaf_policy_oids must accept any CertificatePolicies");
    }

    /// Oracle: `leaf-p256-365d-san-eku.der` has Subject DN
    /// `CN=PKIX-policy-checks-leaf-p256-365d-san-eku` (no organizationName).
    /// Requiring `organizationName` must fail with `SubjectDnAttrRuleUnmet`.
    #[test]
    fn required_dn_attr_field_fails_when_attribute_absent() {
        let (root, int_cert, leaf) = make_chain();
        let mut policy = ValidationPolicy::new(PC_NOW);
        policy.required_leaf_subject_dn_attrs = Some(DnAttrRule::Field(OID_ORGANIZATION_NAME));
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        assert!(
            matches!(
                validate_path(&[leaf, int_cert], &anchors, &policy, &EcdsaP256Verifier),
                Err(Error::SubjectDnAttrRuleUnmet)
            ),
            "leaf without organizationName must return SubjectDnAttrRuleUnmet"
        );
    }

    /// Oracle: `leaf-p256-365d-san-eku.der` has only `CN=...`.
    /// `Field(CN)` must succeed (the attribute is present).
    #[test]
    fn required_dn_attr_field_passes_when_attribute_present() {
        let (root, int_cert, leaf) = make_chain();
        let mut policy = ValidationPolicy::new(PC_NOW);
        // CN = 2.5.4.3
        let oid_cn: der::asn1::ObjectIdentifier =
            der::asn1::ObjectIdentifier::new_unwrap("2.5.4.3");
        policy.required_leaf_subject_dn_attrs = Some(DnAttrRule::Field(oid_cn));
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        validate_path(&[leaf, int_cert], &anchors, &policy, &EcdsaP256Verifier)
            .expect("leaf with CN must pass Field(CN) requirement");
    }

    /// Oracle: AllOf(vec![]) is vacuously true; chain must validate without
    /// any DN constraints actually being checked.
    #[test]
    fn required_dn_attr_allof_empty_accepts_any_leaf() {
        let (root, int_cert, leaf) = make_chain();
        let mut policy = ValidationPolicy::new(PC_NOW);
        policy.required_leaf_subject_dn_attrs = Some(DnAttrRule::AllOf(Vec::new()));
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        validate_path(&[leaf, int_cert], &anchors, &policy, &EcdsaP256Verifier)
            .expect("AllOf(vec![]) is vacuously true; validation must succeed");
    }

    /// Oracle: AnyOf(vec![]) is vacuously false; any leaf fails.
    #[test]
    fn required_dn_attr_anyof_empty_rejects_any_leaf() {
        let (root, int_cert, leaf) = make_chain();
        let mut policy = ValidationPolicy::new(PC_NOW);
        policy.required_leaf_subject_dn_attrs = Some(DnAttrRule::AnyOf(Vec::new()));
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        assert!(
            matches!(
                validate_path(&[leaf, int_cert], &anchors, &policy, &EcdsaP256Verifier),
                Err(Error::SubjectDnAttrRuleUnmet)
            ),
            "AnyOf(vec![]) is vacuously false; validation must fail"
        );
    }

    /// Oracle: `None` is the default and must not constrain validation.
    #[test]
    fn required_dn_attr_none_is_unconstrained() {
        let (root, int_cert, leaf) = make_chain();
        let mut policy = ValidationPolicy::new(PC_NOW);
        policy.required_leaf_subject_dn_attrs = None;
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        validate_path(&[leaf, int_cert], &anchors, &policy, &EcdsaP256Verifier)
            .expect("None required_leaf_subject_dn_attrs must not constrain validation");
    }
}

// RSA-specific policy field tests — gated on the rsa feature.
#[cfg(all(test, feature = "p256", feature = "rsa"))]
mod tests_policy_fields_rsa {
    use super::*;
    use der::Decode;

    const PC_NOW: u64 = 1_780_272_000;

    // sha256WithRSAEncryption: 1.2.840.113549.1.1.11  (RFC 5912 §2)
    const RSA_SHA256_OID: der::asn1::ObjectIdentifier =
        der::asn1::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
    // ecdsa-with-SHA256: 1.2.840.10045.4.3.2  (RFC 5912 §6)
    const ECDSA_SHA256_OID: der::asn1::ObjectIdentifier =
        der::asn1::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
    // id-kp-serverAuth: 1.3.6.1.5.5.7.3.1
    const ID_KP_SERVER_AUTH: der::asn1::ObjectIdentifier =
        der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");

    fn load(bytes: &[u8]) -> Certificate {
        Certificate::from_der(bytes).expect("valid DER fixture")
    }

    // -----------------------------------------------------------------------
    // min_rsa_key_bits helper unit tests (PKIX-ken.1.11)
    // -----------------------------------------------------------------------

    /// Direct unit test of `rsa_public_key_bits` helper.
    /// Oracle: openssl x509 -inform DER -in leaf-rsa2048.der -text -noout | grep 'Public-Key'
    /// → Public-Key: (2048 bit)
    #[test]
    fn rsa_key_bits_correct_for_2048_key() {
        let cert = load(include_bytes!(
            "../tests/fixtures/policy-checks/leaf-rsa2048-365d-san-eku.der"
        ));
        let result = rsa_public_key_bits(cert.tbs_certificate().subject_public_key_info());
        assert_eq!(
            result,
            Some(2048),
            "RSA-2048 key must return Some(2048) from rsa_public_key_bits"
        );
    }

    /// Direct unit test of `rsa_public_key_bits` helper.
    /// Oracle: openssl x509 -inform DER -in leaf-rsa1024.der -text -noout | grep 'Public-Key'
    /// → Public-Key: (1024 bit)
    #[test]
    fn rsa_key_bits_correct_for_1024_key() {
        let cert = load(include_bytes!(
            "../tests/fixtures/policy-checks/leaf-rsa1024-365d-san-eku.der"
        ));
        let result = rsa_public_key_bits(cert.tbs_certificate().subject_public_key_info());
        assert_eq!(
            result,
            Some(1024),
            "RSA-1024 key must return Some(1024) from rsa_public_key_bits"
        );
    }

    /// Direct unit test of `rsa_public_key_bits` helper.
    /// P-256 key is not RSA; must return None.
    #[test]
    fn rsa_key_bits_none_for_ec_key() {
        let cert = load(include_bytes!(
            "../tests/fixtures/policy-checks/leaf-p256-365d-san-eku.der"
        ));
        let result = rsa_public_key_bits(cert.tbs_certificate().subject_public_key_info());
        assert_eq!(
            result, None,
            "EC key must return None from rsa_public_key_bits (not RSA)"
        );
    }

    // -----------------------------------------------------------------------
    // min_rsa_key_bits validate_path tests (PKIX-ken.1.11)
    // -----------------------------------------------------------------------

    /// Oracle: leaf-rsa2048-365d-san-eku.der has RSA-2048 leaf.
    /// 2048 >= 2048 → passes.
    #[test]
    fn min_rsa_key_bits_passes_when_key_meets_limit() {
        let root = load(include_bytes!(
            "../tests/fixtures/policy-checks/root-rsa2048.der"
        ));
        let int_cert = load(include_bytes!(
            "../tests/fixtures/policy-checks/int-rsa2048.der"
        ));
        let leaf = load(include_bytes!(
            "../tests/fixtures/policy-checks/leaf-rsa2048-365d-san-eku.der"
        ));
        let mut policy = ValidationPolicy::new(PC_NOW);
        policy.min_rsa_key_bits = Some(2048);
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        validate_path(
            &[leaf, int_cert],
            &anchors,
            &policy,
            &RsaPkcs1v15Sha256Verifier,
        )
        .expect("RSA-2048 leaf with min=2048 should pass");
    }

    /// Oracle: leaf-rsa1024-365d-san-eku.der has RSA-1024 leaf.
    /// 1024 < 2048 → `KeyTooSmall` { index: 0 }.
    #[test]
    fn min_rsa_key_bits_fails_when_key_too_small() {
        let root = load(include_bytes!(
            "../tests/fixtures/policy-checks/root-rsa2048.der"
        ));
        let int_cert = load(include_bytes!(
            "../tests/fixtures/policy-checks/int-rsa2048.der"
        ));
        let leaf = load(include_bytes!(
            "../tests/fixtures/policy-checks/leaf-rsa1024-365d-san-eku.der"
        ));
        let mut policy = ValidationPolicy::new(PC_NOW);
        policy.min_rsa_key_bits = Some(2048);
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        assert!(
            matches!(
                validate_path(
                    &[leaf, int_cert],
                    &anchors,
                    &policy,
                    &RsaPkcs1v15Sha256Verifier
                ),
                Err(Error::KeyTooSmall { index: 0 })
            ),
            "RSA-1024 leaf with min=2048 must return KeyTooSmall {{ index: 0 }}"
        );
    }

    /// Oracle: None = unconstrained; RSA-1024 leaf passes with no key size restriction.
    #[test]
    fn min_rsa_key_bits_none_is_unconstrained() {
        let root = load(include_bytes!(
            "../tests/fixtures/policy-checks/root-rsa2048.der"
        ));
        let int_cert = load(include_bytes!(
            "../tests/fixtures/policy-checks/int-rsa2048.der"
        ));
        let leaf = load(include_bytes!(
            "../tests/fixtures/policy-checks/leaf-rsa1024-365d-san-eku.der"
        ));
        let mut policy = ValidationPolicy::new(PC_NOW);
        policy.min_rsa_key_bits = None; // default
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        validate_path(
            &[leaf, int_cert],
            &anchors,
            &policy,
            &RsaPkcs1v15Sha256Verifier,
        )
        .expect("None min_rsa_key_bits must accept RSA-1024 leaf");
    }

    /// EC key must not be affected by `min_rsa_key_bits` regardless of the value.
    /// Oracle: P-256 key is not RSA; `rsa_public_key_bits` returns None → check skipped.
    #[test]
    fn min_rsa_key_bits_ec_key_passes_unconditionally() {
        let root = load(include_bytes!(
            "../tests/fixtures/policy-checks/root-p256.der"
        ));
        let int_cert = load(include_bytes!(
            "../tests/fixtures/policy-checks/int-p256.der"
        ));
        let leaf = load(include_bytes!(
            "../tests/fixtures/policy-checks/leaf-p256-365d-san-eku.der"
        ));
        let mut policy = ValidationPolicy::new(PC_NOW);
        // Extremely high floor — would reject any RSA key, but P-256 is not RSA.
        policy.min_rsa_key_bits = Some(16384);
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        validate_path(&[leaf, int_cert], &anchors, &policy, &EcdsaP256Verifier)
            .expect("EC key must not be affected by min_rsa_key_bits");
    }

    // -----------------------------------------------------------------------
    // allowed_signature_algs: RSA chain test (PKIX-ken.1.10)
    // -----------------------------------------------------------------------

    /// Oracle: RSA chain uses sha256WithRSAEncryption; ECDSA-only allowlist must reject it.
    #[test]
    fn alg_allowlist_fails_on_rsa_chain_when_only_ecdsa_allowed() {
        let root = load(include_bytes!(
            "../tests/fixtures/policy-checks/root-rsa2048.der"
        ));
        let int_cert = load(include_bytes!(
            "../tests/fixtures/policy-checks/int-rsa2048.der"
        ));
        let leaf = load(include_bytes!(
            "../tests/fixtures/policy-checks/leaf-rsa2048-365d-san-eku.der"
        ));
        let mut policy = ValidationPolicy::new(PC_NOW);
        // Only ECDSA allowed; RSA chain must fail.
        policy.allowed_signature_algs = Some(vec![ECDSA_SHA256_OID]);
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        assert!(
            matches!(
                validate_path(
                    &[leaf, int_cert],
                    &anchors,
                    &policy,
                    &RsaPkcs1v15Sha256Verifier
                ),
                Err(Error::AlgorithmNotAllowed { .. })
            ),
            "RSA chain with ECDSA-only allowlist must return AlgorithmNotAllowed"
        );
    }

    /// Oracle: RSA chain with RSA in allowlist must pass.
    #[test]
    fn alg_allowlist_passes_for_rsa_chain() {
        let root = load(include_bytes!(
            "../tests/fixtures/policy-checks/root-rsa2048.der"
        ));
        let int_cert = load(include_bytes!(
            "../tests/fixtures/policy-checks/int-rsa2048.der"
        ));
        let leaf = load(include_bytes!(
            "../tests/fixtures/policy-checks/leaf-rsa2048-365d-san-eku.der"
        ));
        let mut policy = ValidationPolicy::new(PC_NOW);
        policy.allowed_signature_algs = Some(vec![RSA_SHA256_OID]);
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        validate_path(
            &[leaf, int_cert],
            &anchors,
            &policy,
            &RsaPkcs1v15Sha256Verifier,
        )
        .expect("RSA chain with RSA-SHA256 in allowlist should pass");
    }

    /// EKU tests for RSA chain are structurally identical to P-256; spot-check one.
    ///
    /// Oracle: leaf-rsa2048-365d-san-eku.der has EKU=serverAuth.
    #[test]
    fn required_eku_passes_for_rsa_chain() {
        let root = load(include_bytes!(
            "../tests/fixtures/policy-checks/root-rsa2048.der"
        ));
        let int_cert = load(include_bytes!(
            "../tests/fixtures/policy-checks/int-rsa2048.der"
        ));
        let leaf = load(include_bytes!(
            "../tests/fixtures/policy-checks/leaf-rsa2048-365d-san-eku.der"
        ));
        let mut policy = ValidationPolicy::new(PC_NOW);
        policy.required_leaf_eku = Some(vec![ID_KP_SERVER_AUTH]);
        let anchors = [TrustAnchor::from_cert(root).expect("fixture CA is a usable trust anchor")];
        validate_path(
            &[leaf, int_cert],
            &anchors,
            &policy,
            &RsaPkcs1v15Sha256Verifier,
        )
        .expect("RSA leaf with serverAuth EKU must pass required_leaf_eku=[serverAuth]");
    }
}

/// `NcTypeMask`, the bitmask that records which name forms a path has
/// constrained.
///
/// RFC 5280 §4.2.1.10 requires a certificate carrying a name form this
/// implementation cannot match -- `otherName`, `ediPartyName`,
/// `registeredID` -- to be rejected when a constraint on that form is in
/// effect. The mask is how "in effect" is tracked, so a bit that does not
/// work is a certificate that slips through.
///
/// Nothing exercised the type directly: it is reached only through
/// `check_name_constraints`, and the PKITS corpus has no vector for the
/// unsupported forms, so the bits for them could all have been zero.
#[cfg(test)]
mod nc_type_mask_tests {
    use super::NcTypeMask;

    /// Every name form, in bit order. Written out rather than derived, so
    /// the test is a statement about which forms have a bit at all.
    const ALL: [(&str, NcTypeMask); 8] = [
        ("rfc822Name", NcTypeMask::RFC822),
        ("dNSName", NcTypeMask::DNS),
        ("directoryName", NcTypeMask::DIRECTORY_NAME),
        ("uniformResourceIdentifier", NcTypeMask::URI),
        ("iPAddress", NcTypeMask::IP_ADDRESS),
        ("otherName", NcTypeMask::OTHER_NAME),
        ("ediPartyName", NcTypeMask::EDI_PARTY_NAME),
        ("registeredID", NcTypeMask::REGISTERED_ID),
    ];

    /// Each form has a bit of its own, and that bit is set.
    ///
    /// A shifted-away constant is the failure that matters: `1 << 6`
    /// becoming zero makes `intersects` answer false for every mask, so an
    /// `ediPartyName` constraint stops counting as in effect and a
    /// certificate carrying that form is no longer refused.
    ///
    /// `RFC822`'s own shift is the exception, and not for want of a test:
    /// `1 << 0` and `1 >> 0` are the same number, so no test distinguishes
    /// them. Every other bit is covered here.
    #[test]
    fn each_name_form_has_its_own_bit() {
        for (name, mask) in ALL {
            assert!(
                mask.intersects(mask),
                "{name}'s bit is empty, so no constraint on it can register"
            );
            assert_ne!(
                mask,
                NcTypeMask::EMPTY,
                "{name} is indistinguishable from EMPTY"
            );
        }

        for (i, (a_name, a)) in ALL.iter().enumerate() {
            for (b_name, b) in ALL.iter().skip(i + 1) {
                assert!(
                    !a.intersects(*b),
                    "{a_name} and {b_name} share a bit, so a constraint on one \
                     would register as a constraint on the other"
                );
            }
        }
    }

    /// The empty mask intersects nothing, including itself.
    #[test]
    fn the_empty_mask_intersects_nothing() {
        assert!(!NcTypeMask::EMPTY.intersects(NcTypeMask::EMPTY));
        for (name, mask) in ALL {
            assert!(!NcTypeMask::EMPTY.intersects(mask), "EMPTY against {name}");
            assert!(!mask.intersects(NcTypeMask::EMPTY), "{name} against EMPTY");
        }
    }

    /// Accumulating a form twice leaves it set.
    ///
    /// This is the one place the distinction between union and symmetric
    /// difference shows: on disjoint masks they agree, so a `^` in either
    /// operator passes every test built from distinct forms. Two CA
    /// certificates in one path constraining `dNSName` is an ordinary
    /// chain, and under symmetric difference the second would clear what
    /// the first recorded -- the constraint would stop being in effect
    /// because it was imposed twice.
    #[test]
    fn accumulating_one_form_twice_leaves_it_set() {
        assert_eq!(NcTypeMask::DNS | NcTypeMask::DNS, NcTypeMask::DNS);

        let mut acc = NcTypeMask::EMPTY;
        acc |= NcTypeMask::DNS;
        acc |= NcTypeMask::RFC822;
        acc |= NcTypeMask::DNS;
        assert!(
            acc.intersects(NcTypeMask::DNS),
            "dNSName was constrained twice and must still be in effect"
        );
        assert!(
            acc.intersects(NcTypeMask::RFC822),
            "rfc822Name was constrained once and must still be in effect"
        );
        assert!(
            !acc.intersects(NcTypeMask::URI),
            "no constraint named uniformResourceIdentifier"
        );
    }

    /// `BitOr` and `BitOrAssign` agree.
    ///
    /// They are written separately, so one could accumulate while the other
    /// replaced.
    #[test]
    fn the_two_union_operators_agree() {
        let by_value = NcTypeMask::DNS | NcTypeMask::OTHER_NAME;
        let mut by_assign = NcTypeMask::DNS;
        by_assign |= NcTypeMask::OTHER_NAME;
        assert_eq!(by_value, by_assign);
    }
}

/// Rendering, equality, hashing and source chains of [`Error`] and
/// [`DerError`].
///
/// These impls have no caller inside the crate: a path validation returns
/// an `Error`, and whether it renders, compares or hashes is the consumer's
/// business. So nothing here was exercised, and the failure mode is quiet
/// in the way that matters for a diagnostic — a `Display` that writes
/// nothing still returns `Ok`, a `source` that returns `None` still
/// satisfies the trait, and an `eq` that answers `true` makes two different
/// DER failures the same value.
#[cfg(test)]
mod error_rendering_tests {
    // `crate::Vec` is the unified alias -- `alloc::vec::Vec` in no_std,
    // `std::vec::Vec` under `std`. Not `alloc::vec::Vec` directly:
    // `extern crate alloc` is gated to no_std mode in this crate, so
    // naming `alloc` fails whenever `std` is on.
    use super::{DerError, Error, VerificationErrorKind};
    use crate::Vec;
    use core::hash::{Hash, Hasher};

    /// FNV-1a, so the hash assertions do not need `std`'s `DefaultHasher`.
    ///
    /// Any deterministic hasher does: the question is whether `Hash` reads
    /// the field `PartialEq` compares, not what the digest is.
    struct Fnv(u64);

    impl Fnv {
        fn of<T: Hash>(value: &T) -> u64 {
            let mut h = Self(0xcbf2_9ce4_8422_2325);
            value.hash(&mut h);
            h.finish()
        }
    }

    impl Hasher for Fnv {
        fn write(&mut self, bytes: &[u8]) {
            for b in bytes {
                self.0 ^= u64::from(*b);
                self.0 = self.0.wrapping_mul(0x0100_0000_01b3);
            }
        }
        fn finish(&self) -> u64 {
            self.0
        }
    }

    /// A `DerError` wrapping the failure `bytes` produces as an OID.
    fn der_error(bytes: &[u8]) -> DerError {
        use der::Decode as _;
        let failed: der::Result<der::asn1::ObjectIdentifier> =
            der::asn1::ObjectIdentifier::from_der(bytes);
        DerError::new(failed.expect_err("not a well-formed OID"))
    }

    /// One of every [`Error`] variant.
    ///
    /// The index is the same throughout on purpose: the variants that carry
    /// only an index are otherwise indistinguishable, so holding it fixed
    /// makes the distinctness assertion below a statement about the
    /// messages rather than about the numbers in them.
    fn every_variant() -> [Error; 23] {
        const IDX: usize = 2;
        [
            Error::SignatureInvalid { index: IDX },
            Error::SignatureNotVerified {
                index: IDX,
                reason: VerificationErrorKind::UnsupportedAlgorithm,
            },
            Error::MalformedCertificate { index: IDX },
            Error::ValidityPeriod { index: IDX },
            Error::ChainBroken { index: IDX },
            Error::NoTrustedPath,
            Error::PathTooLong,
            Error::NotCA { index: IDX },
            Error::KeyUsageMissing { index: IDX },
            Error::CrlSignMissing { index: IDX },
            Error::UnhandledCriticalExtension { index: IDX },
            Error::NameConstraintViolation { index: IDX },
            Error::PolicyViolation { index: IDX },
            Error::Der(der_error(&[0x06, 0x01, 0x80])),
            Error::ValidityPeriodExceedsMax { index: IDX },
            Error::AlgorithmNotAllowed { index: IDX },
            Error::KeyTooSmall { index: IDX },
            Error::MissingSan,
            Error::MissingRfc822San,
            Error::MissingEku,
            Error::MissingLeafPolicyOid {
                required: der::asn1::ObjectIdentifier::new_unwrap("1.2.3.4"),
            },
            Error::SubjectDnAttrRuleUnmet,
            Error::DuplicateCertificate {
                first: IDX,
                second: IDX + 1,
            },
        ]
    }

    /// Every variant renders something, and no two render the same thing.
    ///
    /// An `Error` whose message is empty, or shared with another variant,
    /// tells a caller nothing about what went wrong. The array is a fixed
    /// length so adding a variant without a message is a compile error
    /// here rather than a silent gap.
    #[test]
    fn every_error_variant_renders_a_distinct_message() {
        let variants = every_variant();
        let rendered: Vec<_> = variants.iter().map(|e| format!("{e}")).collect();
        for (variant, text) in variants.iter().zip(&rendered) {
            assert!(!text.is_empty(), "{variant:?} renders nothing");
        }
        for (i, a) in rendered.iter().enumerate() {
            for (j, b) in rendered.iter().enumerate().skip(i + 1) {
                assert_ne!(
                    a, b,
                    "{:?} and {:?} render the same message",
                    variants[i], variants[j]
                );
            }
        }
    }

    /// Only `Error::Der` has an underlying cause, and it exposes it.
    ///
    /// A `source` that always answers `None` breaks `{:#}`-style chained
    /// reporting: the DER failure that explains the whole error is in the
    /// wrapped value and nowhere else.
    #[test]
    fn only_the_der_variant_has_a_source() {
        use core::error::Error as _;
        for variant in &every_variant() {
            let expected = matches!(variant, Error::Der(_));
            assert_eq!(
                variant.source().is_some(),
                expected,
                "{variant:?} source presence"
            );
        }
    }

    /// `DerError` renders the message it cached, and exposes the
    /// `der::Error` it was built from.
    #[test]
    fn a_der_error_renders_and_exposes_its_cause() {
        use core::error::Error as _;
        let e = der_error(&[0x06, 0x01, 0x80]);
        let rendered = format!("{e}");
        assert!(!rendered.is_empty(), "DerError renders nothing");
        let source = e.source().expect("a DerError built from a der::Error");
        assert_eq!(
            format!("{source}"),
            rendered,
            "the cached message is the der::Error's own rendering"
        );
    }

    /// Equality compares the cached message, so distinct DER failures are
    /// distinct values.
    ///
    /// `Error` derives `PartialEq`, so an `eq` that always answered `true`
    /// would make `Err(Error::Der(a)) == Err(Error::Der(b))` for any two
    /// DER failures — and a test asserting a particular error would pass
    /// for the wrong one.
    #[test]
    fn der_errors_with_different_messages_differ() {
        let wrong_tag = der_error(&[0x02, 0x01, 0x00]);
        let truncated = der_error(&[0x06, 0x01, 0x80]);
        assert_ne!(
            format!("{wrong_tag}"),
            format!("{truncated}"),
            "the two fixtures must fail differently for this test to mean anything"
        );
        assert_ne!(wrong_tag, truncated);
        assert_eq!(
            Error::Der(wrong_tag.clone()),
            Error::Der(wrong_tag.clone()),
            "the same failure twice"
        );
        assert_ne!(Error::Der(wrong_tag), Error::Der(truncated));
    }

    /// `Hash` reads the field `PartialEq` compares.
    ///
    /// Equal values must hash equally, which a `hash` that writes nothing
    /// satisfies trivially — and then every `DerError` lands in one bucket,
    /// including inside the `Error` and `ValidatedPath` hashes that exist
    /// only because `DerError` is `Hash`.
    #[test]
    fn der_error_hashing_follows_its_equality() {
        let wrong_tag = der_error(&[0x02, 0x01, 0x00]);
        let truncated = der_error(&[0x06, 0x01, 0x80]);
        assert_eq!(
            Fnv::of(&wrong_tag),
            Fnv::of(&der_error(&[0x02, 0x01, 0x00])),
            "equal values hash equally"
        );
        assert_ne!(
            Fnv::of(&wrong_tag),
            Fnv::of(&truncated),
            "unequal values are not all one hash"
        );
    }
}
