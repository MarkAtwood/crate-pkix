# pkix-truststore

PEM/DER trust anchor loading for [`pkix-path`](https://docs.rs/pkix-path).

## Project stance: no baked-in trust data, no baked-in trust source

`pkix-truststore` ships **no compiled-in CA certificates** and **no built-in
knowledge of any platform trust store**. Trust data is deployment
configuration, not library content. The set of trust anchors a validator uses
is the most security-critical decision a deployment makes; bundling a snapshot
of the Mozilla CA list (or any other vendor's list) into a library version
pins that decision to the library's release cadence. That is the wrong
coupling.

This crate provides only the bytes-in, anchors-out plumbing.

## What this does

- Parse one or more PEM-encoded certificates into `LoadedAnchors`.
- Parse a single DER-encoded certificate into a `TrustAnchor`.
- Parse an iterator of DER blobs into `LoadedAnchors` — the canonical
  adapter entry point (see below).
- Convenience file-reading wrappers for the above.

A bundle loader returns `LoadedAnchors`, not a bare `Vec<TrustAnchor>`,
because a real trust bundle is not all usable anchors: a root with no
critical `BasicConstraints`, or one asserting `cA=FALSE`, cannot be one
(three of the 147 in Debian's `ca-certificates.crt` are refused on the
first ground at the time of writing). Each such certificate is named in
`LoadedAnchors::rejected`, with its input index and `pkix-path`'s reason,
and left out of `anchors`. The load does not fail: one non-conforming
root must not make the rest of the trust store unavailable. Callers
needing a clean bundle check `LoadedAnchors::is_clean`; callers that have
looked, or do not care, call `into_anchors()`.

It tolerates the real-world quirks of distro CA bundles:

- Multiple concatenated `-----BEGIN CERTIFICATE-----` blocks.
- OpenSSL `Subject:` / `Issuer:` / `Serial Number:` header lines between
  certs (Debian `ca-certificates.crt` format).
- Leading UTF-8 BOM.
- Mixed CRLF / LF line endings.
- Trailing whitespace after the last cert.

It rejects, deliberately:

- Unknown PEM labels (`PRIVATE KEY`, `X509 CRL`, …). PEM decoding is strict
  per RFC 7468.
- Trailing non-whitespace content after the last `-----END CERTIFICATE-----`.
  This matches the underlying `x509-cert::load_pem_chain` behaviour. Real
  distro bundles do not include such trailing content; if your producer does,
  strip it before calling.
- Empty input / input with zero `-----BEGIN CERTIFICATE-----` boundaries —
  `Error::NoCertificates`. An empty trust store is almost always a
  configuration mistake.

## API

```rust
use pkix_truststore::{
    from_pem, from_pem_file, from_der, from_der_iter, LoadedAnchors, TrustAnchor,
};

// From bytes already in memory.
let loaded: LoadedAnchors = from_pem(pem_bytes)?;
let one: TrustAnchor      = from_der(der_bytes)?;

// Each certificate that cannot be an anchor is named, not dropped.
for refusal in &loaded.rejected {
    eprintln!("certificate {} is not a usable anchor: {}", refusal.index, refusal.source);
}
let anchors: Vec<TrustAnchor> = loaded.into_anchors();

// From files.
let loaded = from_pem_file("/etc/ssl/certs/ca-certificates.crt")?;
let one    = from_der_file("/path/to/cert.der")?;

// From an iterator of DER blobs — the canonical adapter entry point.
let loaded = from_der_iter([der_blob_1.as_slice(), der_blob_2.as_slice()])?;
# Ok::<(), pkix_truststore::Error>(())
```

`TrustAnchor` is re-exported from `pkix-path` for ergonomics: consumers do not
need to import `pkix-path` separately just to name the type.

## Source coverage

Tier 1 (this crate) covers raw PEM/DER from memory or files.

Other sources are provided by opt-in adapter crates that produce DER bytes
and feed them to `from_der_iter`. The unifying currency is DER bytes; the
adapter handles whatever source-specific API (OS keychain, HSM, cloud KMS) is
needed to obtain them.

**Adapter crates that ship:**

- [`pkix-truststore-system`](../pkix-truststore-system) — OS-native trust
  stores. The `rustls-native-certs` analog, target-gated rather than
  feature-gated.
- [`pkix-truststore-pkcs11`](../pkix-truststore-pkcs11) — PKCS#11 tokens.
  See that crate for which tokens and HSMs it covers; the list used to be
  repeated here and the two copies had already drifted apart in both
  spelling and membership.

**Adapter crates plausible — file when there is concrete demand:**
cloud KMS (AWS / Azure / GCP), Vault PKI, NSS, EST, SCEP, CMP.

## Explicit non-goals

- **Compiled-in Mozilla CA bundle.** The `webpki-roots` model is rejected
  for this project. If a Mozilla snapshot is needed, it lives in a separate
  crate or as build-time data the consumer supplies.
- **Per-anchor trust policy.** NSS-style trust flags ("trusted for serverAuth
  only," "distrust after date X," constraint patterns) are a substantial
  data-model extension that affects `pkix-path::TrustAnchor` itself. Out of
  scope through 1.0, decided rather than deferred (PKIX-tit4.16), and
  revisitable after it.

## Why these are free functions and not a loader struct

Deciding the per-anchor filter out of 1.0 settles the API shape, because
it was the one anticipated option a return type cannot answer: a filter
has to run *during* the load to decide what to admit.

The others all arrived, and not one of them as a flag. Strict
`NameConstraints` loading, a warning channel for soft failures, and
load-time validity filtering were each predicted to need a
`LoaderOptions`; what they needed was for `from_pem` to return
`LoadedAnchors { anchors, rejected, deviations }` instead of a bare
`Vec`. A flag makes the caller choose between the anchors and the audit.
The struct returns both, which is the better answer to the same
question — and `pkix_path::AnchorAdmission::Strict`'s own documentation
says so: the bundle loaders "admit as published and report, which
answers the audit question just as well from `LoadedAnchors::deviations`
-- the same set, without costing the caller the anchors to learn it."

Caller-supplied `now` went the same way: `TrustAnchor` carries
`validity_unix` and `validate_path` checks it per validation, so an
expired anchor is reported as a deviation at load and refused at use,
with no option to set.

That leaves one genuinely orthogonal axis, the byte cap, and it took
exactly two new names (`from_pem_file_with_cap`, `from_der_file_with_cap`)
rather than the `from_pem_strict_with_filter_with_warnings` the shape was
supposed to decay into.

So `LoadedAnchors` is the extensibility seam, and it is in the right
place. If a per-anchor filter is ever wanted, a `Loader` is what it
needs — and the free functions become `Loader::default()` shorthand,
which is an additive change on the day rather than a trap today.

## License

Licensed under either of

- Apache License, Version 2.0
- MIT license

at your option.
