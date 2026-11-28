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
  scope; revisit when a concrete consumer asks for it.

## License

Licensed under either of

- Apache License, Version 2.0
- MIT license

at your option.
