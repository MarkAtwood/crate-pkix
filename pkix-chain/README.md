# pkix-chain

High-level X.509 certificate chain verification.

Combines [`pkix-path`] (RFC 5280 §6 path validation) with
[`pkix-revocation`] (CRL/OCSP checking) into a single ergonomic API.
The starting point for most applications.

## Usage

### Simplest case — no revocation

```rust
use pkix_chain::{verify_chain_default, NoRevocation, TrustAnchor, ValidationPolicy};
use der::Decode as _;
use x509_cert::Certificate;

let chain = vec![
    Certificate::from_der(leaf_der)?,
    Certificate::from_der(intermediate_der)?,
];
let root = Certificate::from_der(root_der)?;
let anchors = vec![TrustAnchor::from_cert(root)];

let policy = ValidationPolicy::new(unix_now());

let result = verify_chain_default(&chain, &anchors, &policy, &NoRevocation)?;
```

### With CRL revocation

```rust
use pkix_chain::{verify_chain_default, CrlChecker, DefaultVerifier};

let checker = CrlChecker::new(crl_der, unix_now(), DefaultVerifier)?;
let result = verify_chain_default(&chain, &anchors, &policy, &checker)?;
```

### With delta CRL

```rust
use pkix_chain::CrlChecker;

let checker = CrlChecker::with_delta(base_crl_der, delta_crl_der, unix_now(), DefaultVerifier)?;
let result = verify_chain_default(&chain, &anchors, &policy, &checker)?;
```

### With OCSP revocation

```rust
use pkix_chain::{verify_chain_default, OcspChecker, DefaultVerifier};

let checker = OcspChecker::new(ocsp_response_der, unix_now(), DefaultVerifier)?;
let result = verify_chain_default(&chain, &anchors, &policy, &checker)?;
```

### With a custom signature backend

```rust
use pkix_chain::{verify_chain, NoAiaFetcher};

// Any type implementing pkix_path::SignatureVerifier
let result = verify_chain(&chain, &anchors, &policy, &my_verifier, &NoRevocation, &NoAiaFetcher)?;
```

### TLS server identity (RFC 6125)

`verify_tls_server` composes `verify_chain` with RFC 6125 hostname binding
in a single call. The caller pre-parses the target hostname with
`ServerName::dns_name` (or `ServerName::ip_address`) and passes a
[`Profile`] that supplies the `ValidationPolicy`.

```rust
use pkix_chain::{verify_tls_server, DefaultVerifier, NoAiaFetcher, NoRevocation, ServerName};
use pkix_profiles::BasicTlsProfile;

let name = ServerName::dns_name("www.example.com")?;
let result = verify_tls_server(
    &chain,
    &anchors,
    &name,
    &BasicTlsProfile,
    unix_now(),
    &DefaultVerifier,
    &NoRevocation,
    &NoAiaFetcher,
)?;
```

Path validation runs before identity binding: a chain that fails
RFC 5280 §6.1 returns `Error::Path(_)`, never `Error::Identity(_)`.

### TLS client authentication identity

`verify_tls_client_dns` and `verify_tls_client_mailbox` compose
`verify_chain` with an *optional* identity binding. Either function
accepts `None` to skip identity binding and validate the path only —
useful for client-auth deployments that read the identity elsewhere
(typically from the Subject DN). When `Some(_)` is supplied, the
binding mirrors `verify_tls_server` or `verify_smime_signer`
respectively. The split between the two functions preserves type
discipline at the call site rather than introducing an `Identity` enum
(PKIX-fmtv.11.2.1).

```rust
use pkix_chain::{
    verify_tls_client_dns, DefaultVerifier, NoAiaFetcher, NoRevocation, ServerName,
};
use pkix_profiles::Rfc5280Profile;

let name = ServerName::dns_name("client.example.com")?;
let result = verify_tls_client_dns(
    &chain,
    &anchors,
    Some(&name),
    &Rfc5280Profile,
    unix_now(),
    &DefaultVerifier,
    &NoRevocation,
    &NoAiaFetcher,
)?;
```

Production callers should supply a profile asserting `id-kp-clientAuth`
EKU, such as [`pkix_profiles::BasicTlsClientProfile`].

### S/MIME signer / recipient identity (RFC 5280 §4.2.1.6 / RFC 8398)

`verify_smime_signer` and `verify_smime_recipient` compose `verify_chain`
with RFC 5280 / RFC 8398 mailbox binding. The caller pre-parses the
mailbox with `MailboxName::parse`, and passes `None` for path-only
validation — the profile's EKU and SAN requirements still apply, only
the address match is skipped.

Both wrappers share the same body, and the names are the only thing
that distinguishes them. This paragraph used to say the distinction was
"encoded in the caller-supplied `Profile`'s KeyUsage requirement
(`digitalSignature` vs `keyEncipherment`)". No profile does that and
none could: `ValidationPolicy` has no field for a required leaf
`KeyUsage`. A caller needing RFC 8551 §4.4.2 key-usage separation checks
the leaf's `KeyUsage` themselves afterwards — and note the recipient side
is not one bit, since RSA key transport needs `keyEncipherment` while
ECDH needs `keyAgreement`.

```rust
use pkix_chain::{
    verify_smime_signer, DefaultVerifier, MailboxName, NoAiaFetcher, NoRevocation,
};
use pkix_profiles::BasicSmimeProfile;

let mailbox = MailboxName::parse("alice@example.com")?;
let result = verify_smime_signer(
    &chain,
    &anchors,
    Some(&mailbox),
    &BasicSmimeProfile,
    unix_now(),
    &DefaultVerifier,
    &NoRevocation,
    &NoAiaFetcher,
)?;
```

### Code-signing identity

`verify_code_signer` is a thin composition of `verify_chain` under a
`Profile` that requires `id-kp-codeSigning`. Code-signing certificates
carry no caller-supplied identity target (no hostname, no mailbox), so
the wrapper does not perform identity binding.

```rust
use pkix_chain::{verify_code_signer, DefaultVerifier, NoAiaFetcher, NoRevocation};
use pkix_profiles::BasicCodeSigningProfile;

let result = verify_code_signer(
    &chain,
    &anchors,
    &BasicCodeSigningProfile,
    unix_now(),
    &DefaultVerifier,
    &NoRevocation,
    &NoAiaFetcher,
)?;
```

### Time Stamping Authority (RFC 3161)

`verify_time_stamper` composes `verify_chain` with the RFC 3161 §2.3
post-validation rule: the TSA leaf's `ExtendedKeyUsage` extension must
be marked critical and contain only `id-kp-timeStamping`.

```rust
use pkix_chain::{verify_time_stamper, DefaultVerifier, NoAiaFetcher, NoRevocation};
use pkix_profiles::BasicTimeStampingProfile;

let result = verify_time_stamper(
    &chain,
    &anchors,
    &BasicTimeStampingProfile,
    unix_now(),
    &DefaultVerifier,
    &NoRevocation,
    &NoAiaFetcher,
)?;
```

Violations of the critical-and-sole rule surface as
`Error::ProfileViolation { reason }` after path validation succeeds.

## What this crate does

`verify_chain` runs two sequential checks:

1. **Path validation** — calls `pkix_path::validate_path`, which performs
   the RFC 5280 §6.1 checks. [`pkix-path`'s README](../pkix-path#readme) has
   the list; it is not repeated here, because the copy that used to be
   had already drifted — it was missing trust-anchor matching and policy
   mappings.

2. **Revocation checking** — calls `RevocationChecker::check_revocation` for
   each certificate in the validated chain (leaf through the certificate issued
   directly by the trust anchor, excluding the anchor itself).

If either step fails, an `Error` is returned wrapping the underlying error.

## Re-exports

This crate re-exports the full public API of both component crates. You do not
need to add `pkix-path` or `pkix-revocation` directly to your `Cargo.toml`:

```rust
use pkix_chain::{
    // from pkix-path:
    DefaultVerifier, SignatureVerifier, TrustAnchor, ValidatedPath, ValidationPolicy,
    // from pkix-revocation:
    NoRevocation, RevocationChecker,
    CrlChecker,   // requires feature = "crl"
    OcspChecker,  // requires feature = "ocsp"
};
```

## Features

| Feature | Default | Enables |
|---------|---------|---------|
| `dane` | yes | RFC 7672 SMTP DANE: `verify_smtp_dane` and the TLSA shapes. On by default because it pulls only `pkix-dane` — `no_std`, no I/O, no network — so the DANE-aware surface is present for every consumer |
| `dane-resolver` | no | The DNS stack behind `dane`. Separate so "DANE by default" does not mean "DNS by default": an offline caller would otherwise pay a failed lookup on every verification |
| `mta-sts` | no | RFC 8461 MTA-STS policy, and its precedence against DANE |
| `crl` | no | `CrlChecker` — offline CRL validation, delta CRLs included; you supply the DER bytes. Forwards to `pkix-revocation/crl` |
| `ocsp` | no | `OcspChecker` — offline OCSP response validation; you supply the DER bytes. Forwards to `pkix-revocation/ocsp` |
| `rustcrypto` | no | The RustCrypto signature backends in `DefaultVerifier`. Forwards to `pkix-path/rustcrypto`, which is where the per-algorithm features (`rsa`, `p256`, …) live |
| `attribute-certs` | no | RFC 5755 attribute certificates, via `pkix-ac` |
| `serde` | no | `Serialize`/`Deserialize` on the error and result types, and on the upstream crates' types they carry |

The table used to list `rsa` and `p256` as features of this crate. They
are not: they belong to `pkix-path`, and the forwarding feature here is
`rustcrypto`. Enabling `features = ["rsa"]` on `pkix-chain` is an error,
not a no-op.

## `std` only

This crate requires `std`. For `no_std` environments, use `pkix-path` and
`pkix-revocation` directly.

## Standards

- [RFC 5280] — Internet X.509 PKI Certificate and CRL Profile
- [RFC 5280] §5.2.4 — Delta CRLs
- [RFC 6960] — Online Certificate Status Protocol (OCSP)

## License

Apache-2.0 OR MIT
