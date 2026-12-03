# pkix-truststore-system

**OS trust store adapter for [`pkix-truststore`](https://docs.rs/pkix-truststore).**

Finds where the operating system keeps its trust anchors, reads them, and feeds
them through `pkix-truststore` to produce `Vec<TrustAnchor>`. The
`rustls-native-certs` analogue for the `pkix-truststore` ecosystem.

```rust,no_run
let anchors = pkix_truststore_system::from_system()?;
// hand `&anchors` to pkix_path::validate_path / pkix_chain::verify_chain
# Ok::<(), pkix_truststore_system::Error>(())
```

## On Windows, macOS and iOS, consider the platform's own verifier

For the most common reason to want the native backends, they are the wrong
tool. If the job is web-PKI TLS on one of those platforms — validating a
server certificate the way the rest of the machine would — then what you
want is the platform's *verifier*, not its anchors: SChannel and CryptoAPI
on Windows, `SecTrust` on Apple platforms. Handing this crate's anchors to a
Rust verifier gets you the operating system's root set, incompletely, with
none of the operating system's policy.

Windows enumeration is permanently incomplete, because the `ROOT` store is a
cache of the roots the machine has needed rather than the set Windows
trusts; Apple records trust per certificate, per domain *and per purpose*,
so flattening it to a list of anchors drops the purpose; and iOS cannot be
enumerated at all, which is why it has no native backend here.

### So when is this crate the right answer

Only the first of these is about anchors.

- **Not web-PKI TLS.** A platform verifier answers one question: is this a
  good server-auth chain for the web PKI, by my policy, now. S/MIME,
  attribute certificates, DANE-TA, mDL trust bundles, eUICC roots and
  document signing are not that question and it will not answer them.
- **You need to know why.** An operating system returns a verdict you
  cannot audit. If a refusal has to be explained, or lints and profiles
  have to run over the result, a platform verifier structurally cannot do
  it.
- **Validation at a pinned time.** `pkix-path` takes the moment to evaluate
  against. No platform verifier offers that.

On Linux, the BSDs, illumos, Android and inside containers none of this
applies: there is no platform verifier to prefer, the store is a file, and
the portable reader is simply the right answer.

## Portable first, per-OS second

`SSL_CERT_FILE` and `SSL_CERT_DIR` are consulted first. They are the OpenSSL
convention and the only thing that works reliably in containers, in Nix and
Guix builds, and in any sandbox that relocates the store — a caller who sets
one has made a decision, and it is honoured over anything found on disk.

The default backend then reads PEM bundles and certificate directories. That
is not a Linux feature: it is how trust is exposed on Linux, Android, the
BSDs, illumos, inside every container image, and on macOS whenever a bundle
has been installed by Homebrew, MacPorts or Nix. It needs no FFI and no
platform crate, so it compiles and is testable everywhere.

Keychain and CryptoAPI are layered on top, for the platforms whose canonical
store is not a file. They are selected by target rather than by feature, so a
Linux build never compiles them and a macOS build gets the Keychain reader
without the consumer opting in.

## Why this is not just `from_pem_file`

"The well-known path" is not one path: `/etc/ssl/certs/ca-certificates.crt` on
Debian, Ubuntu, Alpine and Gentoo; `/etc/pki/tls/certs/ca-bundle.crt` on RHEL
and Fedora; `/etc/ssl/ca-bundle.pem` on SUSE; `/etc/ssl/cert.pem` on Alpine
and OpenBSD; `/usr/local/share/certs/ca-root-nss.crt` on FreeBSD; a directory
on Android. A consumer who hard-codes one of them has written a program that
works on their distribution and fails on the next. `candidate_bundle_files`
and `candidate_cert_dirs` are the list, and they are public so it can be
inspected rather than guessed at.

A system bundle is also not all-or-nothing. `pkix_truststore::from_pem_file`
fails the whole load if any certificate in the file fails to convert, which is
right for a file a consumer curated and wrong for 150 certificates shipped by
a distribution — one odd encoding would leave a program with no trust anchors
rather than 149. This crate converts entries individually and keeps the ones
that work, and `from_system_with_report` says how many it had to drop so the
degradation is visible rather than silent.

## Platform backend status

The macOS and Windows backends are compiled and run on `macos-latest` and
`windows-latest` runners on every change to this crate: `from_system` reports
`Source::Native` and returns a non-empty anchor set on both, read through
Keychain trust settings and through CryptoAPI's `ROOT` store respectively.

Both native backends subtract what the platform records as explicitly
distrusted — the `DISALLOWED` store on Windows, a `Deny` trust setting on
macOS — and report how many they removed as `LoadReport::distrusted`, so an
operator can see a deny list took effect instead of inferring it from a
total. The Windows subtraction is verified on a runner that writes a deny
entry, checks exactly one anchor disappears, and removes it again.

What that does not establish:

- Anchor sets are unmeasured. A runner's trust store is not a user's, so no
  claim is made about how many anchors either backend returns, in what
  order, or which it rejects.

Two limits are settled rather than pending:

- **Windows auto-update roots are a ceiling, not a task.** Modern Windows
  ships a small root set and pulls the rest on demand, so a root never yet
  needed on this machine is absent from the store and a chain Windows itself
  would complete can fail here. There is no supported way to trigger that
  fetch from outside CryptoAPI's own chain engine. It fails closed.
- **iOS and Android have no native backend, by decision.** The Apple
  backend reads `SecTrustSettings`, which is macOS-only in the dependency
  itself, and iOS exposes no equivalent API to port it to. Android's trust
  is a certificate directory, which the portable reader already handles.
  Both take the portable path.

## License

Apache-2.0 OR MIT
