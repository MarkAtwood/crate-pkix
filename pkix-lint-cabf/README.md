# pkix-lint-cabf

**Reference CA/Browser Forum lint bundles for [`pkix-lint`](https://docs.rs/pkix-lint). Not authoritative.**

CA/B Forum Baseline Requirements (TLS BR, S/MIME BR) change on a ballot cycle. The lint bundles in this crate are a small, curated snapshot of marquee BR requirements. They are intended as a starting point: fork and adapt to your deployment's current interpretation of the BR text, which is the only canonical source.

For the current Baseline Requirements:
- <https://cabforum.org/baseline-requirements/> (TLS)
- <https://cabforum.org/smime-br/> (S/MIME)

Maintained on a best-effort basis. If your deployment depends on bit-exact CA/B Forum conformance, you SHOULD vendor and review the relevant rule definitions yourself.

## Modules

- `cabf_tls_br` — CA/B Forum TLS Baseline Requirements lint set. Migrated
  from `pkix-lint` 0.4.0. Provides individual `Lint` impls for SC-081 phased
  validity caps, SHA-1 prohibition, RSA key sizes (§6.1.5: at least 2048 bits,
  bit length a multiple of 8), SAN presence and criticality, EKU presence,
  `BasicConstraints` cA-flag, `commonName` matching a `subjectAltName` value
  (§7.1.4.3) and the Root CA `authorityKeyIdentifier` field table (§7.1.2.1.3),
  plus a canonical `all_lints()` constructor. The bundling lives on
  `pkix_profiles_cabf::WebPkiProfile`'s `LintProfile` impl (per the AGENTS.md
  architectural invariant: Profile types live in `-profiles*` crates, Lint
  types live in `-lint*` crates; dep flow is profiles → lint, never the
  reverse).

  Four of the lints are position-sensitive, so lint a chain with
  `LintRunner::run_chain`, which takes a `SubjectKind` per certificate.
  Running a whole chain as `SubjectKind::Leaf` does not merely miss the
  CA-position findings, it manufactures leaf ones:
  `cabf.br.tls.eku.server_auth` reports an `Error` on every intermediate
  that correctly declines to assert `id-kp-serverAuth`.

  Five of the lints read an extension's contents, and return
  `NotApplicable` when the extension does not decode:
  `pkix_lint::x509_profile::Rfc5280ExtensionSyntaxLint` is the one lint that
  reports a decode, under RFC 5280 §4.2 (PKIX-64rb). A lint set holding
  any of the five must hold that one too, or a certificate whose
  extension no parser accepts passes silently.
  `pkix_profiles_cabf::WebPkiProfile` bundles it for exactly that
  reason, which is why its lint list is `all_lints()` plus one
  non-CA/B-Forum id.

Future bundles (`cabf_smime_br`, `cabf_cs_br`) and zlint-derived catalog
content will land via PKIX-amgn.8 and friends. The wire format for the
vendored catalog data is an open design question (OSCAL Catalog JSON is
one candidate); see the bead for current status.

## Usage

```rust,no_run
use pkix_lint::{LintProfile, SubjectKind};
use pkix_profiles_cabf::WebPkiProfile;

let profile = WebPkiProfile;
let runner = profile.lint_runner();

let kinds = vec![SubjectKind::Leaf, SubjectKind::AnchorIssued];
let findings = runner.run_chain(&chain, &kinds, now_unix);

for f in findings.iter().filter(|f| f.is_finding()) {
    eprintln!("[{}] {}: {:?}", f.cert_index, f.lint_id, f.result);
}
```

## License

Apache-2.0 OR MIT
