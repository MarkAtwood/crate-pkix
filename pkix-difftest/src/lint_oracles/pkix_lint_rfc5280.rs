//! In-process oracle: `pkix-lint`'s RFC 5280 profile lints.
//!
//! The sibling [`PkixLintCabfOracle`] covers the CA/B Forum Baseline
//! Requirements. This one covers the layer PKIX-148k's scope stance names
//! *first* — RFC 5280 §4.1 and §4.2 issuance conformance — and it exists
//! because that stance could not be checked without it: 32 of the 35
//! current x509-limbo ground-truth disagreements are classified as
//! belonging to a lint layer, and until something can run that layer over
//! them the classification is a claim rather than a measurement.
//!
//! [`PkixLintCabfOracle`]: super::pkix_lint_cabf::PkixLintCabfOracle
//!
//! # The catalogue, and why it is built by hand
//!
//! `pkix-lint` implements fourteen RFC 5280 lints, enumerated in
//! [`PkixLintRfc5280Oracle::new`]. Five of them predate PKIX-9kag; the
//! other eight were written for it, because PKIX-x2gx measured the
//! stance in `pkix-path`'s crate docs — "those rules belong to the lint
//! layer" — against the lint layer and found that for 28 of the 32
//! limbo ground-truth disagreements it covered, the rule belonged to a
//! lint that did not exist.
//!
//! Four further identifiers — `rfc5280.aki.required`,
//! `rfc5280.ski.required`, `rfc5280.keyusage.required` and
//! `rfc5280.serial.unique` — appear in `pkix-lint/src/oscal/parse.rs`,
//! which parses an OSCAL control catalogue. They are identifiers in
//! document data, not implementations, and nothing in this workspace
//! enforces them. An oracle built by name-matching against that parser
//! would report coverage that does not exist, so this one is built from
//! the lint structs themselves.
//!
//! # Position
//!
//! Built via [`LintOracle::lint_cert_at`] so each certificate is linted
//! at its real [`SubjectKind`]. [`LintOracle::lint_cert`] assumes
//! `Leaf`, which is correct for a bare certificate with no chain context
//! and wrong for an intermediate — `rfc5280.cert.nc.ca_only`
//! asks something of a leaf and must not be asked of a CA.
//!
//! [`SubjectKind`]: pkix_lint::SubjectKind

use der::Decode as _;
use pkix_lint::{
    Lint, LintRunner, SubjectKind,
    x509_profile::{
        Rfc5280AiaNonEmptyLint, Rfc5280AkiRequiredLint, Rfc5280EkuNonEmptyLint,
        Rfc5280ExplicitTextEncodingLint, Rfc5280ExtensionCriticalityLint,
        Rfc5280ExtensionCriticalityPreferenceLint, Rfc5280ExtensionSyntaxLint,
        Rfc5280KeyCertSignCaOnlyLint, Rfc5280MaxSerialLengthLint, Rfc5280NameConstraintsCaOnlyLint,
        Rfc5280NameConstraintsDnsNameSyntaxLint, Rfc5280NameConstraintsNonEmptyLint,
        Rfc5280SanDnsNameSyntaxLint, Rfc5280SanRequiredWhenSubjectEmptyLint,
        Rfc5280SignatureAlgorithmMatchLint, Rfc5280SkiRequiredLint, Rfc9608NoRevAvailEncodingLint,
        Rfc9608NoRevAvailExclusiveLint,
    },
};
use x509_cert::Certificate;

use super::{LintOracle, LintOracleResult, NormalizedFinding, OracleSource, result_to_severity};

/// Oracle over `pkix-lint`'s RFC 5280 profile lints.
#[derive(Debug)]
pub struct PkixLintRfc5280Oracle {
    runner: LintRunner,
}

impl PkixLintRfc5280Oracle {
    /// Construct an oracle with a freshly-allocated lint runner.
    ///
    /// The lint set is listed here rather than taken from a
    /// `LintProfile`, and the reason is not the one that used to be
    /// given. `PKIX-rm8.66` is closed: all eight `pkix-profiles`
    /// profiles have a `LintProfile` now, and `Rfc5280Profile` yields
    /// `pkix_profiles::rfc5280_baseline_lints`.
    ///
    /// That is still not this set, and should not be. The baseline is
    /// the rules that hold for *any* certificate, so it deliberately
    /// excludes the use-case-specific lints — the name-constraints and
    /// SAN-syntax rules.
    /// This oracle's subject is every lint in `pkix-lint`'s `rfc5280`
    /// module, which is a module-scoped catalogue rather than a use
    /// case, and no profile is that: a profile mixing the TLS-server and
    /// S/MIME lints would report two contradictory `Error` findings on
    /// every leaf, which is why `Lint`'s rustdoc forbids such a bundle.
    ///
    /// So the hand-built list stays, and the pinned-catalogue test below
    /// is what keeps it honest.
    #[must_use]
    pub fn new() -> Self {
        let lints: Vec<Box<dyn Lint>> = vec![
            Box::new(Rfc5280SanRequiredWhenSubjectEmptyLint),
            // RFC 5280 4.1.2.2's own cap; the lint has no Default.
            Box::new(Rfc5280MaxSerialLengthLint::with_max_octets(20)),
            Box::new(Rfc5280SignatureAlgorithmMatchLint),
            Box::new(Rfc5280AkiRequiredLint),
            Box::new(Rfc5280SkiRequiredLint),
            Box::new(Rfc5280NameConstraintsCaOnlyLint),
            Box::new(Rfc5280NameConstraintsNonEmptyLint),
            Box::new(Rfc5280NameConstraintsDnsNameSyntaxLint),
            Box::new(Rfc5280SanDnsNameSyntaxLint),
            Box::new(Rfc5280KeyCertSignCaOnlyLint),
            Box::new(Rfc5280AiaNonEmptyLint),
            Box::new(Rfc5280EkuNonEmptyLint),
            // PKIX-64rb: this one owns every extension decode, so the
            // thirteen above are free to return NotApplicable on an
            // extension they cannot read. Leaving it out of a lint set
            // that holds any of them turns a malformed extension into a
            // silent pass.
            Box::new(Rfc5280ExtensionSyntaxLint),
            Box::new(Rfc5280ExtensionCriticalityLint),
            Box::new(Rfc5280ExtensionCriticalityPreferenceLint),
            Box::new(Rfc5280ExplicitTextEncodingLint),
            Box::new(Rfc9608NoRevAvailEncodingLint),
            Box::new(Rfc9608NoRevAvailExclusiveLint),
        ];
        Self {
            runner: LintRunner::new(lints),
        }
    }
}

impl Default for PkixLintRfc5280Oracle {
    fn default() -> Self {
        Self::new()
    }
}

impl LintOracle for PkixLintRfc5280Oracle {
    fn source(&self) -> OracleSource {
        OracleSource::PkixLintRfc5280
    }

    fn lint_cert(&self, cert_der: &[u8]) -> LintOracleResult {
        self.lint_cert_at(cert_der, SubjectKind::Leaf)
    }

    fn lint_cert_at(&self, cert_der: &[u8], kind: SubjectKind) -> LintOracleResult {
        let cert = match Certificate::from_der(cert_der) {
            Ok(c) => c,
            Err(e) => {
                return LintOracleResult::oracle_error(format!(
                    "pkix-lint-rfc5280: DER parse failed: {e}"
                ));
            }
        };

        let mut normalized: Vec<NormalizedFinding> = self
            .runner
            .run_cert_at_issuance(&cert, kind, 0)
            .into_iter()
            .filter_map(|f| {
                Some(NormalizedFinding {
                    id: f.lint_id.into_owned(),
                    severity: result_to_severity(&f.result)?,
                    source: OracleSource::PkixLintRfc5280,
                })
            })
            .collect();
        normalized.sort_by(|a, b| a.id.cmp(&b.id));

        LintOracleResult {
            findings: normalized,
            oracle_error: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The oracle must expose exactly the RFC 5280 catalogue. Pinned
    /// because the stance in `pkix-path`'s crate docs cites a count, and
    /// because `LintRunner::new` panics on duplicate ids — a copy-paste
    /// in the list above would be a panic at first use rather than a
    /// compile error.
    #[test]
    fn the_runner_holds_the_rfc5280_catalogue() {
        let oracle = PkixLintRfc5280Oracle::new();
        let mut ids: Vec<_> = oracle.runner.lints().iter().map(|l| l.id()).collect();
        ids.sort_unstable();
        assert_eq!(
            ids,
            [
                "rfc5280.cert.aia.non_empty",
                "rfc5280.cert.aki.required",
                "rfc5280.cert.eku.non_empty",
                "rfc5280.cert.extensions.criticality",
                "rfc5280.cert.extensions.criticality_preference",
                // rfc5280.crl.extensions.criticality and
                // rfc5280.crl.signature.algorithm_match are deliberately
                // not here. This oracle lints the certificates of a chain, and
                // a Scope::Crl lint is unreachable from run_cert -- adding
                // it would record nothing and suggest coverage the corpus
                // does not have. x509-limbo ships CRLs but the harness has
                // no CRL lint oracle yet.
                "rfc5280.cert.extensions.syntax",
                "rfc5280.cert.ku.keycertsign_ca_only",
                "rfc5280.cert.nc.ca_only",
                "rfc5280.cert.nc.dnsname_syntax",
                "rfc5280.cert.nc.non_empty",
                "rfc5280.cert.policies.explicit_text_encoding",
                "rfc5280.cert.san.dnsname_syntax",
                "rfc5280.cert.san.required_when_subject_empty",
                "rfc5280.cert.serial_number.max_octets",
                "rfc5280.cert.signature.algorithm_match",
                "rfc5280.cert.ski.required",
                // These two sort last now. The ids were
                // `rfc5280.cert.no_rev_avail.*` until the citation audit
                // moved them to the document that defines the extension
                // and states both rules; RFC 9608 sorts after RFC 5280,
                // and this pin is what caught the move.
                "rfc9608.cert.no_rev_avail.encoding",
                "rfc9608.cert.no_rev_avail.exclusive",
            ]
        );
    }

    /// Position changes applicability, which is the whole reason
    /// `lint_cert_at` exists. `rfc5280.cert.nc.ca_only` asks something
    /// of a leaf — RFC 5280 §4.2.1.10's "the name constraints
    /// extension, which MUST be used only in a CA certificate" — and
    /// asked of a CA it must not fire, or every constrained anchor in
    /// every chain reports a finding and the coverage measurement this
    /// oracle was built for is wrong.
    ///
    /// This used to be anchored on `rfc5280.cert.bc.leaf_not_ca`. The
    /// citation audit moved that lint to `pkix-lint-cabf`, because RFC
    /// 5280 §4.2.1.9 states no prohibition on a leaf asserting `cA`;
    /// the same assertion now lives in that crate's oracle tests
    /// against `cabf.br.tls.bc.subscriber_ca_flag`. `nc.ca_only` is the
    /// `x509_profile` module's remaining leaf-only lint, so it is what keeps
    /// the position contract covered here.
    #[test]
    fn a_ca_is_not_asked_a_leafs_questions() {
        // A certificate carrying nameConstraints, which only a CA may.
        let der = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../pkix-path/tests/fixtures/anchor-nc/anchor_permitted_dns.der"),
        )
        .expect("fixture present");

        let oracle = PkixLintRfc5280Oracle::new();
        let as_leaf = oracle.lint_cert_at(&der, SubjectKind::Leaf);
        let as_ca = oracle.lint_cert_at(&der, SubjectKind::IntermediateCa);

        assert!(
            as_leaf
                .findings
                .iter()
                .any(|f| f.id == "rfc5280.cert.nc.ca_only"),
            "a certificate with nameConstraints asked a leaf's question \
             should fail it; got {:?}",
            as_leaf.findings
        );
        assert!(
            !as_ca
                .findings
                .iter()
                .any(|f| f.id == "rfc5280.cert.nc.ca_only"),
            "the same certificate at its real position must not; got {:?}",
            as_ca.findings
        );
    }

    /// Malformed DER is an oracle error, not a finding and not a panic —
    /// same contract as the CA/B Forum oracle's.
    #[test]
    fn malformed_der_is_an_oracle_error() {
        let result = PkixLintRfc5280Oracle::new().lint_cert(&[0, 1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(result.findings, []);
        assert!(
            result
                .oracle_error
                .as_deref()
                .is_some_and(|e| e.contains("DER parse")),
            "got {:?}",
            result.oracle_error
        );
    }
}
