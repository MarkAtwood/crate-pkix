//! `pkix-difftest` CLI entry point.
//!
//! Subcommands (PKIX-7nsf.1):
//! - `single <chain.pem>` — verify one concatenated-PEM chain with the
//!   in-process `pkix-path` oracle and print the verdict.
//!
//! Future subcommands (TODO, tracked in sibling beads):
//! - `pkits <dir>`       — PKIX-7nsf.4 (corpus loader)
//! - `pem-tree <dir>`    — PKIX-7nsf.4
//! - `pem-multi <files…>`— PKIX-7nsf.4
//! - `run <corpus-spec> --oracles ...` — PKIX-7nsf.5 (classifier)
//!
//! Exit codes:
//! - 0  — chain validated successfully (verdict Pass).
//! - 1  — chain validated unsuccessfully (verdict Fail).
//! - 2  — harness error (malformed input, oracle could not run, etc.).
//!
//! The Pass/Fail-distinction-via-exit-code is deliberate: lets a shell
//! caller pipeline this binary in CI without parsing stdout. Note that this
//! exit-code shape is `single`-subcommand-only; once `run` lands and emits a
//! report, the natural exit semantic becomes "0 = report emitted, 2 = harness
//! failure" with verdict counts in the report itself.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use pkix_difftest::classify::{Classified, classify, sort_by_severity};
use pkix_difftest::corpus::Corpus;
use pkix_difftest::corpus::limbo::LimboCorpus;
use pkix_difftest::corpus::pem_multi::PemMultiCorpus;
use pkix_difftest::corpus::pem_tree::PemTreeCorpus;
use pkix_difftest::corpus::pkits::PkitsCorpus;
use pkix_difftest::report::{MarkdownOptions, write_json, write_markdown};
use pkix_difftest::{Chain, OracleName, Verdict, oracles};

#[derive(Debug, Parser)]
#[command(
    name = "pkix-difftest",
    about = "PKIX path validation differential test harness",
    long_about = "Runs cert chains through pkix-path, openssl, and pyca/cryptography \
                  and reports verdict divergences. See pkix-difftest/README.md."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Run one or more oracles on a single concatenated-PEM chain.
    ///
    /// The chain must be in concatenated-PEM form (multiple
    /// -----BEGIN CERTIFICATE----- blocks). Ordering is auto-detected.
    /// The trust anchor must be present as one of the certs in the chain.
    Single {
        /// Path to chain.pem.
        chain: PathBuf,
        /// Comma-separated oracles to run, e.g. `pkix-path,openssl,pyca`.
        /// Default: `pkix-path`. Available: `pkix-path`, `openssl`,
        /// `pyca`, `webpki`, `certval`.
        ///
        /// `pyca` requires `pkix-difftest/python/setup-venv.sh` first.
        /// `webpki` and `certval` each need their own feature --
        /// `--features webpki-oracle` and `--features certval-oracle`
        /// -- and naming one without its feature is an error rather
        /// than a silent skip.
        #[arg(long, default_value = "pkix-path")]
        oracle: String,
    },
    /// Walk a corpus, run every oracle on every chain, classify, report.
    Run {
        #[command(subcommand)]
        corpus: CorpusCmd,
    },
    /// Lint the certificates of named x509-limbo testcases, and report
    /// which lints fire on which certificate.
    ///
    /// Answers the question PKIX-148k's scope stance rests on: when a
    /// corpus disagreement is classified as belonging to a lint layer,
    /// does a lint in this workspace actually fire on it? Each
    /// certificate is linted at its real position in the chain, so a CA
    /// is not asked a leaf's questions.
    ///
    /// Emits JSON on stdout keyed by testcase id. A testcase with no
    /// findings anywhere is the interesting case: nothing here owns that
    /// rule.
    #[cfg(feature = "lint-oracles")]
    LintLimbo {
        /// Path to `limbo.json`.
        manifest: PathBuf,
        /// Testcase ids to lint, one per line; `-` reads stdin. Omit to
        /// lint every testcase the manifest holds, which is slow and
        /// rarely what you want.
        #[arg(long)]
        ids: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum CorpusCmd {
    /// Run over the NIST PKITS corpus from a manifest directory.
    Pkits {
        /// Path to a directory containing `vectors.json` and `certs/`.
        dir: PathBuf,
        #[command(flatten)]
        opts: RunOpts,
    },
    /// Run over a directory tree of `chain.pem` files.
    PemTree {
        /// Path to a directory tree.
        dir: PathBuf,
        #[command(flatten)]
        opts: RunOpts,
    },
    /// Run over a single chain assembled from explicit cert files.
    PemMulti {
        /// One or more cert files (PEM or DER, auto-detected).
        files: Vec<PathBuf>,
        #[command(flatten)]
        opts: RunOpts,
    },
    /// Run over the x509-limbo corpus (`limbo.json`, ~9.7k testcases).
    ///
    /// Applies a default RFC-5280-shaped filter: drops CLIENT validation,
    /// any feature-tagged case (has-crl, pedantic-*, name-constraint-dn,
    /// max-chain-depth, denial-of-service, policy-constraints), and inline
    /// CRLs. See `pkix-difftest/src/corpus/limbo.rs` for the filter
    /// rationale. Per-testcase `validation_time` is pinned through every
    /// oracle via `Chain::validation_time_unix`.
    Limbo {
        /// Path to `limbo.json`. Defaults to the pinned
        /// `third_party/x509-limbo` submodule, which is the corpus
        /// version `baseline-limbo.json` was measured against. Pass a
        /// path to run against a different checkout.
        #[arg(default_value = DEFAULT_LIMBO_MANIFEST)]
        manifest: PathBuf,
        #[command(flatten)]
        opts: RunOpts,
    },
}

/// `limbo.json` in the pinned `third_party/x509-limbo` submodule.
///
/// Resolved at compile time from this crate's directory. The corpus is a
/// submodule rather than a developer's own clone so that
/// `baseline-limbo.json`'s counts describe an identifiable corpus
/// version: before it was pinned, the baseline recorded 9726 testcases
/// against whatever upstream HEAD happened to be that day.
///
/// This crate is `publish = false` and only ever built in-tree, so a
/// compile-time path to a sibling directory is sound here.
const DEFAULT_LIMBO_MANIFEST: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../third_party/x509-limbo/limbo.json"
);

#[derive(Debug, clap::Args)]
struct RunOpts {
    /// Comma-separated oracles. Default `pkix-path,openssl,pyca`.
    #[arg(long, default_value = "pkix-path,openssl,pyca")]
    oracles: String,
    /// Path to write the markdown report. Use `-` for stdout.
    #[arg(long)]
    output_md: Option<String>,
    /// Path to write the JSON report. Use `-` for stdout.
    #[arg(long)]
    output_json: Option<String>,
    /// Maximum samples per class section in the markdown report.
    #[arg(long, default_value_t = 10)]
    sample_size: usize,
    /// Optional title for the markdown report.
    #[arg(long)]
    title: Option<String>,
}

/// Lint the certificates of named x509-limbo testcases.
///
/// Reads `limbo.json` directly rather than through [`LimboCorpus`],
/// because the question here is per-certificate and the corpus loader
/// flattens a testcase's roles into one positional chain. Which role a
/// certificate holds is exactly what decides its `SubjectKind`, so the
/// flattening would throw away the input.
///
/// Every certificate is linted at its real position: the peer
/// certificate as `Leaf`, every untrusted intermediate and every trusted
/// certificate as `IntermediateCa`. A root is a CA certificate and is
/// linted as one — `pkix-path` declines to process a trust anchor in
/// path validation, but a lint layer has no such reason to look away,
/// and three of the entries this was built to measure are about a root's
/// own extensions.
#[cfg(feature = "lint-oracles")]
fn lint_limbo(manifest: &std::path::Path, ids: Option<&std::path::Path>) -> ExitCode {
    use pkix_difftest::lint_oracles::{
        LintOracle, pkix_lint_cabf::PkixLintCabfOracle, pkix_lint_rfc5280::PkixLintRfc5280Oracle,
    };
    use pkix_lint::SubjectKind;

    let bytes = match std::fs::read(manifest) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("pkix-difftest: cannot read {}: {e}", manifest.display());
            return ExitCode::from(2);
        }
    };
    let root: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("pkix-difftest: {} is not JSON: {e}", manifest.display());
            return ExitCode::from(2);
        }
    };

    let wanted: Option<Vec<String>> = match ids {
        None => None,
        Some(path) => {
            let text = if path == std::path::Path::new("-") {
                use std::io::Read as _;
                let mut buf = String::new();
                if let Err(e) = std::io::stdin().read_to_string(&mut buf) {
                    eprintln!("pkix-difftest: cannot read stdin: {e}");
                    return ExitCode::from(2);
                }
                buf
            } else {
                match std::fs::read_to_string(path) {
                    Ok(t) => t,
                    Err(e) => {
                        eprintln!("pkix-difftest: cannot read {}: {e}", path.display());
                        return ExitCode::from(2);
                    }
                }
            };
            Some(
                text.lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .map(ToOwned::to_owned)
                    .collect(),
            )
        }
    };

    let oracles: Vec<Box<dyn LintOracle>> = vec![
        Box::new(PkixLintRfc5280Oracle::new()),
        Box::new(PkixLintCabfOracle::new()),
    ];

    let empty = Vec::new();
    let testcases = root
        .get("testcases")
        .and_then(serde_json::Value::as_array)
        .unwrap_or(&empty);

    let mut out = serde_json::Map::new();
    let mut missing: Vec<&str> = Vec::new();
    for tc in testcases {
        let Some(id) = tc.get("id").and_then(serde_json::Value::as_str) else {
            continue;
        };
        if let Some(w) = &wanted
            && !w.iter().any(|x| x == id)
        {
            continue;
        }

        // (PEM, SubjectKind, role label) for every certificate the
        // testcase ships.
        let mut certs: Vec<(String, SubjectKind, String)> = Vec::new();
        if let Some(p) = tc
            .get("peer_certificate")
            .and_then(serde_json::Value::as_str)
        {
            certs.push((p.to_owned(), SubjectKind::Leaf, "peer".to_owned()));
        }
        for (i, v) in tc
            .get("untrusted_intermediates")
            .and_then(serde_json::Value::as_array)
            .unwrap_or(&empty)
            .iter()
            .enumerate()
        {
            if let Some(pem_text) = v.as_str() {
                certs.push((
                    pem_text.to_owned(),
                    SubjectKind::IntermediateCa,
                    format!("intermediate{i}"),
                ));
            }
        }
        for (i, v) in tc
            .get("trusted_certs")
            .and_then(serde_json::Value::as_array)
            .unwrap_or(&empty)
            .iter()
            .enumerate()
        {
            if let Some(pem_text) = v.as_str() {
                certs.push((
                    pem_text.to_owned(),
                    SubjectKind::IntermediateCa,
                    format!("trusted{i}"),
                ));
            }
        }

        let mut per_cert = Vec::new();
        for (pem_text, kind, role) in certs {
            let der = match pem_rfc7468::decode_vec(pem_text.as_bytes()) {
                Ok((_label, der)) => der,
                Err(e) => {
                    per_cert.push(serde_json::json!({
                        "role": role,
                        "error": format!("PEM decode failed: {e}"),
                    }));
                    continue;
                }
            };
            let mut fired = Vec::new();
            let mut errors = Vec::new();
            for oracle in &oracles {
                let r = oracle.lint_cert_at(&der, kind);
                if let Some(e) = r.oracle_error {
                    errors.push(serde_json::json!({
                        "oracle": oracle.source().as_str(), "error": e,
                    }));
                }
                for f in r.findings {
                    fired.push(serde_json::json!({
                        "id": f.id,
                        "severity": format!("{:?}", f.severity),
                        "oracle": f.source.as_str(),
                    }));
                }
            }
            let mut entry = serde_json::Map::new();
            entry.insert("role".into(), role.into());
            entry.insert("subject_kind".into(), format!("{kind:?}").into());
            entry.insert("findings".into(), fired.into());
            if !errors.is_empty() {
                entry.insert("oracle_errors".into(), errors.into());
            }
            per_cert.push(serde_json::Value::Object(entry));
        }
        out.insert(id.to_owned(), per_cert.into());
    }

    if let Some(w) = &wanted {
        for id in w {
            if !out.contains_key(id) {
                missing.push(id);
            }
        }
    }
    if !missing.is_empty() {
        eprintln!(
            "pkix-difftest: {} requested id(s) are not in the manifest, \
             or were dropped by its filter: {}",
            missing.len(),
            missing.join(", ")
        );
    }

    match serde_json::to_string_pretty(&serde_json::Value::Object(out)) {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("pkix-difftest: cannot serialise findings: {e}");
            ExitCode::from(2)
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    #[cfg(feature = "lint-oracles")]
    if let Cmd::LintLimbo { manifest, ids } = &cli.cmd {
        return lint_limbo(manifest, ids.as_deref());
    }
    match run(&cli) {
        Ok(SingleOrRun::Single(verdict)) => match verdict {
            Verdict::Pass => ExitCode::SUCCESS,
            Verdict::Fail { .. } => ExitCode::from(1),
        },
        // `run` mode emits a report; exit code 0 = report produced (the
        // verdicts within the report are signal, not error). Caller should
        // grep the JSON for `LooserThanWild` count > 0 to gate CI.
        Ok(SingleOrRun::ReportEmitted) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pkix-difftest: error: {e}");
            ExitCode::from(2)
        }
    }
}

enum SingleOrRun {
    Single(Verdict),
    ReportEmitted,
}

fn run(cli: &Cli) -> std::io::Result<SingleOrRun> {
    match &cli.cmd {
        Cmd::Single {
            chain: path,
            oracle,
        } => {
            let chain = Chain::from_pem_file(path)?;
            let names = parse_oracle_list(oracle)?;
            // Track the worst verdict for the exit code (Fail > Pass). Errors
            // short-circuit out of `run` because they are harness failures
            // distinct from a verdict.
            let mut worst = Verdict::Pass;
            for name in names {
                let verdict = run_oracle(name, &chain)?;
                println!("{name}: {verdict}");
                if matches!(verdict, Verdict::Fail { .. }) {
                    worst = verdict;
                }
            }
            Ok(SingleOrRun::Single(worst))
        }
        // LintLimbo is dispatched in `main`: it answers a per-certificate
        // question and produces no chain report, so it does not fit
        // `SingleOrRun`.
        #[cfg(feature = "lint-oracles")]
        Cmd::LintLimbo { .. } => unreachable!("dispatched in main"),
        Cmd::Run { corpus } => {
            run_corpus(corpus)?;
            Ok(SingleOrRun::ReportEmitted)
        }
    }
}

fn run_corpus(cmd: &CorpusCmd) -> std::io::Result<()> {
    let (corpus, opts): (Box<dyn Corpus>, &RunOpts) = match cmd {
        CorpusCmd::Pkits { dir, opts } => (Box::new(PkitsCorpus::load(dir)?), opts),
        CorpusCmd::PemTree { dir, opts } => (Box::new(PemTreeCorpus::load(dir)?), opts),
        CorpusCmd::PemMulti { files, opts } => (
            Box::new(PemMultiCorpus::new(files.clone(), "pem-multi")),
            opts,
        ),
        CorpusCmd::Limbo { manifest, opts } => {
            // The corpus is a submodule, so a fresh clone has an empty
            // directory here rather than a missing one. Say which
            // command fixes it instead of reporting a bare ENOENT on a
            // path the caller never typed.
            if !manifest.exists() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!(
                        "{} is missing.\n\nThe x509-limbo corpus is a git submodule. \
                         Check it out with:\n\n    git submodule update --init \
                         third_party/x509-limbo\n\nOr pass the path to another \
                         limbo.json as an argument.",
                        manifest.display()
                    ),
                ));
            }
            (Box::new(LimboCorpus::load(manifest)?), opts)
        }
    };

    let oracle_names = parse_oracle_list(&opts.oracles)?;
    let mut classified: Vec<Classified> = Vec::new();
    let mut harness_errors: Vec<(String, std::io::Error)> = Vec::new();

    // Per-corpus iteration. Per-chain harness errors are collected and
    // reported at the end so a malformed entry does not abort the whole
    // run. Per-oracle harness errors are reported synchronously to stderr
    // and the chain is skipped from classification.
    for item_result in corpus.iter() {
        let item = match item_result {
            Ok(it) => it,
            Err(e) => {
                harness_errors.push(("(corpus loader)".to_string(), e));
                continue;
            }
        };
        let mut verdicts = Vec::with_capacity(oracle_names.len());
        let mut had_oracle_error = false;
        for &name in &oracle_names {
            // An oracle that cannot be given RFC 5280 §6.1.1 initial
            // inputs must not vote on a chain whose inputs are not the
            // defaults: it would be answering a different question, and
            // its verdict would read as a disagreement about the
            // certificates. Skipping it keeps cross-oracle comparison
            // between oracles that were asked the same thing, and costs
            // nothing on the chains where the inputs are the defaults --
            // which is what every corpus but PKITS supplies, and 214 of
            // the 249 PKITS vectors.
            if !name.honours_policy_inputs()
                && !item.chain.initial_policy_inputs.is_rfc5280_default()
            {
                continue;
            }
            // Same rule for a stated peer identity: an oracle that only
            // validates the path would pass a chain built for the wrong
            // name and read as disagreeing with one that checked it.
            if !name.honours_peer_identity() && !item.chain.expected_peer_names.is_empty() {
                continue;
            }
            // And for a stated Extended Key Usage purpose. The same
            // failure shape a third time: an oracle that cannot be told
            // which purpose to require would pass a leaf asserting the
            // wrong one and read as disagreeing with one that checked.
            // Only pkix-path applies it -- see
            // `OracleName::honours_required_eku` for why webpki and
            // pyca cannot be asked for a chosen purpose and why
            // openssl's `-purpose` is a coarser question.
            if !name.honours_required_eku() && !item.chain.required_leaf_ekus.is_empty() {
                continue;
            }
            // And a fourth time for shipped CRLs. An oracle without
            // revocation checking would pass a revoked certificate and
            // read as disagreeing with the four that refused it.
            if !name.honours_revocation() && !item.chain.crls.is_empty() {
                continue;
            }
            match run_oracle(name, &item.chain) {
                Ok(v) => verdicts.push((name, v)),
                Err(e) => {
                    eprintln!("pkix-difftest: oracle {name} on chain {:?}: {e}", item.name);
                    harness_errors.push((item.name.clone(), e));
                    had_oracle_error = true;
                    break;
                }
            }
        }
        if had_oracle_error {
            continue;
        }
        classified.push(classify(item.name, verdicts, item.expected.as_ref()));
    }
    sort_by_severity(&mut classified);

    // Names, not just a count: the baseline pins which chains are known
    // harness gaps so that a new one is visible instead of being
    // absorbed into a larger tally.
    let errored_chains: Vec<String> = harness_errors
        .iter()
        .map(|(name, _)| name.clone())
        .collect();

    let md_opts = MarkdownOptions {
        sample_size: opts.sample_size,
        title: opts.title.clone(),
    };

    if let Some(target) = &opts.output_md {
        if target == "-" {
            write_markdown(&mut std::io::stdout(), &classified, &md_opts)?;
        } else {
            let mut f = std::fs::File::create(target)?;
            write_markdown(&mut f, &classified, &md_opts)?;
        }
    }
    if let Some(target) = &opts.output_json {
        if target == "-" {
            write_json(&mut std::io::stdout(), &classified, &errored_chains)?;
        } else {
            let mut f = std::fs::File::create(target)?;
            write_json(&mut f, &classified, &errored_chains)?;
        }
    }
    if opts.output_md.is_none() && opts.output_json.is_none() {
        // No outputs configured — emit markdown to stdout so the harness is
        // useful out of the box.
        write_markdown(&mut std::io::stdout(), &classified, &md_opts)?;
    }

    if !harness_errors.is_empty() {
        eprintln!(
            "pkix-difftest: {} harness error(s) during run; chains skipped from classification",
            harness_errors.len()
        );
    }
    Ok(())
}

fn run_oracle(name: OracleName, chain: &Chain) -> std::io::Result<Verdict> {
    match name {
        OracleName::PkixPath => oracles::pkix_path::verify(chain),
        OracleName::OpenSsl => oracles::openssl::verify(chain),
        OracleName::Pyca => oracles::pyca::verify(chain),
        #[cfg(feature = "webpki-oracle")]
        OracleName::Webpki => oracles::webpki::verify(chain),
        // The variant exists unconditionally so baselines and reports
        // can name it either way; running it needs the feature. An
        // error rather than a silent skip, because a run that quietly
        // dropped an oracle would publish a comparison with a missing
        // column and no sign of it.
        #[cfg(not(feature = "webpki-oracle"))]
        OracleName::Webpki => Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "the webpki oracle needs --features webpki-oracle",
        )),
        #[cfg(all(windows, feature = "capi-oracle"))]
        OracleName::Capi => oracles::capi::verify(chain),
        // Two ways to be unavailable, reported apart because they call
        // for different responses: the feature is off, or the target is
        // not Windows and no flag can change that.
        #[cfg(all(windows, not(feature = "capi-oracle")))]
        OracleName::Capi => Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "the capi oracle needs --features capi-oracle",
        )),
        #[cfg(not(windows))]
        OracleName::Capi => Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "the capi oracle is the Windows chain engine and runs only on Windows",
        )),
        #[cfg(feature = "certval-oracle")]
        OracleName::Certval => oracles::certval::verify(chain),
        #[cfg(not(feature = "certval-oracle"))]
        OracleName::Certval => Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "the certval oracle needs --features certval-oracle",
        )),
    }
}

fn parse_oracle_list(s: &str) -> std::io::Result<Vec<OracleName>> {
    s.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(parse_oracle_name)
        .collect()
}

fn parse_oracle_name(s: &str) -> std::io::Result<OracleName> {
    // Derived from OracleName::ALL rather than a second list of names
    // here. The previous version was a string match that nobody updated
    // when the capi oracle landed, so the harness rejected an oracle it
    // contained. See OracleName::ALL.
    match OracleName::from_name(s) {
        Some(name) => Ok(name),
        None => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("unknown oracle: {s:?} (try {})", OracleName::all_names()),
        )),
    }
}
