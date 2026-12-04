# pkix-difftest

Differential testing harness for `pkix-path` against
[OpenSSL](https://www.openssl.org/) (`openssl verify`) and
[pyca/cryptography](https://cryptography.io/)
(`cryptography.x509.verification.PolicyBuilder`).

This is **dev tooling**, not a published library. The crate is
`publish = false`. It exists to surface verdict divergences between
`pkix-path` and the major real-world implementations so we can ship
`pkix-path` with confidence on chains that PKITS alone does not exercise.

See the parent issue [PKIX-7nsf](../.beads/) for the full design
rationale.

## 30-second pitch

PKITS exercises RFC 5280 §6.1 *as written*. Real-world certs and major
shipping implementations (OpenSSL, NSS, BoringSSL, BouncyCastle, JDK,
pyca/cryptography, Microsoft, Apple) all disagree with each other —
and with the literal spec — on dozens of corner cases (DN comparison,
critical-extension allowlists, clock-skew tolerance, negative serials,
RSA-PSS parameter encoding, …). Without a differential test harness,
`pkix-path` will inevitably ship a verdict on some real cert that
disagrees with what every TLS stack on Earth says, and we will not
know until a downstream user files an issue.

`pkix-difftest` runs each chain through `pkix-path` plus one or more
external oracles, classifies the resulting verdict tuple into one of
five buckets (`LooserThanWild`, `StricterThanWild`, `OracleDivergence`,
`DiagnosticDivergence`, `Agreement`), and emits a markdown + JSON
report.

## Quickstart

```sh
# 1. Bootstrap the pyca/cryptography venv (one-time):
./pkix-difftest/python/setup-venv.sh

# 2. Run on a single chain:
cargo run -p pkix-difftest -- single \
  pkix-difftest/tests/fixtures/good-chain.pem \
  --oracle pkix-path,openssl,pyca

# 3. Run on the NIST PKITS corpus:
cargo run -p pkix-difftest -- run pkits pkix-path/tests/pkits \
  --oracles pkix-path,openssl,pyca \
  --output-md pkix-difftest/baseline-pkits.md \
  --output-json pkix-difftest/baseline-pkits.json
```

The `single` subcommand prints one line per oracle and exits 0 / 1 / 2
for Pass / Fail / harness-error. The `run` subcommand emits a markdown
report (default to stdout when `--output-md` is omitted) and exits 0
when the report is produced (verdict counts inside the report are the
signal; non-zero exit means the harness itself failed).

## Architecture

```
pkix-difftest/
├── src/
│   ├── lib.rs         # Verdict, OracleName, Chain, PEM split
│   ├── main.rs        # CLI: single / run pkits|limbo|pem-tree|pem-multi
│   ├── classify.rs    # 5-class verdict classifier (worst-first)
│   ├── report.rs      # markdown + JSON writers (pure)
│   ├── oracles/
│   │   ├── pkix_path.rs   # in-process, system under test
│   │   ├── openssl.rs     # subprocess + stderr parser
│   │   └── pyca.rs        # Python sidecar + JSON IPC
│   └── corpus/
│       ├── pkits.rs       # NIST PKITS vectors.json loader
│       ├── limbo.rs       # x509-limbo limbo.json loader (PKIX-g9vc.2)
│       ├── pem_tree.rs    # recursive chain.pem tree walker
│       └── pem_multi.rs   # explicit-paths CLI corpus
├── python/
│   ├── pyca_oracle.py     # sidecar (chain JSON in, verdict JSON out)
│   └── setup-venv.sh      # idempotent venv bootstrap
├── tests/
│   ├── smoke.rs              # PKIX-7nsf.1
│   ├── openssl_oracle.rs     # PKIX-7nsf.2
│   ├── pyca_oracle.rs        # PKIX-7nsf.3 (skips if no venv)
│   ├── corpus_*.rs           # PKIX-7nsf.4
│   └── fixtures/             # PKITS 4.1.1 + 4.1.2 chains
├── baseline-pkits.md         # auto-generated PKITS (Tier-1) report
├── baseline-pkits.json       # PKITS machine-readable source of truth
├── baseline-pkits-analysis.md# PKITS curated bucket-by-bucket analysis
├── baseline-limbo.md         # auto-generated x509-limbo (Tier-2) report
├── baseline-limbo.json       # limbo machine-readable source of truth
├── baseline-limbo-analysis.md# limbo curated bucket-by-bucket analysis
└── baseline-pyca.md          # corpus-shape finding (see PKIX-g9vc)
```

## How to add a new oracle

1. Create `src/oracles/<name>.rs` with:
   ```rust
   pub fn verify(chain: &Chain) -> std::io::Result<Verdict> { ... }
   ```
2. Add `pub mod <name>;` to `src/oracles/mod.rs`.
3. Add a variant to `OracleName` in `src/lib.rs`.
4. Wire it into `parse_oracle_name` and `run_oracle` in `src/main.rs`.
5. Add an integration test under `tests/<name>_oracle.rs` using
   independent oracles (PKITS ground truth or the existing fixtures).

The oracle must:

* Return `Verdict::Fail { reason }` for actual verification failures.
* Return `Err(io::Error)` for *harness* failures (missing binary,
  malformed input, parse errors). Do NOT silently classify harness
  failures as `Fail` — the classifier needs to distinguish "we asked
  and got Fail" from "we couldn't even ask".
* Not perform shell interpolation. Use `std::process::Command` with
  explicit `arg(...)`.
* Produce deterministic reason strings (no timestamps).

## How to add a new corpus

1. Create `src/corpus/<name>.rs` with a struct that implements:
   ```rust
   impl Corpus for MyCorpus {
       fn iter(&self) -> Box<dyn Iterator<Item = io::Result<CorpusItem>> + '_> { ... }
   }
   ```
2. Each yielded `CorpusItem` has a `name` (used in reports), an
   optional `expected: Verdict` (corpus ground truth), and a `Chain`
   (leaf-first, with the trust anchor present as the last cert).
3. Per-chain errors must be reported as `io::Result` items, not
   silently skipped — the classifier reports per-chain harness errors
   as a separate category.
4. Wire the new corpus into `CorpusCmd` in `src/main.rs`.

## How to re-run a baseline

```sh
cargo run --release -p pkix-difftest -- run pkits pkix-path/tests/pkits \
  --oracles pkix-path,openssl,pyca \
  --output-md pkix-difftest/baseline-pkits.md \
  --output-json pkix-difftest/baseline-pkits.json \
  --title "PKITS baseline (pkix-path vs openssl vs pyca)" \
  --sample-size 50
```

The committed `baseline-pkits.json` is the source of truth. After a
change that affects any verdict, re-run the harness, then `git diff`
the `.json` to see exactly which chains moved between classes. Update
`baseline-pkits-analysis.md` to reflect the new state.

## CI integration

The PKITS corpus runs on every push and pull request via
[`.github/workflows/diff-harness.yml`](../.github/workflows/diff-harness.yml).
The workflow invokes [`scripts/ci-diff-baseline.sh`](scripts/ci-diff-baseline.sh),
which runs the harness and asserts that the verdict-class `summary` and
`ground_truth_disagreements` fields match the committed
`baseline-pkits.json`.

What the CI script intentionally does *not* diff:

- Per-chain `classified[]` reason strings. OpenSSL minor releases reword
  diagnostics ("unable to get local issuer certificate" tweaks across
  3.0 → 3.2) and pyca/cryptography releases change error formatting. A
  reason-string change flips chains between Agreement and
  DiagnosticDivergence without any pkix-path behaviour change — false
  positives the CI script is built to suppress.

What CI does diff:

- `summary`: per-verdict-class counts (Agreement, LooserThanWild,
  StricterThanWild, OracleDivergence, DiagnosticDivergence, total).
- `ground_truth_disagreements`: number of chains where the worst
  verdict disagrees with the corpus expected_result (limbo only).

If CI fails with a diff, the workflow uploads the fresh JSON as a
build artefact (`pkits-fresh-report`). To accept the new state as
intentional:

```sh
# Download the artefact, then locally:
cp <fresh-pkits.json> pkix-difftest/baseline-pkits.json
# Regenerate the markdown report + analysis:
cargo run --release -p pkix-difftest -- run pkits pkix-path/tests/pkits \
  --oracles pkix-path,openssl,pyca \
  --output-md pkix-difftest/baseline-pkits.md
# Update baseline-pkits-analysis.md to reflect the new bucket counts.
# Commit all three: .json, .md, -analysis.md.
```

The x509-limbo Tier-2 corpus is *not* run in CI today because the
~88MB testdata is out-of-tree (lives in `~/GIT/x509-limbo`) and a full
run is ~14 minutes. A scheduled nightly limbo job is filed as a
follow-up; see PKIX-klku notes. Its committed baseline *is* gated,
though, by the second job described next, which needs no corpus and no
oracle.

## The crypto backend is a dimension, and it is compared per signature

Two implementations of the same signature algorithm can disagree, and at
most one of them is right. Until `PKIX-hbzo.4` this harness could not see
that: every configuration it ran was RustCrypto, and varying which of
`pkix-path`'s curve features were enabled does not vary who does the
arithmetic. `PKIX-hbzo.2` deleted the `baseline-limbo-allfeatures.*`
files for that reason -- a committed file claiming to be a configuration
that cannot differ from the primary one reads as coverage and is not.

The second implementation is **ring** (BoringSSL-derived, hand-written
assembly, no code shared with RustCrypto), in
`src/ring_verifier.rs`. `PKIX-hbzo.4` filed this as wolfCrypt work
blocked on a C-library linkage; ring reaches the same goal with no
linkage and was already in `Cargo.lock` transitively via
`hickory-resolver`. wolfCrypt stays worth adding as a third.

### Why there is no `baseline-*-ring.json`

Because it would be `PKIX-hbzo.2`'s mistake in mirror image. ring's
algorithm set is a subset of `pkix-path`'s, so a whole-harness run under
ring would differ from the primary baseline almost entirely in chains
whose algorithms ring does not implement. The file would look like a
path-validation difference and be a capability list.

Measured over the corpora, ring alone declines roughly 930 of 70,500
signature comparisons, concentrated in: ECDSA with SHA-512 (no verifier
at all), ECDSA on curves other than P-256 and P-384 (so every P-521 and
Brainpool chain), SM2, Ed448, ML-DSA, and `RSASSA-PSS` whose salt length
is not the digest length.

So the comparison is made where it means something -- per signature,
in `tests/two_implementations_agree.rs`:

```
two implementations over 404 PKITS + 3206 trust-store certificates:
  agree-valid   3735
  agree-invalid 64944
  one-cannot    1838
  DISAGREE      0
```

That is 68,679 signatures checked twice. A whole-corpus path-validation
run would check far fewer, because validation stops at the first failure
and only ever reaches signatures on candidate paths.

### The four outcomes, and why only one is a bug

`agree-valid` and `agree-invalid` are the two implementations agreeing.
`one-cannot` is a capability gap: one of them says "not my algorithm",
reported through `VerificationErrorKind::UnsupportedAlgorithm`,
`UnsupportedKey` or `MalformedKey`, which is the vocabulary `pkix-path`
already distinguishes from `InvalidSignature`. `DISAGREE` is one saying
the signature verifies and the other saying it does not, and the test
fails on it.

Keeping `one-cannot` in its own bucket is the whole design. Fold it into
disagreements and ring's missing curves report as ~930 findings that
bury the one that matters.

**The test earned this on its first run, against its own author.** It
reported four disagreements, all `RSASSA-PSS` in ICAO CSCA roots, and the
cause was the ring verifier reading the PSS parameters loosely: those
certificates are SHA-256 with MGF-1 SHA-256 and `saltLength` **20**, the
RFC 4055 default that exists for SHA-1's digest size, while ring's
`RSA_PSS_*_SHA256` fixes the salt at 32. Ring was being asked to verify
a salt-20 signature as a salt-32 one and correctly refused; RustCrypto
read the real salt length and correctly accepted. Both were right. The
parameters are now parsed with the same `rsa::pkcs1::RsaPssParamsOwned`
that `pkix-path` uses, so the comparison differs in the arithmetic and
not in the reading, and a PSS variant ring cannot express is reported
unsupported.

The per-algorithm breakdown the test prints is there so that a row like
"42 sha256WithRSA" can be told from a bug in the verifier's algorithm
mapping. It names which side declined and with which kind; those 42 are
`both`.

## A disagreement count is not a coverage figure

`ci-diff-baseline.sh` compares a fresh run against the committed
baseline, so a **new** disagreement fails it. What it cannot catch is
the recorded set being wrong. An entry filed as a deliberate policy
choice that is really a bug stays invisible for as long as nobody
re-reads it, and the gate reports success the whole time.

That matters here more than it would elsewhere, because of the size of
the numbers. The limbo baseline once recorded **2,902** ground-truth
disagreements. Pinning them meant they could not change silently. It
said nothing whatever about whether the explanations on file were still
right, and a committed count that large reads as coverage to anyone who
does not open the file.

It was also wrong, and nothing noticed for six months. See
[the 2,902](#the-2902-and-why-it-is-42).

So there is a second gate, and it asks the other question: *are the
disagreements we have understood?*

- [`disagreements.toml`](disagreements.toml) is the ledger: each
  corpus's posture — which rules apply, and how many entries nobody has
  read yet.
- [`scripts/classify-disagreements.py`](scripts/classify-disagreements.py)
  holds the per-entry classifications for limbo, each carrying a `class`
  from a fixed vocabulary and the rationale that justifies it, grouped
  so one reason is stated once rather than restated per entry. It also
  regenerates
  [`disagreement-classification.md`](disagreement-classification.md),
  so the counts cannot drift from the baseline they describe.
- [`scripts/check-disagreements.py`](scripts/check-disagreements.py)
  enforces totality across both. `--all` discovers every
  `baseline-*.json` and requires a `[corpus.*]` section for each, so a
  new corpus cannot arrive exempt.
- It runs as its own CI job, because it needs no harness binary, no
  oracles and no network, and therefore covers corpora the PKITS job
  does not.
- `--self-test` exercises the script's own failure paths against
  synthetic input, and CI runs it first. A gate whose failures are
  untested has the very problem this one was written to fix — which is
  not hypothetical: see the single-oracle hole below.

It fails in five directions, which is the point:

| what happened | why that is a failure |
|---|---|
| a disagreement nothing accounts for | a new one appeared, or a budget was lowered without the work |
| a classification naming a chain that no longer disagrees | a ledger that keeps explaining something that is gone is fiction |
| the budget has slack in it | slack lets the debt grow back silently |
| the ledger and the classification module disagree about one entry | one of the two is wrong, and the budget is then measuring nothing |
| a malformed entry — no rationale, unknown class, unknown rule, undeclared corpus | exits 2, because the ledger cannot be trusted to answer |

### The budget is the honest part

A set too large to hand-read in one sitting cannot honestly be
classified in one sitting either, and pretending otherwise would produce
rubber-stamped rationales — worse than a number, because they would read
as understanding. So the debt is declared and pinned, and the gate fails
if the unexamined count goes **either** above or below it: above means
something new, below means work was done without the ledger being
lowered to match. It can only ratchet down.

The current state:

| corpus | disagreements | classified | unexamined |
|---|---:|---:|---:|
| `pkits` | 1 | 1 | 0 |
| `limbo` | 35 | 35 | 0 |
| `ct-tier3` | 0 | — | 0 |
| `ct-tier3-allfeatures` | 0 | — | 0 |

`ct-tier3` is a CT-log scrape: an unlabelled corpus with no expected
results, so its zero is structural rather than clean. It is declared
anyway, because an undeclared baseline fails the gate and that is the
right default — a new corpus should have to state its posture rather
than be silently exempt.

Nothing is unexamined now, so the budget is zero and a new disagreement
fails this gate until someone says what it is.

### Does the lint layer own what `scope` says it owns?

34 of the 37 are classified `scope` — the rule belongs to `pkix-lint` or
`pkix-lint-cabf` rather than to path validation. That is checkable, and
`lint-limbo` checks it:

The count is regenerated, not maintained by hand: run
`classify-disagreements.py` and it prints the tally it just wrote. It
said "32 of the 35" until PKIX-0v36, which is the hazard of putting a
derived number in prose beside the tool that derives it.

```sh
# The scope-classified ids, one per line — read from the same GROUPS
# table the classification is built from, so the two cannot drift.
python3 -I - <<'EOF' > /tmp/scope-ids.txt
import importlib.util, sys
spec = importlib.util.spec_from_file_location(
    "c", "pkix-difftest/scripts/classify-disagreements.py")
m = importlib.util.module_from_spec(spec)
sys.path.insert(0, "pkix-difftest/scripts")
spec.loader.exec_module(m)
print("\n".join(n for cls, _h, _r, members in m.GROUPS
                 if cls == "scope" for n in members))
EOF

# Then lint every certificate of each, at its real chain position.
cargo run --release -p pkix-difftest --features lint-oracles -- \
  lint-limbo third_party/x509-limbo/limbo.json --ids /tmp/scope-ids.txt \
  > pkix-difftest/lint-coverage.json
```

`classify-disagreements.py` joins that against the lint each entry's rule
*would* belong to — `OWNING_LINT` in that script, which names the owner
whether or not it exists — and the result is a table in
`disagreement-classification.md`.

**33 of 33 are covered**, out of a total implemented catalogue of 27
lints.

Both numbers moved with the citation audit, in opposite directions and
for unrelated reasons. The entry count went to 33 because the
`scope` group gained one. The catalogue went to 27 net of three changes:
`rfc5280.cert.eku.server_auth` was deleted outright, since RFC 5280
§4.2.1.12 requires no `extendedKeyUsage` purpose and
`cabf.br.tls.eku.server_auth` already carried the real CA/B Forum rule;
`rfc5280.cert.bc.leaf_not_ca` became
`cabf.br.tls.bc.subscriber_ca_flag`, which still fires on
`webpki::ca-as-leaf` and `webpki::ee-basicconstraints-ca`, so no
coverage moved with it; and `rfc5280.cert.extensions.criticality_preference`
was added to the set, having been implemented and firing but never
listed.

It was 4 of 32 when PKIX-x2gx first measured it: 27 entries named a
rule no lint in this workspace implemented, and 1 named a lint that
existed and missed its case. `PKIX-9kag` wrote the missing ones — eight
RFC 5280 lints, three CA/B Forum TLS BR lints, and the widening of
`cabf.br.tls.spki.rsa_key_size` to BR 6.1.5's second bullet (the modulus
bit length being a multiple of 8, which the RSA-2052 root of
`webpki::forbidden-rsa-not-divisible-by-8-in-root` is not).

Three of the ids PKIX-9kag planned are not the lints that got written,
because the plan had the owning document or the reachability wrong. Two
of them turned out to be one lint, which is why twelve planned items
became eleven lints and a widening:

- The four `webpki::aki::root-with-aki-*` entries were filed against an
  `rfc5280.cert.aki.fields` lint. RFC 5280 §4.2.1.1 marks all three AKI
  fields OPTIONAL and adds no pairing rule, so two of those four shapes
  are RFC-legal; what forbids them is CA/B Forum BR §7.1.2.1.3's Root CA
  field table, which all four descriptions quote.
- `webpki::aki::root-with-aki-ski-mismatch` was recorded as out of
  reach for a certificate-scope lint, needing the issuer's SKI. For a
  *root* the issuer is the certificate itself, so the comparison is an
  ordinary single-certificate check. All five AKI entries are therefore
  one lint, `cabf.br.tls.aki.root_profile`. BR §7.1.2.11.1 says the same
  thing about non-roots and genuinely is out of reach; that is the one
  the lint declines.
- `webpki::san::san-critical-with-nonempty-subject` was filed against
  `rfc5280.cert.san.criticality`. RFC 5280 §4.2.1.6 states that half as
  a SHOULD, so an `rfc5280` lint at `Error` severity would assert a MUST
  the RFC does not contain; BR §7.1.2.7.12 states it as a MUST NOT, and
  the lint is `cabf.br.tls.san.criticality`.

Two things that had to be got right before the number meant anything,
both of which first produced a vacuous "32 of 32 covered":

- **Position.** `LintOracle::lint_cert` has no chain context and assumes
  `SubjectKind::Leaf`, so every intermediate was being asked a leaf's
  questions and `cabf.br.tls.eku.server_auth` fired on 31 certificates it
  does not apply to. `lint_cert_at` takes the position; the driver passes
  each certificate's real one.
- **Relevance.** "Some lint fired" is not coverage.
  `cabf.br.tls.validity.max` fires on all 32, because x509-limbo mints
  certificates well past the CA/B Forum's 398-day cap — a fact about the
  corpus, not evidence that anything here owns CN/SAN consistency. The
  join is against the lint that owns the rule in question, and
  `UNIVERSAL_LINTS` excludes that one by name.

The second guard matters more now than it did, because the vacuous
reading and the honest one give the same number. 32 of 32 here means
each entry's *own* owning lint fires on it, with the owner named per
entry in `OWNING_LINT`; `lint-coverage.json` records the whole finding
set per certificate, so the claim is re-derivable rather than taken on
faith.

`zlint` is not installed here, so the measurement is `pkix-lint` plus
`pkix-lint-cabf`. That is the right scope for the question being asked
— whether *this* workspace owns the rule — but it means the figure is
not a statement about what a consumer running zlint would catch, in
either direction.

One entry's owning lint moved under `PKIX-64rb`, and the reason is
worth recording because it is a fact about this measurement rather than
about the corpus.

Until then, every lint that decoded an extension in order to check its
contents reported a decode failure as its own `Error`, so one malformed
`subjectAltName` drew a finding from each of the six lints that read
it. `rfc5280.cert.san.dnsname_syntax` recorded 567 findings over
x509-limbo's 39,975 certificates, of which only 49 were about a
`dNSName`. `PKIX-64rb` gave the decode to one lint,
`rfc5280.cert.extensions.syntax`, and had every reader return
`NotApplicable`:

| | before | after |
|---|---:|---:|
| `rfc5280.cert.san.dnsname_syntax` | 567 | 49 |
| `cabf.br.tls.san.required` | 1,493 | 975 |
| `rfc5280.cert.extensions.syntax` | — | 519 |
| all lints, every certificate | 6,407 | 5,887 |

`webpki::malformed-aia` is the entry that moved: its
`authorityInfoAccess` value is the nine ASCII bytes of the word
"malformed", which violates RFC 5280 §4.2 rather than §4.2.2.1's `SIZE
(1..MAX)` — you cannot reach the size constraint without decoding
first. So its owner is now `rfc5280.cert.extensions.syntax`, and
`rfc5280.cert.aia.non_empty` (named `aia.syntax` for the few hours
between the two beads) keeps the half the decoder does not enforce.

A consequence to know about if you build a lint set by hand: a set that
holds any content lint must hold `rfc5280.cert.extensions.syntax`, or a
certificate whose extension no parser accepts passes silently. The
three profiles in this workspace that bundle content lints all do.

### The 2,902, and why it is 42

Worth recording, because the failure was exactly the one this gate
exists to catch, and the gate did not exist yet.

The old baseline ran three oracles. OpenSSL and pyca/cryptography were
answering *"is this path valid?"* while the corpus asked *"is this path
valid for this name?"* — so they passed chains built for the wrong name
and showed up as disagreeing with the oracle that got the question
right. `OracleName::honours_peer_identity` now makes them abstain on any
chain that states a peer name, which is 9,796 of x509-limbo's 9,807
testcases. The old three-oracle baseline therefore cannot be reproduced
by the current harness at all.

Once `pkix-path` itself checked the stated identity, the whole
703-chain `bettertls::nameconstraints` family left the disagreement set,
because `pkix-path` now rejects those chains. That family was the
dominant signal, and `baseline-limbo-analysis.md` had attributed it to a
documented name-constraints policy choice. 2,902 became 42, and then 35
as the defects it exposed were fixed.

Two lessons are baked into the current design:

- **A rule must not be vacuously true.** Every entry in a one-oracle
  baseline trivially satisfies "all oracles agree" — a set of one
  verdict has one distinct element — so a rule phrased that way would
  have excused all 42 while no other implementation had been consulted.
  `dissent.py` names that shape `uncorroborated`, keeps it out of the
  rule table, and `--self-test` has a case for it.
- **A second opinion has to come from somewhere.** Since the harness's
  other oracles abstain here, `classify-disagreements.py` wires
  OpenSSL's own `-verify_hostname` / `-verify_ip` and runs it twice, once
  permissively and once with `-x509_strict -purpose sslserver`. The
  difference between the two localises an entry to profile strictness
  rather than to path validation, and it is what 39 of the 42
  classifications rest on. Wiring the abstaining oracles properly is
  PKIX-rnsv.

The exercise returned **two** defects, worth stating in both directions —
32 of the remaining 35 are rules this workspace deliberately leaves to
`pkix-lint` and `pkix-lint-cabf`, and the other 3 are the harness's own
configuration. Reading past those is what the two defects cost, and
between them they took **seven** entries out of the set:

- `rfc5280::ca-empty-subject` — a CA:TRUE certificate with an empty
  subject accepted as an issuer and as a trust anchor, against RFC 5280
  §4.1.2.6. Fixed in PKIX-5wak, which also closed a name-chaining bypass
  found on the way: `check_issuer_linkage` used to skip the §6.1.3(a)(4)
  DN comparison whenever the working issuer had an empty subject and a
  critical SAN, so a leaf naming *any* issuer validated under an unnamed
  CA.
- `bettertls::pathbuilding` tc44, tc71 and tc77 — an
  `emailProtection`-only CA could issue a TLS server certificate, because
  `required_leaf_eku` is leaf-only and nothing constrained a CA's EKU.
  Fixed in PKIX-etms by `ValidationPolicy::enforce_ca_eku`, which also
  took tc5, tc12 and tc38 with it.

Those last three had been classified `corpus-expectation` here, on the
reasoning that nothing in their certificates violates RFC 5280 §6.1 —
true, and beside the point, because the corpus was not claiming a §6.1
violation. BetterTLS states the reason in its own metadata, one file away
in the vendored corpus, as `requiredFeatures:
["INVALID_REASON_BAD_EKU"]`. Both defects were in the minority where
permissive OpenSSL did *not* corroborate `pkix-path`, which is the column
that earned its keep; the misclassification was in reading that column's
strict half as generic profile strictness instead of looking up what the
corpus actually asserted.


## Tier-2: x509-limbo corpus

[x509-limbo](https://github.com/C2SP/x509-limbo) is the curated
~9.7k-testcase chain-validation corpus that pyca/cryptography's
verifier tests run against. The harness ships a first-class loader
(`pkix-difftest/src/corpus/limbo.rs`) that filters to the
RFC-5280-shaped subset (drops CLIENT validation, feature-tagged
cases, max-chain-depth outliers, and CRL-bearing cases — 9726
cases remaining of 9773) and threads per-testcase `validation_time`
through every oracle.

```sh
# 1. Clone x509-limbo (~88MB, one-time):
git clone --depth=1 https://github.com/C2SP/x509-limbo.git ~/GIT/x509-limbo

# 2. Run the harness (full corpus ≈14 min on a modern workstation):
cargo run --release -p pkix-difftest -- run limbo \
  ~/GIT/x509-limbo/limbo.json \
  --oracles pkix-path,openssl,pyca \
  --output-md pkix-difftest/baseline-limbo.md \
  --output-json pkix-difftest/baseline-limbo.json \
  --title "pkix-difftest baseline (x509-limbo Tier-2)"
```

Committed baseline files:

* `baseline-limbo.json` — machine-readable, lossless source of truth
  (`pkix-path`'s own default features, which are now the `rustcrypto`
  umbrella — see the note on the retired secondary baseline below).
* `baseline-limbo.md` — auto-generated per-bucket detail.
* `baseline-limbo-analysis.md` — bucket-by-bucket analysis of the
  **retired three-oracle baseline**, kept as the historical record it
  is. Its headline attribution has been withdrawn; see
  `disagreement-classification.md` for what replaced it and why.
* `disagreement-classification.md` — what each current disagreement is,
  regenerated by `scripts/classify-disagreements.py`.

After a code change that affects any verdict, re-run the harness,
`git diff` the `.json`, and update the analysis MD with any new
buckets or net-count shifts.

## Tier-3: CT log scrape corpus

[`python/fetch-ct.py`](python/fetch-ct.py) scrapes a window of cert
chains from a public RFC 6962 CT log (default Cloudflare Nimbus2026)
into a chain.pem tree consumable by `pkix-difftest run pem-tree`.
The Tier-3 corpus is real-world-wild chains: not curated like PKITS,
not adversarial like x509-limbo. Its purpose is to surface verdict
divergences on production traffic that Tier-1 and Tier-2 do not
exercise.

```sh
# 1. Scrape (default: 1000 x509_entry chains from Cloudflare
#    Nimbus2026, ~3 seconds end-to-end, ~16MB on disk).
python3 pkix-difftest/python/fetch-ct.py

# 2. Run the harness over the resulting tree (default storage location
#    is ~/PKIX-CT-CORPUS/<log-shard>/; override with $PKIX_CT_CORPUS
#    env var or --out-dir).
cargo run --release -p pkix-difftest -- run pem-tree \
    ~/PKIX-CT-CORPUS/Nimbus2026 \
    --oracles pkix-path,openssl,pyca \
    --output-md  pkix-difftest/baseline-ct-tier3.md \
    --output-json pkix-difftest/baseline-ct-tier3.json
```

### Storage strategy

Tier-3 raw chains are stored **out of tree** by design. The committed
artefacts are summary JSON files plus
[`baseline-ct-tier3-analysis.md`](baseline-ct-tier3-analysis.md); the
~16MB chain tree lives at `$PKIX_CT_CORPUS` (default
`~/PKIX-CT-CORPUS/`).

Rationale: a meaningful Tier-3 scrape is at least 1000 chains
(~16MB). Refreshing the baseline regularly would balloon git history,
while the specific cert bytes are not what it measures — Tier-3's purpose
is statistical-shape signal, not RFC-numbered conformance vectors. The
JSON summaries and per-class counts are sufficient for differential
analysis; per-chain reason strings drift with OpenSSL minor releases
and pyca version bumps (same false-positive surface CI suppresses for
PKITS).

### Tier-3 design constraints

* **x509_entry only.** Log entries are either ``x509_entry`` (final
  issued certs) or ``precert_entry`` (pre-issuance shape with the CT
  poison extension, never deployed as TLS certs). The fetcher keeps
  only x509_entry chains — those are what real consumers ask
  validators to verify.

* **Trust anchor via the system bundle.** CT log entries do NOT
  include the root cert. The fetcher resolves the root by Subject DN
  in a PEM bundle (default `/etc/ssl/certs/ca-certificates.crt`; pass
  `--trust-bundle` to override). Chains whose root is not in the
  bundle are skipped (counted as `root_not_in_bundle` in the
  scrape-summary).

* **Log-included roots are handled.** Some CT logs (e.g. Cloudflare
  Nimbus shards) ship the root cert in the entry's intermediate chain
  as a convenience; others omit it. The fetcher detects a self-signed
  last-intermediate and prefers the log-shipped copy over the bundle
  copy (so chain bytes stay provenance-correct), avoiding a duplicate
  root that would trigger the harness to verify the root's own
  self-signature inside the §6.1 walk.

* **Stdlib only.** Mirrors `limbo-to-pem-tree.py`: the fetcher must
  run from system Python without the pyca venv so it stays trivial to
  run on minimal CI runners (even though Tier-3 is not currently in
  CI).

See [`baseline-ct-tier3-analysis.md`](baseline-ct-tier3-analysis.md)
for the curated walkthrough of the 2026-05-11 baseline.

### The retired secondary baseline (PKIX-wmch)

There used to be a second limbo baseline built with
`--features rustcrypto`, to reach the real-world ECDSA P-384 chains
(Apple, Cloudflare, Akamai, StackOverflow) in the `online::*` testcases.
`baseline-limbo-allfeatures.{json,md}` is gone, because that
configuration no longer exists.

`pkix-path`'s default feature set is now `["rustcrypto"]`, and
`pkix-difftest` depends on it without `default-features = false`, so the
*default* harness build already enables `rsa`, `p256`, `p384`, `p521`
and `ed25519`:

```sh
cargo tree -p pkix-difftest -e features | grep 'pkix-path feature'
```

`--features rustcrypto` is therefore a no-op, and the two baselines
could not differ. Keeping a second file that claimed to be a different
configuration was the same failure as a disagreement count that reads as
coverage, so it was deleted rather than regenerated. The four `online::*`
P-384 chains it existed for now pass in the primary baseline.

`baseline-ct-tier3-allfeatures.json` is left alone: it was captured
before the default changed, when the two configurations really did
differ, and its verdicts still differ from its sibling's. It is a
historical capture rather than a phantom. Both ct-tier3 baselines have
zero ground-truth disagreements — a CT scrape has no expected results —
so neither bears on the classification.

## Demo: running the entire x509-limbo corpus (legacy PEM-tree path)

This section predates the proper LimboCorpus loader (see "Tier-2"
above for the supported workflow). It is kept for reference because
the PEM-tree converter is still useful for ad-hoc cherry-picking of
testcases into shareable on-disk corpora. Prefer `run limbo` for any
baseline run.

x509-limbo is the corpus the parent epic PKIX-7nsf originally called
"Tier 2: pyca corpus" (see `baseline-pyca.md` for the discovery that
pyca's `tests/x509/` is parser-shaped, not chain-shaped).

```sh
# 1. Clone x509-limbo (~88MB, one-time):
git clone --depth=1 https://github.com/C2SP/x509-limbo.git ~/GIT/x509-limbo

# 2. Convert testcases into a chain.pem tree (stdlib-only, ~10s):
python3 pkix-difftest/python/limbo-to-pem-tree.py \
  ~/GIT/x509-limbo/limbo.json /tmp/limbo-pem-tree

# 3. Run the harness (full corpus is ~15 min with all three oracles):
cargo run --release -p pkix-difftest -- run pem-tree /tmp/limbo-pem-tree \
  --oracles pkix-path,openssl,pyca \
  --output-md /tmp/limbo-baseline.md \
  --output-json /tmp/limbo-baseline.json \
  --title "x509-limbo demo (pkix-path vs openssl vs pyca)" \
  --sample-size 30
```

Each converted testcase lives at `<output_dir>/<safe_id>/` with a
`chain.pem` (consumed by the harness) and a sibling `meta.json`
capturing the limbo metadata (`expected_result`, `validation_kind`,
`validation_time`, features) for cross-reference against the harness
report.

### Demo-path limitations

Not a substitute for the real LimboCorpus integration:

* **`validation_time` is ignored** — the harness uses the system
  clock for every chain. Testcases whose chain was valid only at a
  specific past time will appear expired and pile up in
  `Agreement(Fail)`.
* **`expected_result` is not threaded through** — the harness's
  PEM-tree loader yields `expected: None`. Cross-reference manually
  via `<output_dir>/<id>/meta.json` and the JSON report.
* **`has-crl` testcases are filtered** at conversion time (CRL
  revocation is out of harness scope).
* **Non-self-signed trust anchors** (~2.5% of testcases by sample)
  fail the chain auto-detection heuristic and surface as per-chain
  harness errors in the report. Limbo's schema permits them; the
  harness's `Chain::from_pem_bytes` requires a self-signed last
  cert.

These are exactly the gaps PKIX-g9vc closes; until then, this is the
fastest way to see the harness exercise a large real-world corpus.

## Limitations

* The harness requires the trust anchor to be the **last** cert in
  the chain. Real-world TLS chains typically omit the root; you must
  append it from a trust store before running the harness. The
  PKITS and LimboCorpus loaders both handle this from corpus
  metadata; the PEM-tree and PEM-multi loaders require pre-assembled
  full chains.
* Per-chain `validation_time` threading: PKITS uses
  per-testcase times from `vectors.json`, LimboCorpus uses
  per-testcase RFC 3339 times from `limbo.json` (with a 2023-11-14
  fallback when null), pyca demo-mode PEM-tree uses the system
  clock. Mix accordingly.
* CRL revocation is not exercised. The harness compares path
  verdicts only; revocation differential testing is a separate
  problem (OCSP responder semantics, CRL distribution-point
  matching). Out of scope for this harness (tracked as PKIX-emf1).
* The CT-log scrape (Tier-3 corpus) is a separate workflow; it does
  not affect the PKITS or limbo paths.

## Independent oracle discipline

Per `AGENTS.md` test integrity rules, no test in this crate uses
`pkix-path` as its own oracle. The fixtures under `tests/fixtures/`
were chosen because they have **independent** oracles:

* `good-chain.pem` is PKITS 4.1.1 ("Valid Signatures Test1") with
  PKITS ground truth `ShouldValidate: true`. Cross-checked against
  `openssl verify` (exit 0) and `pyca` (verdict pass).
* `bad-chain.pem` is PKITS 4.1.2 ("Invalid CA Signature Test2") with
  PKITS ground truth `ShouldValidate: false`. Cross-checked against
  `openssl verify` (exit 2, "certificate signature failure") and
  `pyca` (verdict fail, "signature does not match").

The smoke tests assert that `pkix-path`'s verdict matches both
PKITS and OpenSSL on those chains.
