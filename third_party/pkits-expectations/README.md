# What seven implementations expect of NIST PKITS

`table.md` is the artifact. This file is why it exists, where each column
comes from, and what it is careful not to claim.

## The gap this fills

NIST's PKITS — the X.509 Path Validation Test Suite — is 249
certification-path tests, and it is the only corpus that systematically
exercises certificate policy processing, policy mapping,
`inhibitAnyPolicy` and name constraints. It was developed by NIST with
BAE Systems and the NSA, it is public domain as a United States
Government work under 17 U.S.C. 105, and it is **version 1.0.1, posted
2011-04-14 and untouched since.**

Several projects import it. Each tests itself and publishes nothing.
Searching on 2026-11-29 for pass/fail tables from current OpenJDK or
BouncyCastle found none: what exists is the suite embedded in individual
test trees, which is a different thing from a comparison.

So this harvest reads what those projects have already committed. An
expectation checked into a test file is that project's published
behaviour, which gives the table without running anyone else's code.

## The four harvested columns

Each has a `gen.py` that fetches the project's material at a recorded
version, extracts one expectation per PKITS test, and writes
`expectations.json`. `--check` re-fetches and reports drift, with exit
codes matching `../trust-stores`: 0 agreement, 1 drift, 2 could not tell.

| column | project | material | runs |
|---|---|---|---|
| `go` | Go `crypto/x509` | `pkits_test.go`, at `go1.25.0` | the policy sections only |
| `bouncycastle` | bc-java JCE provider tests | `NistCertPathTest`, `NistCertPathReviewerTest`, at `r1rv82` | 56 subparts |
| `aosp` | `platform/external/nist-pkits` | generated JUnit tests plus their generator | everything but the policy sections |
| `heimdal` | Heimdal `lib/hx509`, as Apple ships it | `data/nist-data`, `data/nist-data2` | 106 tests, 39 carried and not run |

The three measured columns — `pkix-path`, `openssl`, `pyca` — come from
`pkix-difftest/baseline-pkits.json`, read programmatically rather than
transcribed.

## Joining them is most of the work

A PKITS test is named by section number and title, and sixteen sections
carry several tests because the same chain runs against several initial
policy sets. So the dotted number alone is not an identifier. The four
sources name tests four different ways, and `pkitscommon.Manifest`
asserts each index is injective over all 249 rather than trusting it:

- **Go** writes the full name verbatim, as does our own baseline. No
  normalisation.
- **AOSP** and **Heimdal** write the dotted number. `by_dotted` refuses
  an ambiguous lookup instead of guessing; it never has to, because every
  section with subparts is in 4.8, 4.10 or 4.12 and neither source
  reaches those. The one exception, Heimdal's `4.10.1`, is reported
  rather than assigned — see below.
- **BouncyCastle** names methods after titles, and its names are *not* a
  mechanical transform of the suite's: three of 44 differ in more than
  case. So the join is on the certificates a call names plus its initial
  state, which is data rather than convention and is injective over the
  manifest. The method name is kept only as a cross-check; the three
  mismatches are reported.

## What the extraction found along the way

These are findings, not incidental notes, and each is recorded in the
relevant `expectations.json`.

**Go and AOSP cover disjoint halves.** Go runs 4.8–4.12 and nothing else.
AOSP runs everything *except* 4.8–4.12, because its generator says
`# TODO: this script needs to be fixed to support the test cases in 4.8
to 4.12` and skips them. Between them the suite is covered; neither
covers it alone. `aosp/gen.py` re-reads that comment every run and fails
if it disappears, so the gap cannot silently close without the column
growing.

**BouncyCastle's harness couples two initial-state inputs.** Its helpers
do

    if (policies != null) {
        params.setExplicitPolicyRequired(true);
        params.setInitialPolicies(policies);
    }

so it cannot express a subpart that constrains the initial policy set
*without* requiring explicit policy — 4.8.6, 4.8.10 and 4.8.11 are all
that shape. Twelve of its calls therefore run a stricter configuration
than the suite specifies; they are joined and flagged under
`ran_a_stricter_initial_state` rather than dropped or silently equated.

**BouncyCastle also runs ten calls that are not PKITS tests.**
`testUserNoticeQualifierTest15` makes three calls where 4.8.15 is one
test, and `testInvalidCASignatureTest2` substitutes a different
end-entity certificate than the suite's. Recorded under
`calls_with_no_pkits_subpart`.

**Heimdal's table has one row whose comment and data disagree.** Of 107
rows cross-checked against the certificate they verify, one fails:

    # 4.10.1 Valid Policy Mapping Test1, subtest 1 - Reject - ...
    1 InvalidSelfIssuedrequireExplicitPolicyTest8EE.crt

That certificate is 4.9.8's. The comment is prose and the certificate is
what `hxtool verify` actually reads, so the row cannot be assigned either
way; it is reported under `nist_data2_rows_not_assigned`. The cross-check
is a gate, not a formality — without it this row would have been filed
under the wrong test.

**Heimdal is the only source that states why it declines a test.**
`nist-data2` records three, in its own words: DSA ("Application can not
process DSA signatures"), and two as "unrecognized critical extension".
That is the difference between getting a test wrong and not implementing
the feature, said by the implementation rather than inferred here.

**Eight apparent disagreements were an artefact of our own harness.** The
OpenSSL CLI and pyca's verifier take no initial-policy-set, so on the 35
vectors that specify one they were asked a different question than the
suite asks. `pkix-difftest` already records which oracles honour those
inputs; `table.py` reads that and marks the 35 `not-comparable` rather
than counting them as disagreements. Publishing them would have measured
the harness.

## What the table does not claim

**Three columns are measurements and four are not.** Go, BouncyCastle,
AOSP and Heimdal were never run here. A committed expectation is evidence
of behaviour and a test file says what was true when it was written.

**A test a project does not run is not a test it fails.** The vocabulary
keeps `not-attempted`, `attempted-and-skipped`, `not-comparable` and
`declined` apart from `expects-pass`/`expects-fail` precisely so that
"declined by design" cannot be rendered as a failure. webpki declining
policy trees is not a gap in webpki, and the same courtesy is owed to
every column here.

**Each harvested column measures a different thing.** Go runs
`policiesValid` on a path it is given, not `Certificate.Verify`.
BouncyCastle's two classes are two different APIs and are reported
separately. AOSP's generated tests exercise whatever platform validator
the Android they ran on provided. Each `expectations.json` says so in
`what_is_measured`, and the table repeats it.

## The sanity check that matters

108 tests were run by four or more columns and all of them agreed, and
**all 108 match the suite's own answer.** They are the uncontroversial
ones — basic signatures, validity dates, name chaining, basic
constraints, name constraints. A wrong join would show up here as
unanimous-and-wrong rows, and there are none.

## Running it

```
python3 -I third_party/pkits-expectations/go/gen.py
python3 -I third_party/pkits-expectations/bouncycastle/gen.py
python3 -I third_party/pkits-expectations/aosp/gen.py
python3 -I third_party/pkits-expectations/heimdal/gen.py
python3 -I third_party/pkits-expectations/table.py
```

`--check` on any of them re-fetches and compares instead of writing.
`table.py` needs the four `expectations.json` files and
`pkix-difftest/baseline-pkits.json`; it reads no network.

## On committing other projects' expectations

The same position as `../trust-stores`. What is committed here is
extracted facts — which tests a project runs and what it asserts — not
copies of anyone's source. The PKITS corpus itself is a United States
Government work in the public domain. The test material each
`expectations.json` was derived from stays where its project keeps it,
fetched at a recorded version and never vendored.
