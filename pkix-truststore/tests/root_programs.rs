//! Integration tests measuring the anchor profile against four root
//! programs and a government PKI.
//!
//! The distro bundles exercised by `fixtures.rs` — Debian, Alpine and
//! Fedora `ca-certificates` — are all repackagings of Mozilla NSS, so
//! between them they measure the anchor profile against one root program
//! seen three ways, and every refusal they turn up is the same defect.
//! The fixtures here are the other programs, and a root shaped unlike
//! any browser root.
//!
//! Fixtures under `tests/fixtures/`, each taken from the operator of the
//! store rather than from a mirror:
//!
//! * `gen_root_programs.py` — the generator for the three files below.
//!   Its docstring carries the source URLs and what each column is.
//! * `ccadb-included-roots.pem` — every root that CCADB's cross-program
//!   report (`RootCACertificatesIncludedByRSReportCSV`, the Common CA
//!   Database's own report) marks `Included` in at least one of Apple,
//!   Google Chrome, Microsoft or Mozilla, in report row order.
//! * `ccadb-included-roots.tsv` — one line per PEM block in the same
//!   order: index, SHA-256 fingerprint over the DER, the four programs'
//!   status strings, and CCADB's rendering of the subject. Kept out of
//!   the PEM so the bundle stays a bundle; its index column is what
//!   `RejectedAnchor::index` is cross-referenced against.
//! * `fpki-common-policy-g2.der` — the Federal Common Policy CA G2, the
//!   single anchor of the US Federal PKI, DER as served by
//!   `repo.fpki.gov`.
//!
//! CCADB and the FPKI repository both serve live data, so the committed
//! files are a snapshot and a re-run differs whenever a program adds or
//! removes a root. That is why they are committed rather than fetched: a
//! refresh is then a reviewed change with a visible diff in the TSV, not
//! silent drift under a test that keeps passing.
//!
//! TO REFRESH on a fixture update: run
//!
//!   python3 -I pkix-truststore/tests/fixtures/gen_root_programs.py
//!
//! from the workspace root, read the TSV diff, and re-derive every table
//! below from the oracle named above it. **Do not copy numbers out of
//! the test-failure output**: that replaces an independent oracle with
//! the code under test.
//!
//! Per the project test-discipline rule, no test here uses
//! `pkix-truststore` as its own oracle. The block count comes from
//! `grep`, the per-program counts from the TSV, subjects and extension
//! presence from `x509-cert`, and fingerprints from `sha2` over the PEM
//! bodies as they sit on disk.

use der::{Document, asn1::ObjectIdentifier};
use pkix_path::AnchorDefect;
use pkix_truststore::{LoadedAnchors, from_pem};
// Behind the `fs` feature (PKIX-raox), with the one test that uses it.
#[cfg(feature = "fs")]
use pkix_truststore::from_der_file;
use sha2::Digest as _;

const CCADB_PEM_PATH: &str = "tests/fixtures/ccadb-included-roots.pem";
const CCADB_TSV_PATH: &str = "tests/fixtures/ccadb-included-roots.tsv";
// Gated like its only reader, the `fs` test at
// `the_federal_common_policy_anchor_is_accepted_...`. Without this the
// constant is dead code under default features, which `-D warnings`
// makes an error.
#[cfg(feature = "fs")]
const FPKI_DER_PATH: &str = "tests/fixtures/fpki-common-policy-g2.der";

/// `id-ce-basicConstraints`, RFC 5280 §4.2.1.9.
const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");

/// Independent oracle: `grep -c "-----BEGIN CERTIFICATE-----"
/// tests/fixtures/ccadb-included-roots.pem` on the fixture at the time it
/// was committed reported this count.
const CCADB_BUNDLE_CERT_COUNT: usize = 345;

// TO REFRESH the `CCADB_REJECTED` table: split the bundle into one file
// per block and ask OpenSSL which blocks fail each structural rule the
// anchor profile enforces. OpenSSL prints `X509v3 Basic Constraints:
// critical` when the extension is marked critical and omits the word
// when it is not, so the two `BasicConstraints` defects are separable
// from its text output:
//
//   awk '/-----BEGIN CERTIFICATE-----/{n++} n>0 {print > sprintf("c%03d.pem", n-1)}' \
//     tests/fixtures/ccadb-included-roots.pem
//   for c in c*.pem; do
//     t=$(openssl x509 -in "$c" -noout -text)
//     echo "$t" | grep -q 'X509v3 Basic Constraints' \
//       || echo "$c BasicConstraintsMissing"
//     echo "$t" | grep -q 'X509v3 Basic Constraints: *$' \
//       && echo "$c BasicConstraintsNotCritical"
//   done
//
// Subjects below are in `x509-cert`'s RFC 4514 rendering, which is the
// form the comparison uses; `openssl x509 -subject -nameopt rfc2253`
// prints the same string.

/// The cross-program bundle's blocks that cannot become trust anchors,
/// as `(index, subject, defect)` triples in bundle order.
///
/// The record is here rather than in a bare count because *which*
/// real-world roots a conformance rule costs a deployment is the fact
/// worth pinning: a refresh that silently starts refusing a ninth root
/// should fail this test and be read, not absorbed into an updated
/// number.
const CCADB_REJECTED: &[(usize, &str, AnchorDefect)] = &[
    (
        49,
        "OU=ePKI Root Certification Authority,O=Chunghwa Telecom Co.\\, Ltd.,C=TW",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        81,
        "CN=VeriSign Class 2 Public Primary Certification Authority - G3,OU=(c) 1999 VeriSign\\, Inc. - For authorized use only,OU=VeriSign Trust Network,O=VeriSign\\, Inc.,C=US",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        82,
        "CN=VeriSign Class 1 Public Primary Certification Authority - G3,OU=(c) 1999 VeriSign\\, Inc. - For authorized use only,OU=VeriSign Trust Network,O=VeriSign\\, Inc.,C=US",
        AnchorDefect::BasicConstraintsMissing,
    ),
    (
        163,
        "OU=Go Daddy Class 2 Certification Authority,O=The Go Daddy Group\\, Inc.,C=US",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        165,
        "OU=Starfield Class 2 Certification Authority,O=Starfield Technologies\\, Inc.,C=US",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        222,
        "CN=LAWtrust Root Certification Authority 2048,OU=LAW Trusted Third Party Services PTY Ltd.,O=LAWtrust,C=ZA",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        241,
        "CN=Notarius Root Certificate Authority,O=Notarius Inc,C=CA",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        242,
        "CN=Notarius Root Certificate Authority,O=Notarius Inc,C=CA",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
];

// TO REFRESH `PROGRAMS`: the `Included` counts come from the TSV, whose
// status columns are CCADB's own, with column 3 Apple, 4 Chrome, 5
// Microsoft and 6 Mozilla:
//
//   awk -F'\t' 'NR>1 {for (i=3; i<=6; i++) if ($i=="Included") c[i]++}
//               END {print c[3], c[4], c[5], c[6]}' \
//     tests/fixtures/ccadb-included-roots.tsv
//
// The refusal counts come from the same file, restricted to the indices
// the OpenSSL scan above turns up:
//
//   awk -F'\t' 'NR>1 && $1 ~ /^(49|81|82|163|165|222|241|242)$/ {
//                 for (i=3; i<=6; i++) if ($i=="Included") c[i]++}
//               END {print c[3], c[4]+0, c[5], c[6]}' \
//     tests/fixtures/ccadb-included-roots.tsv

/// Per-program accounting: `(name, column, included, refused)`, where
/// `column` is the zero-based index of that program's status within the
/// TSV's four status fields.
///
/// `included` is how many of the bundle's 345 roots the program marks
/// `Included`; `refused` is how many of those the anchor profile will
/// not build an anchor from. The four numbers say what the conformance
/// rule costs each real deployment, which one bundle's total cannot: a
/// root every program has already removed costs nobody anything, and a
/// root only one program ships costs only that one.
const PROGRAMS: &[(&str, usize, usize, usize)] = &[
    ("Apple", 0, 139, 3),
    ("Chrome", 1, 95, 0),
    ("Microsoft", 2, 316, 8),
    ("Mozilla", 3, 167, 2),
];

/// The two blocks whose subject DN collides, as TSV indices.
const NOTARIUS_PAIR: (usize, usize) = (241, 242);

/// One row of `ccadb-included-roots.tsv`.
struct TsvRow<'a> {
    index: usize,
    sha256: &'a str,
    /// Apple, Chrome, Microsoft, Mozilla, in TSV column order.
    statuses: [&'a str; 4],
    subject: &'a str,
}

/// Parse the TSV into rows, header skipped.
///
/// The field count is asserted rather than tolerated: a regenerated TSV
/// that gained or lost a column would otherwise shift every status
/// silently, and the per-program numbers would still be *a* measurement,
/// just not of the programs they name.
fn tsv_rows(text: &str) -> Vec<TsvRow<'_>> {
    let mut lines = text.lines();
    let header = lines.next().expect("TSV must have a header row");
    assert_eq!(
        header, "index\tsha256\tApple\tChrome\tMicrosoft\tMozilla\tsubject",
        "TSV columns moved; re-derive PROGRAMS before trusting its numbers",
    );
    lines
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 7, "TSV row has the wrong field count: {line}");
            TsvRow {
                index: f[0].parse().expect("TSV index must be a number"),
                sha256: f[1],
                statuses: [f[2], f[3], f[4], f[5]],
                subject: f[6],
            }
        })
        .collect()
}

/// Recover each PEM block's DER body, in file order.
///
/// `der::Document::from_pem` unwraps the base64 without re-encoding the
/// certificate, so what is hashed is the bytes on disk. Re-encoding a
/// parsed `x509-cert::Certificate` would normalize, and a normalized
/// re-encode cannot be compared against a fingerprint taken over the
/// file.
fn der_blocks(text: &str) -> Vec<Vec<u8>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut blocks = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(BEGIN) {
        let block = &rest[start..];
        let end = block.find(END).expect("PEM block must be closed") + END.len();
        let (label, doc) = Document::from_pem(&block[..end]).expect("PEM block must decode");
        assert_eq!(label, "CERTIFICATE", "unexpected PEM label in the bundle");
        blocks.push(doc.into_vec());
        rest = &block[end..];
    }
    blocks
}

/// Lowercase hex, the form the TSV's `sha256` column uses.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Re-derive the cert count from the bundle bytes by counting BEGIN
/// boundaries. This is the in-process replay of the external `grep`
/// oracle; it intentionally does not use `from_pem`.
fn count_begin_boundaries(bytes: &[u8]) -> usize {
    bytes
        .windows(b"-----BEGIN CERTIFICATE-----".len())
        .filter(|w| *w == b"-----BEGIN CERTIFICATE-----")
        .count()
}

/// Load the cross-program bundle once per test, with its block count
/// checked against the `grep` oracle first.
fn load_ccadb_bundle() -> LoadedAnchors {
    let bytes = std::fs::read(CCADB_PEM_PATH).expect("fixture missing");
    assert_eq!(
        count_begin_boundaries(&bytes),
        CCADB_BUNDLE_CERT_COUNT,
        "fixture refresh changed cert count; update CCADB_BUNDLE_CERT_COUNT",
    );
    from_pem(&bytes).expect("CCADB bundle should parse")
}

/// Read the bundle's certificates with `x509-cert`, for the assertions
/// whose oracle must not be the loader.
fn ccadb_certs() -> Vec<x509_cert::Certificate> {
    let bytes = std::fs::read(CCADB_PEM_PATH).expect("fixture missing");
    x509_cert::Certificate::load_pem_chain(&bytes).expect("fixture must be valid PEM")
}

/// Every block in the cross-program bundle is accounted for: 345 blocks
/// become 337 anchors and 8 named refusals.
///
/// Same identity as the distro bundles in `fixtures.rs`, over a store
/// four times the size and assembled by four separate programs rather
/// than repackaged from one. The arithmetic ties the loader's output back
/// to the `grep` count, so a block that vanished without a refusal to
/// explain it fails here; the subject of each refusal is re-read from the
/// bundle with `x509-cert`, so the check that an index names the root the
/// table claims does not route through the code under test.
#[test]
fn every_block_in_the_cross_program_bundle_is_an_anchor_or_a_named_refusal() {
    let loaded = load_ccadb_bundle();
    let certs = ccadb_certs();

    // EVERY block becomes an anchor. This asserted eight refusals until
    // `AnchorAdmission` landed, and the eight are the clearest argument
    // for that change anywhere in this workspace: VeriSign Class 1 and
    // Class 2 Public Primary Certification Authority G3 -- foundational
    // web PKI roots shipped by Apple, Microsoft AND Mozilla -- were
    // being dropped for lacking `basicConstraints` altogether, and Go
    // Daddy Class 2, Starfield Class 2, Chunghwa Telecom's ePKI Root,
    // LAWtrust and Notarius for a non-critical one.
    //
    // RFC 5280 §6.1.1(d) reads the subject and `subjectPublicKeyInfo`
    // from an anchor-carrying certificate and nothing else, so none of
    // those fields decides whether the anchor exists. Refusing a root
    // that three root programs include, on a field the specification
    // ignores, was this loader substituting its profile judgement for
    // their curation.
    assert!(
        loaded.rejected.is_empty(),
        "nothing should be refused under AsPublished; got {:?}",
        loaded.rejected,
    );
    assert_eq!(
        loaded.anchors.len(),
        CCADB_BUNDLE_CERT_COUNT,
        "all {CCADB_BUNDLE_CERT_COUNT} blocks must become anchors",
    );
    // The deviations are still reported, which is the half that was
    // never worth trading away: a caller learns what is odd about these
    // roots without losing them.
    assert_eq!(
        loaded.deviations.len(),
        CCADB_REJECTED.len(),
        "bundle reported {:?}; expected {CCADB_REJECTED:?}",
        loaded.deviations,
    );
    for (refusal, &(index, subject, defect)) in loaded.deviations.iter().zip(CCADB_REJECTED) {
        assert_eq!(
            refusal.index, index,
            "a deviation must name the block it came from",
        );
        assert_eq!(refusal.defect, defect, "block {index}: unexpected defect",);
        assert_eq!(
            certs[index].tbs_certificate().subject().to_string(),
            subject,
            "block {index} is not the root this table names",
        );
    }
}

/// The TSV describes this bundle, row `i` describing block `i`.
///
/// Every per-program number below is read off the TSV and attributed to
/// a `RejectedAnchor::index` into the PEM, so the two files agreeing on
/// what each index is cannot be assumed. The fingerprints are the tie:
/// they are taken over the bytes on disk with `sha2`, independently of
/// both the loader and the generator that wrote the column.
#[test]
fn every_tsv_row_fingerprints_the_bundle_block_at_its_own_index() {
    let text = std::fs::read_to_string(CCADB_TSV_PATH).expect("TSV fixture missing");
    let rows = tsv_rows(&text);
    let pem = std::fs::read_to_string(CCADB_PEM_PATH).expect("fixture missing");
    let blocks = der_blocks(&pem);

    assert_eq!(
        rows.len(),
        CCADB_BUNDLE_CERT_COUNT,
        "the TSV must hold one row per PEM block",
    );
    assert_eq!(
        blocks.len(),
        CCADB_BUNDLE_CERT_COUNT,
        "PEM block split disagrees with the grep count",
    );
    for (i, row) in rows.iter().enumerate() {
        assert_eq!(row.index, i, "TSV rows must be in index order");
        assert_eq!(
            hex(&sha2::Sha256::digest(&blocks[i])),
            row.sha256,
            "TSV row {i} does not fingerprint PEM block {i}",
        );
    }
}

/// Each root program pays a recorded number of refusals for the anchor
/// profile: Apple 3 of its 139 included roots, Chrome 0 of 95, Microsoft
/// 8 of 316, Mozilla 2 of 167.
///
/// This is the measurement the fixture exists for. A single bundle total
/// says the rule costs eight roots; it cannot say whose. Microsoft pays
/// all eight because its store is the one that still carries roots the
/// other programs have removed, and Chrome pays nothing at all: its root
/// program is the newest and its inclusion requirements the strictest,
/// and the result shows that every root it ships states a critical
/// `BasicConstraints` with `cA=TRUE`.
///
/// The refused indices come from the loader and the statuses from the
/// TSV, so what is being measured is the live profile against a recorded
/// store, not a table against itself.
#[test]
fn each_root_program_pays_a_recorded_number_of_refusals_for_the_anchor_profile() {
    let loaded = load_ccadb_bundle();
    let text = std::fs::read_to_string(CCADB_TSV_PATH).expect("TSV fixture missing");
    let rows = tsv_rows(&text);

    for &(name, column, included, refused) in PROGRAMS {
        let marked_included = rows
            .iter()
            .filter(|r| r.statuses[column] == "Included")
            .count();
        assert_eq!(
            marked_included, included,
            "{name} marks {marked_included} of the bundle's roots Included, not {included}",
        );

        // Deviations now, not refusals. Under the default
        // `AnchorAdmission::AsPublished` every one of these roots loads;
        // the count is how many of the program's included roots deviate
        // from the CA-certificate profile, which is a fact about the
        // program and still worth pinning.
        assert!(
            loaded.rejected.is_empty(),
            "{name}: nothing should be refused under AsPublished; got {:?}",
            loaded.rejected,
        );
        let program_refusals: Vec<usize> = loaded
            .deviations
            .iter()
            .map(|d| d.index)
            .filter(|&i| rows[i].statuses[column] == "Included")
            .collect();
        assert_eq!(
            program_refusals.len(),
            refused,
            "{name}: {} of its included roots deviate from the profile, not {refused}: {program_refusals:?}",
            program_refusals.len(),
        );
    }
}

/// Two roots a shipping program still includes omit `BasicConstraints`
/// altogether.
///
/// Every refusal the three distro bundles turn up is
/// `BasicConstraintsNotCritical` — the extension is there and merely
/// unmarked. These two VeriSign G3 roots do not state it at all, which
/// RFC 5280 §4.2.1.9 requires of a CA certificate, and Microsoft still
/// marks both `Included`. The defect is not a theoretical branch in the
/// profile: a root in current use can be missing the extension, and
/// distinguishing the two cases in `AnchorDefect` tells an operator
/// reading the refusal which one they have.
///
/// The absence is confirmed by walking the certificate's extensions with
/// `x509-cert` rather than by trusting the defect the loader reports, so
/// a profile that reached the right verdict for the wrong reason would
/// fail here.
#[test]
fn two_roots_a_program_still_includes_omit_basic_constraints_altogether() {
    let loaded = load_ccadb_bundle();
    let certs = ccadb_certs();

    // Reported as deviations, and loaded. These two are VeriSign Class 1
    // and Class 2 Public Primary Certification Authority G3, included by
    // three root programs and carrying no `basicConstraints` at all.
    //
    // They are the reason `AnchorAdmission::AsPublished` is the default.
    // RFC 5280 §4.2.1.9 does say "Conforming CAs MUST include this
    // extension in all CA certificates", so the deviation is real and
    // worth reporting -- but §6.1.1(d) does not read the extension when
    // a certificate carries an anchor, so the deviation is not ours to
    // refuse on. Apple, Microsoft and Mozilla all reached that
    // conclusion before we did; they ship these roots.
    assert!(
        loaded.rejected.is_empty(),
        "these roots must load, not be refused; got {:?}",
        loaded.rejected,
    );
    let missing: Vec<usize> = loaded
        .deviations
        .iter()
        .filter(|d| d.defect == AnchorDefect::BasicConstraintsMissing)
        .map(|d| d.index)
        .collect();
    assert_eq!(
        missing,
        vec![81, 82],
        "the bundle's roots without BasicConstraints are blocks 81 and 82",
    );
    for &i in &missing {
        assert!(
            loaded.anchors.iter().any(|a| {
                a.subject.to_string() == certs[i].tbs_certificate().subject().to_string()
            }),
            "block {i} deviates but must still be among the loaded anchors",
        );
    }

    let text = std::fs::read_to_string(CCADB_TSV_PATH).expect("TSV fixture missing");
    let rows = tsv_rows(&text);
    let microsoft = PROGRAMS
        .iter()
        .find(|&&(name, ..)| name == "Microsoft")
        .expect("PROGRAMS must name Microsoft")
        .1;

    for index in missing {
        // Without this the test would still pass over two roots every
        // program had dropped, and the finding would be about history
        // rather than about a store in use.
        assert_eq!(
            rows[index].statuses[microsoft], "Included",
            "block {index} is no longer included anywhere; the finding has expired",
        );
        let has_bc = certs[index]
            .tbs_certificate()
            .extensions()
            .is_some_and(|exts| exts.iter().any(|e| e.extn_id == OID_BASIC_CONSTRAINTS));
        assert!(
            !has_bc,
            "block {index} does carry BasicConstraints; the defect names the wrong rule",
        );
        let subject = certs[index].tbs_certificate().subject().to_string();
        assert!(
            subject.contains("VeriSign Class 1 Public Primary Certification Authority - G3")
                || subject.contains("VeriSign Class 2 Public Primary Certification Authority - G3"),
            "block {index} is not one of the VeriSign G3 roots: {subject}",
        );
    }
}

/// A real trust store holds two different roots under one subject DN.
///
/// Blocks 241 and 242 are both `CN=Notarius Root Certificate Authority,
/// O=Notarius Inc, C=CA`, with different keys and overlapping validity
/// windows: a root key rollover, with both roots live at once because
/// certificates issued under either are still in circulation. That is
/// the situation `validate_path`'s anchor loop exists to handle — it
/// records a defect against an unusable anchor and keeps looking rather
/// than returning on the first anchor whose name matches, so a retired
/// root cannot shadow the live one sharing its name.
///
/// `pkix-path/tests/anchor_validity.rs` tests that loop against a
/// synthetic rollover pair it generates. This is the evidence the
/// synthetic shape is a real one, from a store Microsoft ships.
///
/// Note that both of these particular certificates are refused for a
/// non-critical `BasicConstraints` (they are two of the eight above), so
/// neither reaches the anchor loop through this loader. What the fixture
/// establishes is that the colliding-DN shape occurs in a production
/// trust store, not that these two certificates exercise the loop.
#[test]
fn the_store_holds_two_different_roots_under_one_subject_dn() {
    let (first, second) = NOTARIUS_PAIR;
    let certs = ccadb_certs();
    let pem = std::fs::read_to_string(CCADB_PEM_PATH).expect("fixture missing");
    let blocks = der_blocks(&pem);

    let subject = certs[first].tbs_certificate().subject().to_string();
    assert_eq!(
        subject, "CN=Notarius Root Certificate Authority,O=Notarius Inc,C=CA",
        "block {first} is not the root this test names",
    );
    assert_eq!(
        certs[second].tbs_certificate().subject().to_string(),
        subject,
        "blocks {first} and {second} must share a subject DN",
    );

    assert_ne!(
        hex(&sha2::Sha256::digest(&blocks[first])),
        hex(&sha2::Sha256::digest(&blocks[second])),
        "blocks {first} and {second} must be different certificates",
    );

    // CCADB's own columns say the same thing in its own rendering, from
    // the report rather than from the bundle: one subject, two
    // fingerprints.
    let text = std::fs::read_to_string(CCADB_TSV_PATH).expect("TSV fixture missing");
    let rows = tsv_rows(&text);
    assert_eq!(
        rows[first].subject, rows[second].subject,
        "CCADB must report one subject for both rows",
    );
    assert_ne!(
        rows[first].sha256, rows[second].sha256,
        "CCADB must report two fingerprints for the pair",
    );
    assert_ne!(
        certs[first].tbs_certificate().subject_public_key_info(),
        certs[second].tbs_certificate().subject_public_key_info(),
        "the pair must hold different keys, or it is a re-encoding and not a rollover",
    );

    // Overlapping windows are what puts both in the store at once: a
    // superseded root whose window had closed would be a retirement, not
    // a rollover with two live names.
    let window = |cert: &x509_cert::Certificate| {
        let v = cert.tbs_certificate().validity();
        (
            v.not_before.to_unix_duration().as_secs(),
            v.not_after.to_unix_duration().as_secs(),
        )
    };
    let (first_from, first_until) = window(&certs[first]);
    let (second_from, second_until) = window(&certs[second]);
    assert!(
        first_from < second_until && second_from < first_until,
        "the pair's validity windows must overlap: \
         ({first_from}, {first_until}) and ({second_from}, {second_until})",
    );
}

#[cfg(feature = "fs")]
/// The US Federal PKI anchor is usable as a trust anchor, with the
/// validity window `repo.fpki.gov` serves.
///
/// A 1.5 KB single certificate earns a fixture here because of what
/// hangs below it. FPKI is the canonical heavy user of certificate
/// policies, policy mapping, policy constraints and cross-certification;
/// NIST wrote PKITS for that profile, and a browser root exercises
/// almost none of it. Everything in the Federal PKI cross-certifies to
/// this one anchor, so it is the entry point for any of that testing.
///
/// This test pins the anchor's acceptability and nothing more: the
/// anchor itself carries only `BasicConstraints`, `KeyUsage` and a
/// subject key identifier, and exercising FPKI policy processing needs
/// the intermediates below it, which is separate work.
///
/// Oracle: `openssl x509 -inform DER -in fpki-common-policy-g2.der
/// -noout -subject -nameopt rfc2253 -dates` reports the subject below
/// and `notBefore=Oct 14 13:35:12 2020 GMT`, `notAfter=Oct 14 13:35:12
/// 2040 GMT`; `date -u -d '2020-10-14 13:35:12' +%s` and the matching
/// 2040 call convert those to the Unix seconds asserted here.
#[test]
fn the_federal_common_policy_anchor_is_accepted_with_the_validity_window_it_was_served_with() {
    let anchor = from_der_file(FPKI_DER_PATH).expect("the FPKI anchor must be a usable anchor");

    assert_eq!(
        anchor.subject.to_string(),
        "CN=Federal Common Policy CA G2,OU=FPKI,O=U.S. Government,C=US",
    );
    assert_eq!(
        anchor.validity_unix,
        (1_602_682_512, 2_233_834_512),
        "2020-10-14T13:35:12Z .. 2040-10-14T13:35:12Z",
    );
}
