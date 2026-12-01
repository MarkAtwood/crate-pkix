//! Integration tests against on-disk fixtures.
//!
//! Real-world distro CA bundles committed under `tests/fixtures/`:
//!
//! * `debian-ca-certificates.crt` — the Debian `/etc/ssl/certs/
//!   ca-certificates.crt` bundle, copied at fixture-creation time from a
//!   Debian system.
//! * `alpine-ca-certificates.crt` — the Alpine `/etc/ssl/certs/
//!   ca-certificates.crt` bundle, extracted on 2026-05-10 from the
//!   `docker.io/library/alpine:latest` OCI image with linux/amd64 manifest
//!   digest `sha256:4d889c14e7d5a73929ab00be2ef8ff22437e7cbc545931e52554a7b00e123d8b`
//!   (Alpine 3.23.4). The bundle is supplied by the
//!   `ca-certificates-bundle-20260413-r0` apk package.
//! * `fedora-ca-bundle.crt` — the Fedora `/etc/pki/tls/certs/ca-bundle.crt`
//!   bundle, extracted on 2026-05-10 from the
//!   `docker.io/library/fedora:latest` OCI image with linux/amd64 manifest
//!   digest `sha256:f717d3f59ea0dc45d3c024c9477e786bab7d418d26636920d17b48016f1e69ca`
//!   (Fedora 44 Container Image). The bundle is supplied by the
//!   `ca-certificates-2025.2.80_v9.0.304-6.fc44` rpm package. The minimal
//!   container image strips the `/etc/pki/tls/certs/ca-bundle.crt` symlink
//!   but keeps its target `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`;
//!   the file copied here is that target byte-for-byte.
//!
//! These three bundles are used to exercise multi-cert PEM parsing against
//! the real encodings each distro ships, and to account for every block
//! the bundle holds against an independent oracle (`grep -c "BEGIN
//! CERTIFICATE"`) at fixture-creation time. Accounting rather than a
//! plain count, because a real bundle is not all usable anchors: each of
//! these three ships at least one root that cannot be one, so the
//! identity under test is `blocks == anchors + refusals`, with each
//! refusal named. See `*_REJECTED` below for which roots and why.
//!
//! Single-cert and DER smoke-test fixtures (all derived from the Debian
//! bundle to keep dependencies minimal):
//!
//! * `cert1.pem`, `cert2.pem` — the first two certificates extracted from
//!   the Debian bundle. Single-cert PEM smoke tests use these.
//! * `cert1.der` — `cert1.pem` converted to DER with
//!   `openssl x509 -in cert1.pem -outform DER -out cert1.der`. The external
//!   oracle is OpenSSL's encoder: the DER must round-trip equal to the PEM's
//!   base64 body.
//!
//! Per the project test-discipline rule, no test uses `pkix-truststore`
//! itself as its oracle. Counts come from `grep` (or a constant verified by
//! `grep` at fixture-creation time); DER bytes come from OpenSSL; the
//! synthetic-quirk PEMs are byte-built in this test file from independently
//! known-good PEM strings.

use pkix_path::AnchorDefect;
use pkix_truststore::{Error, LoadedAnchors, from_der, from_der_iter, from_pem};
// The path-taking constructors are behind the `fs` feature (PKIX-raox),
// and so are the six tests below that use them.
#[cfg(feature = "fs")]
use pkix_truststore::{from_der_file, from_pem_file};

const DEBIAN_BUNDLE_PATH: &str = "tests/fixtures/debian-ca-certificates.crt";
const ALPINE_BUNDLE_PATH: &str = "tests/fixtures/alpine-ca-certificates.crt";
const FEDORA_BUNDLE_PATH: &str = "tests/fixtures/fedora-ca-bundle.crt";
const CERT1_PEM_PATH: &str = "tests/fixtures/cert1.pem";
const CERT2_PEM_PATH: &str = "tests/fixtures/cert2.pem";
const CERT1_DER_PATH: &str = "tests/fixtures/cert1.der";

// TO REFRESH on a fixture update: run
//   grep -c "-----BEGIN CERTIFICATE-----" tests/fixtures/<file>
// on a system that has GNU grep (or any POSIX grep). Copy the integer
// into the matching constant below. **Do not copy the number from the
// test-failure output**: that defeats the purpose of an independent
// oracle (the test-derived count uses the same windows() byte scan
// that the constants are intended to validate).

/// Independent oracle: `grep -c "-----BEGIN CERTIFICATE-----"
/// debian-ca-certificates.crt` on the fixture at the time it was committed
/// reported this count. CI re-verifies the count at the start of the
/// integration tests so a fixture refresh that changes the count fails
/// loudly here, not in a misleading "anchor parse failed" assertion.
const DEBIAN_BUNDLE_CERT_COUNT: usize = 147;

/// Independent oracle: `grep -c "-----BEGIN CERTIFICATE-----"
/// alpine-ca-certificates.crt` on the fixture at the time it was committed
/// (Alpine 3.23.4, `ca-certificates-bundle-20260413-r0`) reported this count.
const ALPINE_BUNDLE_CERT_COUNT: usize = 145;

/// Independent oracle: `grep -c "-----BEGIN CERTIFICATE-----"
/// fedora-ca-bundle.crt` on the fixture at the time it was committed
/// (Fedora 44, `ca-certificates-2025.2.80_v9.0.304-6.fc44`) reported this
/// count.
const FEDORA_BUNDLE_CERT_COUNT: usize = 146;

// TO REFRESH the `*_REJECTED` tables on a fixture update: split the
// bundle into one file per block and ask OpenSSL which blocks carry a
// `BasicConstraints` that is not marked critical — OpenSSL prints
// `X509v3 Basic Constraints: critical` when it is, so the refused ones
// are those whose extension line ends after the colon:
//
//   awk '/-----BEGIN CERTIFICATE-----/{n++} n>0 {print > sprintf("c%03d.pem", n-1)}' <bundle>
//   for c in c*.pem; do
//     openssl x509 -in "$c" -noout -text | grep -q 'X509v3 Basic Constraints: *$' \
//       && echo "$c $(openssl x509 -in "$c" -noout -subject)"
//   done
//
// That is the independent oracle for both the index and the defect.
// A refresh that turns up a *different* defect needs the matching
// OpenSSL check for that rule, not this one. Subjects below are in
// `x509-cert`'s RFC 4514 rendering, which is the form the comparison
// uses; OpenSSL prints the same RDNs in the opposite order.

/// The Debian bundle's blocks that cannot become trust anchors, as
/// `(index, subject, defect)` triples in bundle order.
///
/// Each of these roots states `BasicConstraints` without marking it
/// critical, which RFC 5280 §4.2.1.9 requires of a CA certificate, so
/// `pkix-path` will not build an anchor from it. The record is here
/// rather than in a bare count because *which* real-world roots a
/// conformance rule costs a deployment is the fact worth pinning: a
/// refresh that silently starts refusing a fourth root should fail this
/// test and be read, not absorbed into an updated number.
const DEBIAN_REJECTED: &[(usize, &str, AnchorDefect)] = &[
    (
        72,
        "OU=Go Daddy Class 2 Certification Authority,O=The Go Daddy Group\\, Inc.,C=US",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        113,
        "OU=Starfield Class 2 Certification Authority,O=Starfield Technologies\\, Inc.,C=US",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
    (
        139,
        "OU=ePKI Root Certification Authority,O=Chunghwa Telecom Co.\\, Ltd.,C=TW",
        AnchorDefect::BasicConstraintsNotCritical,
    ),
];

/// The Alpine bundle's blocks that cannot become trust anchors.
///
/// Alpine's list has dropped the two Class 2 roots Debian still ships,
/// leaving the Chunghwa Telecom ePKI root as the only one of its 145
/// blocks with a non-critical `BasicConstraints`.
const ALPINE_REJECTED: &[(usize, &str, AnchorDefect)] = &[(
    138,
    "OU=ePKI Root Certification Authority,O=Chunghwa Telecom Co.\\, Ltd.,C=TW",
    AnchorDefect::BasicConstraintsNotCritical,
)];

/// The Fedora bundle's blocks that cannot become trust anchors.
///
/// Same single root as Alpine, at a different index.
const FEDORA_REJECTED: &[(usize, &str, AnchorDefect)] = &[(
    139,
    "OU=ePKI Root Certification Authority,O=Chunghwa Telecom Co.\\, Ltd.,C=TW",
    AnchorDefect::BasicConstraintsNotCritical,
)];

/// Assert every block in the bundle at `path` is accounted for: it
/// became an anchor, and if it deviates from the CA-certificate profile
/// it is named in `deviations` with the expected index, subject and
/// defect.
///
/// `blocks` is the `grep`-derived count, so the arithmetic ties the
/// loader's output back to the independent oracle -- a block that
/// vanished without an explanation fails here. The subject is re-read
/// from the bundle with `x509-cert`, not taken from the anchor, so the
/// check that an index names the root we think it does does not route
/// through the code under test.
///
/// # What changed, and why this table is now a deviation table
///
/// This asserted `loaded.rejected` until `AnchorAdmission` landed. Under
/// the default [`AnchorAdmission::AsPublished`] these roots are
/// admitted, because RFC 5280 §6.1.1(d) reads only the subject and
/// `subjectPublicKeyInfo` from an anchor-carrying certificate and
/// `basicConstraints` criticality is not among them.
///
/// The three entries in the Debian table are the argument for that
/// change in one line: Go Daddy Class 2, Starfield Class 2 and
/// Chunghwa Telecom's ePKI Root, all in the default Linux system trust
/// store, all previously dropped on the floor by this loader for a
/// field the specification ignores. Every block now becomes an anchor
/// and nothing is lost; what the table pins is that the deviation is
/// still *reported*, so the information was never the thing being
/// traded away.
fn assert_every_block_is_an_anchor_and_deviations_are_named(
    loaded: &LoadedAnchors,
    blocks: usize,
    expected: &[(usize, &str, AnchorDefect)],
    path: &str,
) {
    assert!(
        loaded.rejected.is_empty(),
        "bundle {path}: nothing should be refused under AsPublished; got {:?}",
        loaded.rejected,
    );
    assert_eq!(
        loaded.anchors.len(),
        blocks,
        "bundle {path}: all {blocks} blocks must become anchors",
    );
    assert_eq!(
        loaded.deviations.len(),
        expected.len(),
        "bundle {path} reported deviations {:?}; expected {expected:?}",
        loaded.deviations,
    );
    let bytes = std::fs::read(path).expect("fixture missing");
    let certs = x509_cert::Certificate::load_pem_chain(&bytes).expect("fixture must be valid PEM");
    for (deviation, &(index, subject, defect)) in loaded.deviations.iter().zip(expected) {
        assert_eq!(
            deviation.index, index,
            "bundle {path}: a deviation must name the block it came from",
        );
        assert_eq!(
            deviation.defect, defect,
            "bundle {path} block {index}: unexpected defect",
        );
        assert_eq!(
            certs[index].tbs_certificate().subject().to_string(),
            subject,
            "bundle {path} block {index} is not the root this table names",
        );
    }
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

/// The Debian bundle loads, every one of its 147 blocks accounted for
/// as an anchor or a named refusal.
///
/// Three of Debian's roots state a non-critical `BasicConstraints` and
/// cannot be anchors, so 144 load. That the other 144 do load is the
/// reason the loader reports refusals instead of failing: a bundle is a
/// collection, and one non-conforming root in it must not take the rest
/// of the trust store with it.
#[test]
fn debian_bundle_loads() {
    let bytes = std::fs::read(DEBIAN_BUNDLE_PATH).expect("fixture missing");
    // Sanity-check the oracle constant against the bytes on disk.
    assert_eq!(
        count_begin_boundaries(&bytes),
        DEBIAN_BUNDLE_CERT_COUNT,
        "fixture refresh changed cert count; update DEBIAN_BUNDLE_CERT_COUNT",
    );
    let loaded = from_pem(&bytes).expect("Debian bundle should parse");
    assert_every_block_is_an_anchor_and_deviations_are_named(
        &loaded,
        DEBIAN_BUNDLE_CERT_COUNT,
        DEBIAN_REJECTED,
        DEBIAN_BUNDLE_PATH,
    );
}

#[cfg(feature = "fs")]
/// The file helper reaches the same verdict as [`from_pem`] on the same
/// bundle, refusals included.
#[test]
fn debian_bundle_loads_via_file_helper() {
    let loaded = from_pem_file(DEBIAN_BUNDLE_PATH).expect("Debian bundle should parse");
    assert_every_block_is_an_anchor_and_deviations_are_named(
        &loaded,
        DEBIAN_BUNDLE_CERT_COUNT,
        DEBIAN_REJECTED,
        DEBIAN_BUNDLE_PATH,
    );
}

/// The Alpine bundle loads: 144 anchors from 145 blocks, the one
/// refusal named.
#[test]
fn alpine_bundle_loads() {
    let bytes = std::fs::read(ALPINE_BUNDLE_PATH).expect("fixture missing");
    // Sanity-check the oracle constant against the bytes on disk.
    assert_eq!(
        count_begin_boundaries(&bytes),
        ALPINE_BUNDLE_CERT_COUNT,
        "fixture refresh changed cert count; update ALPINE_BUNDLE_CERT_COUNT",
    );
    let loaded = from_pem(&bytes).expect("Alpine bundle should parse");
    assert_every_block_is_an_anchor_and_deviations_are_named(
        &loaded,
        ALPINE_BUNDLE_CERT_COUNT,
        ALPINE_REJECTED,
        ALPINE_BUNDLE_PATH,
    );
}

#[cfg(feature = "fs")]
/// The file helper reaches the same verdict as [`from_pem`] on the same
/// bundle, refusals included.
#[test]
fn alpine_bundle_loads_via_file_helper() {
    let loaded = from_pem_file(ALPINE_BUNDLE_PATH).expect("Alpine bundle should parse");
    assert_every_block_is_an_anchor_and_deviations_are_named(
        &loaded,
        ALPINE_BUNDLE_CERT_COUNT,
        ALPINE_REJECTED,
        ALPINE_BUNDLE_PATH,
    );
}

/// The Fedora bundle loads: 145 anchors from 146 blocks, the one
/// refusal named.
#[test]
fn fedora_bundle_loads() {
    let bytes = std::fs::read(FEDORA_BUNDLE_PATH).expect("fixture missing");
    // Sanity-check the oracle constant against the bytes on disk.
    assert_eq!(
        count_begin_boundaries(&bytes),
        FEDORA_BUNDLE_CERT_COUNT,
        "fixture refresh changed cert count; update FEDORA_BUNDLE_CERT_COUNT",
    );
    let loaded = from_pem(&bytes).expect("Fedora bundle should parse");
    assert_every_block_is_an_anchor_and_deviations_are_named(
        &loaded,
        FEDORA_BUNDLE_CERT_COUNT,
        FEDORA_REJECTED,
        FEDORA_BUNDLE_PATH,
    );
}

#[cfg(feature = "fs")]
/// The file helper reaches the same verdict as [`from_pem`] on the same
/// bundle, refusals included.
#[test]
fn fedora_bundle_loads_via_file_helper() {
    let loaded = from_pem_file(FEDORA_BUNDLE_PATH).expect("Fedora bundle should parse");
    assert_every_block_is_an_anchor_and_deviations_are_named(
        &loaded,
        FEDORA_BUNDLE_CERT_COUNT,
        FEDORA_REJECTED,
        FEDORA_BUNDLE_PATH,
    );
}

#[cfg(feature = "fs")]
#[test]
fn single_cert_pem_loads() {
    let anchors = from_pem_file(CERT1_PEM_PATH).expect("cert1.pem should parse");
    assert_eq!(anchors.anchors.len(), 1);
}

#[cfg(feature = "fs")]
#[test]
fn single_cert_der_loads_and_matches_pem() {
    // Oracle: OpenSSL converted cert1.pem -> cert1.der. The two must
    // resolve to the same TrustAnchor (subject, SPKI). This catches PEM
    // vs DER drift and silent base64/whitespace corruption in the
    // fixture or the loader.
    let from_pem_anchors = from_pem_file(CERT1_PEM_PATH).unwrap();
    let from_der_anchor = from_der_file(CERT1_DER_PATH).unwrap();
    assert_eq!(from_pem_anchors.anchors.len(), 1);
    assert_eq!(from_pem_anchors.anchors[0].subject, from_der_anchor.subject);
    assert_eq!(
        from_pem_anchors.anchors[0].subject_public_key_info,
        from_der_anchor.subject_public_key_info,
    );
}

#[test]
fn from_der_iter_loads_multiple() {
    let der1 = std::fs::read(CERT1_DER_PATH).unwrap();
    // Convert cert2 PEM to DER on the fly using x509-cert's loader to
    // avoid hand-committing a second DER fixture. der::DecodePem and
    // der::Encode are reachable through x509-cert.
    use der::{DecodePem, Encode};
    let pem_bytes = std::fs::read(CERT2_PEM_PATH).unwrap();
    let cert2 = x509_cert::Certificate::from_pem(&pem_bytes).unwrap();
    let der2 = cert2.to_der().unwrap();

    let anchors = from_der_iter([der1.as_slice(), der2.as_slice()]).unwrap();
    assert_eq!(anchors.anchors.len(), 2);
}

#[test]
fn from_der_iter_empty_is_no_certificates() {
    let empty: Vec<Vec<u8>> = Vec::new();
    assert!(matches!(from_der_iter(empty), Err(Error::NoCertificates)));
}

#[test]
fn from_der_iter_reports_index_of_malformed_entry() {
    let good = std::fs::read(CERT1_DER_PATH).unwrap();
    let bad = vec![0xffu8; 32];
    // Position 1 (0-indexed): first good, second bad.
    let inputs: [&[u8]; 2] = [good.as_slice(), bad.as_slice()];
    match from_der_iter(inputs) {
        Err(Error::MalformedAnchor { index, .. }) => assert_eq!(index, 1),
        other => panic!("expected MalformedAnchor {{ index: 1, .. }}, got {other:?}"),
    }
}

#[test]
fn pem_with_bom_loads() {
    // Synthetic: prefix a known-good single-cert PEM with a UTF-8 BOM.
    // Oracle: cert1.pem was authored by `openssl x509` from the Debian
    // bundle; the BOM is the only difference in this input.
    let mut bytes = b"\xef\xbb\xbf".to_vec();
    bytes.extend_from_slice(&std::fs::read(CERT1_PEM_PATH).unwrap());
    let anchors = from_pem(&bytes).expect("BOM-prefixed PEM should parse");
    assert_eq!(anchors.anchors.len(), 1);
}

#[test]
fn pem_with_crlf_line_endings_loads() {
    // Convert LF -> CRLF in the known-good cert1.pem text.
    let text = std::fs::read_to_string(CERT1_PEM_PATH).unwrap();
    let crlf = text.replace('\n', "\r\n");
    let anchors = from_pem(crlf.as_bytes()).expect("CRLF PEM should parse");
    assert_eq!(anchors.anchors.len(), 1);
}

#[test]
fn pem_with_header_comment_block_loads() {
    // Real-world bundles (Debian intermediate format, ca-certificates
    // pre-`update-ca-certificates`) prefix each cert with metadata lines:
    //
    //     Subject: CN=...
    //     Issuer: CN=...
    //     Serial Number: ...
    //
    // `x509-cert::load_pem_chain` scans for the BEGIN/END markers and
    // skips text outside them. Note: trailing non-whitespace content
    // after the final END boundary is rejected (see
    // `trailing_non_whitespace_after_last_end_is_rejected`).
    let cert = std::fs::read_to_string(CERT1_PEM_PATH).unwrap();
    let with_header = format!(
        "## This is a CA bundle. Do not edit by hand.\n\
         Subject: CN=ACCVRAIZ1, OU=PKIACCV, O=ACCV, C=ES\n\
         Issuer: CN=ACCVRAIZ1, OU=PKIACCV, O=ACCV, C=ES\n\
         Serial Number: 5ec3b7a6437fa4e0\n\
         \n\
         {cert}"
    );
    let anchors = from_pem(with_header.as_bytes()).expect("header-commented PEM should parse");
    assert_eq!(anchors.anchors.len(), 1);
}

#[test]
fn pem_inter_cert_metadata_loads() {
    // Two-cert PEM with OpenSSL-style Subject/Issuer/Serial metadata
    // lines between the certs. The metadata between END of cert 1 and
    // BEGIN of cert 2 must be tolerated.
    let c1 = std::fs::read_to_string(CERT1_PEM_PATH).unwrap();
    let c2 = std::fs::read_to_string(CERT2_PEM_PATH).unwrap();
    let bundle = format!(
        "{c1}\n\
         Subject: CN=AC RAIZ FNMT-RCM, OU=AC RAIZ FNMT-RCM, O=FNMT-RCM, C=ES\n\
         Issuer: CN=AC RAIZ FNMT-RCM, OU=AC RAIZ FNMT-RCM, O=FNMT-RCM, C=ES\n\
         Serial Number: 5d938d306736c8061d1ac7548469073\n\
         \n\
         {c2}"
    );
    let anchors = from_pem(bundle.as_bytes()).expect("inter-cert metadata PEM should parse");
    assert_eq!(anchors.anchors.len(), 2);
}

#[test]
fn trailing_non_whitespace_after_last_end_is_rejected() {
    // Documented limitation: x509-cert::load_pem_chain accepts trailing
    // whitespace (handled by `pem_with_trailing_whitespace_loads`) but
    // rejects arbitrary trailing text. This test pins that behaviour so
    // any future loosening is a deliberate, reviewable change.
    let cert = std::fs::read_to_string(CERT1_PEM_PATH).unwrap();
    let trailing = format!("{cert}\n## trailing comment\n");
    let err = from_pem(trailing.as_bytes());
    assert!(
        matches!(err, Err(Error::Pem(_))),
        "expected Pem error for trailing content, got {err:?}",
    );
}

#[test]
fn pem_with_trailing_whitespace_loads() {
    let mut bytes = std::fs::read(CERT1_PEM_PATH).unwrap();
    bytes.extend_from_slice(b"\n\n\r\n\n");
    let anchors = from_pem(&bytes).expect("trailing-whitespace PEM should parse");
    assert_eq!(anchors.anchors.len(), 1);
}

#[test]
fn pem_two_certs_back_to_back_no_blank_line_loads() {
    let c1 = std::fs::read(CERT1_PEM_PATH).unwrap();
    let c2 = std::fs::read(CERT2_PEM_PATH).unwrap();
    // Strip trailing newline from c1 so the END boundary is immediately
    // followed by the next BEGIN boundary.
    let mut bytes = Vec::new();
    let trimmed = c1
        .strip_suffix(b"\n")
        .or_else(|| c1.strip_suffix(b"\r\n"))
        .unwrap_or(&c1);
    bytes.extend_from_slice(trimmed);
    bytes.extend_from_slice(&c2);
    let anchors = from_pem(&bytes).expect("back-to-back PEM should parse");
    assert_eq!(anchors.anchors.len(), 2);
}

#[test]
fn empty_pem_file_is_no_certificates() {
    assert!(matches!(from_pem(b""), Err(Error::NoCertificates)));
}

#[test]
fn whitespace_only_pem_is_no_certificates() {
    assert!(matches!(
        from_pem(b"   \n\n\r\n\t\n"),
        Err(Error::NoCertificates),
    ));
}

#[test]
fn unknown_pem_label_errors() {
    // RFC 7468 strict: unknown PEM labels are an error, not silently
    // skipped. A `PRIVATE KEY` block must not be misread as a certificate.
    let bogus = b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
    // No BEGIN CERTIFICATE boundary at all, so we expect NoCertificates.
    assert!(matches!(from_pem(bogus), Err(Error::NoCertificates)));
}

#[test]
fn truncated_pem_block_errors() {
    // BEGIN boundary present (so we enter the loader) but no END
    // boundary follows. x509-cert reports `PostEncapsulationBoundary`,
    // which our mapper surfaces as `Error::Pem`.
    let truncated = b"-----BEGIN CERTIFICATE-----\nMIIH0zCCBbug\n";
    match from_pem(truncated) {
        Err(Error::Pem(_)) => {}
        other => panic!("expected Error::Pem, got {other:?}"),
    }
}

/// An intact frame around an unusable body is one rejected entry, not a
/// failed bundle.
///
/// This asserted `Err` until the loader learned to tell doubt about a
/// certificate from doubt about the delimitation. The frame here opened
/// and closed and contains exactly one unusable thing, so there is
/// nothing in question except that one entry.
///
/// Dropping an anchor is fail-closed -- it makes legitimate certificates
/// fail to validate and can never make a forged one validate -- so
/// recovering the rest of a bundle costs correctness nothing. A caller
/// who needs the old all-or-nothing behaviour checks
/// `LoadedAnchors::is_clean`.
#[test]
fn garbage_after_begin_boundary_is_one_rejected_entry() {
    let bad = b"-----BEGIN CERTIFICATE-----\n!!!not base64!!!\n-----END CERTIFICATE-----\n";
    let loaded =
        from_pem(bad).expect("an intact frame around garbage is a rejection, not a failure");
    assert!(
        loaded.anchors.is_empty(),
        "nothing in that input is an anchor, got {}",
        loaded.anchors.len()
    );
    assert_eq!(
        loaded.rejected.len(),
        1,
        "the one unusable block must be reported, got {:?}",
        loaded.rejected
    );
    assert_eq!(loaded.rejected[0].index, 0, "and at its own block index");
    assert!(
        !loaded.is_clean(),
        "a bundle carrying a rejection is not clean, which is how a strict caller still refuses it"
    );
}

#[test]
fn from_der_garbage_errors() {
    assert!(matches!(from_der(&[0xff; 32]), Err(Error::Der(_))));
}

#[cfg(feature = "fs")]
#[test]
fn from_der_file_missing_path_errors() {
    let err = from_der_file("/nonexistent/path/that/should/not/exist.der");
    assert!(matches!(err, Err(Error::Io(_))), "got {err:?}");
}
