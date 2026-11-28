//! RFC 5280 §6.1 certificate-policy processing against the US Federal PKI.
//!
//! PKITS proves the §6.1 policy machinery against vectors NIST built to
//! exercise it. These tests prove it against certificates real CAs issued and
//! real relying parties validate: 70 CA certificates collected from the FPKI
//! repositories under Federal Common Policy CA G2. The corpus, its provenance,
//! its depth bound and the reason its TSV carries validity columns are all
//! documented in `tests/fixtures/fpki/gen.py`; read that first.
//!
//! Oracle: RFC 5280 §6.1 for the policy semantics, with the section cited at
//! each assertion; `fpki-cas.tsv` (written by OpenSSL, see `gen.py`) for the
//! corpus shape; and the certificates' own extensions, parsed here with
//! `x509-cert`, for key identifiers and policy mappings. Nothing here asks
//! `pkix-path` what the right answer is.
//!
//! These certificates are RSA, so the file is gated on `rsa` and compiles to
//! zero tests without it.
//!
//! # The clock
//!
//! Every test uses [`PINNED_CLOCK`]. The corpus is real certificates with real
//! validity windows, and the earliest `notAfter` among the live ones is
//! 2027-03-28, so a system-clock test would start failing on a date nobody
//! chose for a reason unrelated to the code. The in-window and expired
//! partitions are computed from the TSV against that constant rather than
//! written down, so a refreshed corpus moves the counts without editing a test.
//!
//! # Pairing a depth-2 certificate with its issuer
//!
//! Issuer DN alone does not identify the issuing certificate here. Three of the
//! 13 depth-1 certificates share the subject DN
//! `OU=Entrust Managed Services Root CA` while holding different keys — a CA
//! key rollover — so a depth-2 certificate naming that DN has three DN
//! candidates and one true issuer. The pairing is therefore made on the RFC
//! 5280 §4.2.1.1 `authorityKeyIdentifier` against the candidate's §4.2.1.2
//! `subjectKeyIdentifier`, which resolves it uniquely for 56 of the 57 depth-2
//! certificates.
//!
//! The remaining one is the real-world case in
//! [`a_dn_match_whose_key_identifier_disagrees_is_not_a_chain`]: the
//! Department of State PIV CA2 certificate was signed by a State AD Root CA key
//! the Common Policy repository no longer publishes, so its issuer is not in
//! the corpus at all and no chain to the anchor exists for it.

#![cfg(feature = "rsa")]

use der::asn1::ObjectIdentifier;
use der::Decode as _;
use pkix_path::{
    validate_path, DefaultVerifier, Error, PolicyTreeNode, TrustAnchor, ValidatedPath,
    ValidationPolicy,
};
use x509_cert::Certificate;

/// 2026-12-01 00:00:00 UTC.
///
/// Inside the window of 68 of the 70 certificates and past the `notAfter` of
/// the other two. Chosen after the corpus was collected (its latest
/// `notBefore` is 2026-10-29) and before the earliest live `notAfter`
/// (2027-03-28).
const PINNED_CLOCK: u64 = 1_796_083_200;

// Federal PKI policy OIDs under 2.16.840.1.101.3.2.1.3.*, as asserted by the
// certificates in this corpus.

/// `id-fpki-common-policy`: the issuer-domain policy that Federal Bridge CA
/// G4 and G5 map onto the bridge's own medium-assurance policy.
const COMMON_POLICY: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.2.1.3.6");

/// `id-fpki-common-authentication`: asserted by all 13 depth-1 certificates,
/// which makes it the one Common Policy OID every depth-1 path can be asked
/// for.
const COMMON_AUTHENTICATION: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.2.1.3.13");

/// `id-fpki-certpcy-mediumAssurance`: the Federal Bridge subject-domain policy
/// that [`COMMON_POLICY`] is mapped to.
const FBCA_MEDIUM: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.2.1.3.3");

/// An OID no certificate in the corpus asserts, under a private enterprise arc
/// so it cannot collide with a real FPKI policy. Its absence is asserted
/// before it is used.
const ABSENT_POLICY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.99999.1.1");

/// RFC 5280 §4.2.1.4 `anyPolicy`.
const ANY_POLICY: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.32.0");

/// RFC 5280 §4.2.1.2 `id-ce-subjectKeyIdentifier`.
const ID_CE_SUBJECT_KEY_IDENTIFIER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");

/// RFC 5280 §4.2.1.1 `id-ce-authorityKeyIdentifier`.
const ID_CE_AUTHORITY_KEY_IDENTIFIER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.35");

/// RFC 5280 §4.2.1.5 `id-ce-policyMappings`.
const ID_CE_POLICY_MAPPINGS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.33");

// ---------------------------------------------------------------------------
// The corpus
// ---------------------------------------------------------------------------

/// One corpus certificate: its TSV row joined to the matching PEM block.
struct Entry {
    index: usize,
    depth: u8,
    not_before: u64,
    not_after: u64,
    sigalg: String,
    policy_mappings: bool,
    policy_oids: Vec<String>,
    subject: String,
    issuer: String,
    cert: Certificate,
}

impl Entry {
    /// `notBefore <= now <= notAfter`, read from the TSV rather than from the
    /// parsed certificate so the partition does not depend on the code the
    /// tests are exercising.
    fn in_window(&self, now: u64) -> bool {
        self.not_before <= now && now <= self.not_after
    }

    /// Whether the TSV's `policy_oids` column lists `oid` for this
    /// certificate.
    ///
    /// The column holds dotted OIDs only, plus `2.5.29.32.0` where the
    /// certificate asserts `anyPolicy`. `gen.py` requires a dot precisely so
    /// that the integer in `policyConstraints`'s `requireExplicitPolicy` is
    /// not captured as though it were a policy, which would put a `0` in the
    /// column for every certificate that constrains policy processing --
    /// exactly the certificates whose real policies matter most here.
    fn asserts(&self, oid: &ObjectIdentifier) -> bool {
        self.policy_oids.contains(&oid.to_string())
    }
}

fn fixture_path(name: &str) -> String {
    format!("{}/tests/fixtures/fpki/{name}", env!("CARGO_MANIFEST_DIR"))
}

/// The PEM blocks of `fpki-cas.pem`, in file order.
fn pem_blocks() -> Vec<Vec<u8>> {
    let path = fixture_path("fpki-cas.pem");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("fixture not readable: {path}: {e}"));
    let mut out = Vec::new();
    for chunk in text.split_inclusive("-----END CERTIFICATE-----") {
        let Some(start) = chunk.find("-----BEGIN CERTIFICATE-----") else {
            continue;
        };
        let (label, der) = der::pem::decode_vec(&chunk.as_bytes()[start..])
            .unwrap_or_else(|e| panic!("malformed PEM block in {path}: {e}"));
        assert_eq!(label, "CERTIFICATE", "unexpected PEM label in {path}");
        out.push(der);
    }
    out
}

/// The corpus: `fpki-cas.tsv` joined to `fpki-cas.pem` block by block.
///
/// `gen.py` writes both files together from one sorted list, so the join is
/// positional; the row count is checked against the block count and each row's
/// `index` column against its position.
fn corpus() -> Vec<Entry> {
    let path = fixture_path("fpki-cas.tsv");
    let tsv = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("fixture not readable: {path}: {e}"));
    let mut lines = tsv.lines();
    let header: Vec<&str> = lines
        .next()
        .expect("fpki-cas.tsv has a header row")
        .split('\t')
        .collect();
    assert_eq!(
        header,
        [
            "index",
            "sha256",
            "depth",
            "not_before",
            "not_after",
            "sigalg",
            "policy_mappings",
            "policy_oids",
            "subject",
            "issuer",
        ],
        "TSV columns moved; gen.py and this test must agree"
    );

    let blocks = pem_blocks();
    let rows: Vec<&str> = lines.collect();
    assert_eq!(
        rows.len(),
        blocks.len(),
        "fpki-cas.tsv has {} rows but fpki-cas.pem has {} certificate blocks",
        rows.len(),
        blocks.len()
    );

    rows.iter()
        .zip(blocks)
        .enumerate()
        .map(|(i, (row, der))| {
            let f: Vec<&str> = row.split('\t').collect();
            assert_eq!(f.len(), header.len(), "TSV row {i} is ragged");
            assert_eq!(
                f[0].parse::<usize>().expect("index column is a number"),
                i,
                "the TSV index column disagrees with row order"
            );
            Entry {
                index: i,
                depth: f[2].parse().expect("depth column is a number"),
                not_before: f[3].parse().expect("not_before column is a number"),
                not_after: f[4].parse().expect("not_after column is a number"),
                sigalg: f[5].to_owned(),
                policy_mappings: match f[6] {
                    "yes" => true,
                    "no" => false,
                    other => panic!("policy_mappings column is {other:?}, not yes/no"),
                },
                policy_oids: f[7].split(';').map(str::to_owned).collect(),
                subject: f[8].to_owned(),
                issuer: f[9].to_owned(),
                cert: Certificate::from_der(&der)
                    .unwrap_or_else(|e| panic!("PEM block {i} is not a certificate: {e}")),
            }
        })
        .collect()
}

/// Federal Common Policy CA G2, the anchor every path here terminates at.
fn anchor() -> TrustAnchor {
    let path = fixture_path("fcpcag2.der");
    let der = std::fs::read(&path).unwrap_or_else(|e| panic!("fixture not readable: {path}: {e}"));
    let cert = Certificate::from_der(&der).unwrap_or_else(|e| panic!("{path} is not DER: {e}"));
    TrustAnchor::from_cert(cert).expect("Common Policy G2 is a conformant trust anchor")
}

// ---------------------------------------------------------------------------
// Certificate contents, read with x509-cert rather than with pkix-path
// ---------------------------------------------------------------------------

fn extension(cert: &Certificate, oid: &ObjectIdentifier) -> Option<Vec<u8>> {
    cert.tbs_certificate()
        .extensions()?
        .iter()
        .find(|e| e.extn_id == *oid)
        .map(|e| e.extn_value.as_bytes().to_vec())
}

/// RFC 5280 §4.2.1.2 `subjectKeyIdentifier`.
fn subject_key_id(cert: &Certificate) -> Option<Vec<u8>> {
    let raw = extension(cert, &ID_CE_SUBJECT_KEY_IDENTIFIER)?;
    let ski = x509_cert::ext::pkix::SubjectKeyIdentifier::from_der(&raw)
        .expect("subjectKeyIdentifier is well-formed DER");
    Some(ski.0.as_bytes().to_vec())
}

/// RFC 5280 §4.2.1.1 `authorityKeyIdentifier`, `keyIdentifier` field only.
fn authority_key_id(cert: &Certificate) -> Option<Vec<u8>> {
    let raw = extension(cert, &ID_CE_AUTHORITY_KEY_IDENTIFIER)?;
    let aki = x509_cert::ext::pkix::AuthorityKeyIdentifier::from_der(&raw)
        .expect("authorityKeyIdentifier is well-formed DER");
    aki.key_identifier.map(|k| k.as_bytes().to_vec())
}

/// The policy mappings `cert` carries, read out of the certificate itself.
///
/// The mapping a test asserts on has to come from the certificate, not from
/// the code under test.
fn policy_mappings(cert: &Certificate) -> Vec<(ObjectIdentifier, ObjectIdentifier)> {
    let Some(raw) = extension(cert, &ID_CE_POLICY_MAPPINGS) else {
        return Vec::new();
    };
    x509_cert::ext::pkix::PolicyMappings::from_der(&raw)
        .expect("policyMappings is well-formed DER")
        .0
        .iter()
        .map(|m| (m.issuer_domain_policy, m.subject_domain_policy))
        .collect()
}

// ---------------------------------------------------------------------------
// Chain building
// ---------------------------------------------------------------------------

/// The depth-1 certificates whose subject DN is `entry`'s issuer DN.
fn dn_candidates<'a>(all: &'a [Entry], entry: &Entry) -> Vec<&'a Entry> {
    all.iter()
        .filter(|c| c.depth == 1 && c.subject == entry.issuer)
        .collect()
}

/// The one depth-1 certificate that issued `entry`, matched on issuer DN and
/// on key identifier (RFC 5280 §4.2.1.1 against §4.2.1.2).
///
/// `None` when no collected depth-1 certificate holds the key that signed
/// `entry`; see the module documentation.
fn issuer_of<'a>(all: &'a [Entry], entry: &Entry) -> Option<&'a Entry> {
    let aki = authority_key_id(&entry.cert)?;
    let mut matches = dn_candidates(all, entry)
        .into_iter()
        .filter(|c| subject_key_id(&c.cert).is_some_and(|ski| ski == aki));
    let first = matches.next()?;
    assert!(
        matches.next().is_none(),
        "[{}] {} has more than one depth-1 issuer with the same key identifier",
        entry.index,
        entry.subject
    );
    Some(first)
}

/// The leaf-first chain for `entry`: the certificate alone at depth 1, or the
/// certificate under its issuer at depth 2.
fn chain_for<'a>(all: &'a [Entry], entry: &'a Entry) -> Option<Vec<&'a Entry>> {
    if entry.depth == 1 {
        Some(vec![entry])
    } else {
        Some(vec![entry, issuer_of(all, entry)?])
    }
}

fn validate(chain: &[&Entry], policy: &ValidationPolicy) -> pkix_path::Result<ValidatedPath> {
    let certs: Vec<Certificate> = chain.iter().map(|e| e.cert.clone()).collect();
    validate_path(&certs, &[anchor()], policy, &DefaultVerifier)
}

/// A one-line identification of a chain, for failure messages.
fn describe(chain: &[&Entry]) -> String {
    let leaf = chain[0];
    let under = chain.get(1).map_or_else(
        || "the anchor".to_owned(),
        |i| format!("[{}] {}", i.index, i.subject),
    );
    format!(
        "[{}] {} (depth {}, {}) under {under}",
        leaf.index, leaf.subject, leaf.depth, leaf.sigalg
    )
}

fn tree_node<'a>(
    path: &'a ValidatedPath,
    depth: usize,
    policy: &ObjectIdentifier,
) -> Option<&'a PolicyTreeNode> {
    path.valid_policy_tree
        .as_ref()?
        .iter()
        .find(|n| n.depth == depth && n.valid_policy == *policy)
}

fn tree_shape(path: &ValidatedPath) -> Vec<(usize, ObjectIdentifier)> {
    path.valid_policy_tree
        .as_ref()
        .map(|t| t.iter().map(|n| (n.depth, n.valid_policy)).collect())
        .unwrap_or_default()
}

/// The Federal Bridge cross-certification the mapping tests use, as
/// `(subordinate_index, bridge_index)`.
///
/// Located by DN, by the mapping the bridge certificate actually carries, and
/// by the policies the subordinate asserts — not by TSV index, so a refreshed
/// corpus that reorders its rows cannot silently retarget the test. The
/// subordinate must assert [`FBCA_MEDIUM`] and must *not* assert
/// [`COMMON_POLICY`], because otherwise the path would survive with the
/// mapping inhibited and
/// [`inhibiting_policy_mapping_rejects_the_bridge_path_that_mapping_validated`]
/// would prove nothing.
fn bridge_mapping_path(all: &[Entry]) -> (usize, usize) {
    for bridge in all.iter().filter(|e| {
        e.depth == 1
            && e.in_window(PINNED_CLOCK)
            && e.subject.contains("CN = Federal Bridge CA G")
            && policy_mappings(&e.cert).contains(&(COMMON_POLICY, FBCA_MEDIUM))
    }) {
        for sub in all.iter().filter(|e| {
            e.depth == 2
                && e.in_window(PINNED_CLOCK)
                && e.asserts(&FBCA_MEDIUM)
                && !e.asserts(&COMMON_POLICY)
        }) {
            if issuer_of(all, sub).is_some_and(|i| i.index == bridge.index) {
                return (sub.index, bridge.index);
            }
        }
    }
    panic!(
        "no in-window Federal Bridge cross-certificate maps {COMMON_POLICY} to {FBCA_MEDIUM} \
         over a subordinate that asserts the mapped-to policy and not the issuer-domain policy; \
         the mapping tests have no subject"
    );
}

// ---------------------------------------------------------------------------
// The corpus premise
// ---------------------------------------------------------------------------

/// The corpus is 70 certificates in two depths, every depth-2 issuer DN is a
/// depth-1 subject DN, and the key identifiers pair all but one of them with
/// exactly one issuing certificate.
///
/// Oracle: `grep -c 'BEGIN CERTIFICATE' fpki-cas.pem` is 70;
/// `cut -f3 fpki-cas.tsv | sort | uniq -c` is 13 at depth 1 and 57 at depth 2;
/// RFC 5280 §4.2.1.1 and §4.2.1.2 for the key-identifier pairing.
///
/// Every other test here builds a depth-2 chain by that pairing. Would catch a
/// corpus refresh that broke it: a depth-2 certificate whose issuer was not
/// collected, a TSV that fell out of step with the PEM file, a row order that
/// stopped matching the `index` column, or a second unchainable certificate
/// appearing — any of which would otherwise let the later tests pass over a
/// smaller corpus than they claim to cover.
#[test]
fn the_corpus_is_seventy_certificates_paired_by_depth_and_key_identifier() {
    let all = corpus();
    assert_eq!(all.len(), 70, "fpki-cas.pem and fpki-cas.tsv hold 70 CAs");

    let depth1: Vec<&Entry> = all.iter().filter(|e| e.depth == 1).collect();
    let depth2: Vec<&Entry> = all.iter().filter(|e| e.depth == 2).collect();
    assert_eq!(depth1.len(), 13, "depth-1 CAs");
    assert_eq!(depth2.len(), 57, "depth-2 CAs");
    assert_eq!(
        depth1.len() + depth2.len(),
        all.len(),
        "every certificate is at depth 1 or 2"
    );

    let dn_orphans: Vec<String> = depth2
        .iter()
        .filter(|e| dn_candidates(&all, e).is_empty())
        .map(|e| format!("[{}] {} issued by {}", e.index, e.subject, e.issuer))
        .collect();
    assert!(
        dn_orphans.is_empty(),
        "every depth-2 issuer DN must be a depth-1 subject DN; these are not:\n{}",
        dn_orphans.join("\n")
    );

    let unpaired: Vec<String> = depth2
        .iter()
        .filter(|e| issuer_of(&all, e).is_none())
        .map(|e| format!("[{}] {}", e.index, e.subject))
        .collect();
    assert_eq!(
        unpaired.len(),
        1,
        "exactly one depth-2 certificate is expected to have no collected issuing certificate \
         (Department of State PIV CA2, signed by a retired State AD Root CA key); found:\n{}",
        unpaired.join("\n")
    );

    // The corpus exists to exercise policy processing, so a refresh that
    // dropped the policy mappings would leave the mapping tests passing while
    // testing nothing.
    assert!(
        all.iter().filter(|e| e.policy_mappings).count() >= 2,
        "the corpus must still carry policyMappings for the mapping tests to have a subject"
    );
}

// ---------------------------------------------------------------------------
// §6.1.3 under RFC 5280 defaults
// ---------------------------------------------------------------------------

/// Every FPKI path whose certificates are inside their validity windows
/// validates to Common Policy G2 under RFC 5280 defaults.
///
/// Oracle: these are production CA certificates that the US government's own
/// relying parties validate daily, so a conformant RFC 5280 §6.1
/// implementation accepts them. The in-window partition is computed from the
/// TSV's `not_before`/`not_after` against [`PINNED_CLOCK`].
///
/// Defaults matter here. `ValidationPolicy::new` leaves
/// `initial_explicit_policy` false, but every depth-1 certificate in this
/// corpus carries `policyConstraints` with `requireExplicitPolicy: 0`, which
/// drives `explicit_policy` to 0 at depth 1 regardless, and none of the 70
/// asserts `anyPolicy`. So this is not a policy-free walk: each of these paths
/// has to end §6.1.5 with a non-empty policy tree built from specific OIDs.
///
/// Would catch a §6.1.3 or §6.1.4 check that is right on PKITS' synthetic
/// extension profiles but rejects something production CAs actually emit — a
/// name-constraints or policy-qualifier encoding, a `pathLenConstraint`
/// accounting error across a bridge, an RSA parameter form, an unhandled
/// critical extension.
#[test]
fn every_in_window_fpki_path_validates_under_rfc_5280_defaults() {
    let all = corpus();
    let policy = ValidationPolicy::new(PINNED_CLOCK);

    let in_window: Vec<&Entry> = all.iter().filter(|e| e.in_window(PINNED_CLOCK)).collect();
    assert!(
        !in_window.is_empty(),
        "no certificate is in window at PINNED_CLOCK; the clock or the corpus is wrong"
    );

    let mut failures = Vec::new();
    for entry in &in_window {
        let Some(chain) = chain_for(&all, entry) else {
            // The one unpairable certificate is expired, so an in-window
            // certificate without an issuer means the corpus changed.
            failures.push(format!(
                "  {} -> no issuing certificate in the corpus",
                describe(&[entry])
            ));
            continue;
        };
        if let Err(e) = validate(&chain, &policy) {
            failures.push(format!("  {} -> {e:?}", describe(&chain)));
        }
    }

    assert!(
        failures.is_empty(),
        "{} of {} in-window FPKI paths failed to validate:\n{}",
        failures.len(),
        in_window.len(),
        failures.join("\n")
    );
}

/// A certificate past its `notAfter` fails with [`Error::ValidityPeriod`]
/// naming the certificate that is out of window.
///
/// Oracle: RFC 5280 §6.1.3(a)(2), against the TSV's `not_after` compared with
/// [`PINNED_CLOCK`]. Which certificates are expired at that clock is computed,
/// not written down.
///
/// PKITS §4.2.5 and §4.2.6 cover expiry synthetically. This is the same check
/// against a certificate a real CA issued and let lapse, which is how expiry
/// actually reaches a validator. Would catch a validity check skipped for CA
/// certificates, or an error whose index points at the wrong certificate in the
/// chain and so sends an operator to the wrong CA.
#[test]
fn a_certificate_past_its_notafter_fails_with_validity_period_naming_that_certificate() {
    let all = corpus();
    let policy = ValidationPolicy::new(PINNED_CLOCK);

    let expired: Vec<&Entry> = all.iter().filter(|e| !e.in_window(PINNED_CLOCK)).collect();
    assert!(
        !expired.is_empty(),
        "no certificate is outside its window at PINNED_CLOCK; nothing to test"
    );

    let mut tested = 0usize;
    for entry in expired {
        // The Department of State PIV CA2 certificate has no issuer in the
        // corpus and so no chain to run this check over; it is covered by
        // `a_dn_match_whose_key_identifier_disagrees_is_not_a_chain`.
        let Some(chain) = chain_for(&all, entry) else {
            continue;
        };
        let result = validate(&chain, &policy);
        let Err(Error::ValidityPeriod { index }) = result else {
            panic!(
                "{} is outside its validity window at {PINNED_CLOCK}, so it must fail with \
                 ValidityPeriod; got {result:?}",
                describe(&chain)
            );
        };
        let named = chain
            .get(index)
            .unwrap_or_else(|| panic!("reported index {index} is outside the chain"));
        assert!(
            !named.in_window(PINNED_CLOCK),
            "ValidityPeriod named chain index {index} ([{}] {}), which is in window at \
             {PINNED_CLOCK}",
            named.index,
            named.subject
        );
        tested += 1;
    }
    assert!(
        tested > 0,
        "every expired certificate was skipped for want of an issuer; the test is vacuous"
    );
}

/// A depth-2 certificate whose issuer DN matches a collected CA but whose
/// `authorityKeyIdentifier` does not is rejected on the signature, not
/// accepted on the name.
///
/// Oracle: the Department of State PIV CA2 certificate carries
/// `authorityKeyIdentifier` `6F:83:FE:82:…`, while the only State AD Root CA
/// certificate in the corpus has `subjectKeyIdentifier` `CC:00:68:61:…` (RFC
/// 5280 §4.2.1.1, §4.2.1.2; `openssl verify -partial_chain -trusted` rejects
/// the pair too). The signing key was retired and the Common Policy repository
/// publishes only the current one, so this certificate has no path to the
/// anchor through this corpus.
///
/// The error is `SignatureInvalid` rather than `ValidityPeriod`, although the
/// certificate is also expired, because RFC 5280 §6.1.3(a) orders signature
/// verification in (1) ahead of the validity check in (2).
///
/// This is the production form of a name-only chain build: a CA that rolled its
/// key under an unchanged DN. Would catch a walk that treats a DN match as
/// sufficient and skips or defers the signature check.
#[test]
fn a_dn_match_whose_key_identifier_disagrees_is_not_a_chain() {
    let all = corpus();
    let policy = ValidationPolicy::new(PINNED_CLOCK);

    let unpairable: Vec<&Entry> = all
        .iter()
        .filter(|e| e.depth == 2 && issuer_of(&all, e).is_none())
        .collect();
    assert!(
        !unpairable.is_empty(),
        "no depth-2 certificate lacks an issuing certificate; nothing to test"
    );

    for entry in unpairable {
        let candidates = dn_candidates(&all, entry);
        assert!(
            !candidates.is_empty(),
            "[{}] {} has no DN candidate either, so this test is not about key identifiers",
            entry.index,
            entry.subject
        );
        let aki = authority_key_id(&entry.cert)
            .expect("an FPKI CA certificate carries authorityKeyIdentifier");
        for candidate in candidates {
            assert_ne!(
                subject_key_id(&candidate.cert).as_deref(),
                Some(aki.as_slice()),
                "[{}] was supposed to be unpaired",
                entry.index
            );
            let chain = [entry, candidate];
            let result = validate(&chain, &policy);
            assert!(
                matches!(result, Err(Error::SignatureInvalid { index: 0 })),
                "{}: the DN matches but the key identifiers do not, so the signature cannot \
                 verify; got {result:?}",
                describe(&chain)
            );
        }
    }
}

// ---------------------------------------------------------------------------
// §6.1.1 initial-policy-set, §6.1.5(g) intersection
// ---------------------------------------------------------------------------

/// With explicit policy required and `initial_policy_set` naming a real Common
/// Policy OID, every depth-1 path validates and that OID is the only one left
/// in the returned policy tree below the `anyPolicy` root.
///
/// Oracle: RFC 5280 §6.1.1 for the `user-initial-policy-set` and
/// `initial-explicit-policy` inputs, and §6.1.5(g)(iii), which intersects the
/// final tree with that set by deleting every node whose parent is the
/// `anyPolicy` root and whose policy is not in the set. All 13 depth-1
/// certificates assert `id-fpki-common-authentication`
/// (2.16.840.1.101.3.2.1.3.13) per the TSV's `policy_oids` column, asserted
/// here before any path is validated.
///
/// Would catch an `initial_policy_set` that is accepted and then ignored: the
/// paths would still validate and the tree would still be `Some`, but holding
/// whatever the certificates asserted rather than what the relying party asked
/// for. The companion case, an OID absent from the whole corpus, catches the
/// opposite error of an intersection that never deletes anything.
#[test]
fn an_initial_policy_set_naming_a_real_common_policy_oid_reaches_the_policy_tree() {
    let all = corpus();
    let depth1: Vec<&Entry> = all
        .iter()
        .filter(|e| e.depth == 1 && e.in_window(PINNED_CLOCK))
        .collect();
    assert!(!depth1.is_empty(), "no depth-1 certificate is in window");
    for entry in &depth1 {
        assert!(
            entry.asserts(&COMMON_AUTHENTICATION),
            "[{}] {} does not assert {COMMON_AUTHENTICATION}; the TSV and this test disagree",
            entry.index,
            entry.subject
        );
    }

    let mut required = ValidationPolicy::new(PINNED_CLOCK);
    required.initial_explicit_policy = true;
    required.initial_policy_set = vec![COMMON_AUTHENTICATION];

    for entry in &depth1 {
        let chain = [*entry];
        let validated = validate(&chain, &required).unwrap_or_else(|e| {
            panic!(
                "{} asserts {COMMON_AUTHENTICATION}, so the path must validate with that policy \
                 required: {e:?}",
                describe(&chain)
            )
        });
        let tree = validated.valid_policy_tree.as_ref().unwrap_or_else(|| {
            panic!(
                "{}: explicit policy was required, so the tree cannot be NULL",
                describe(&chain)
            )
        });
        assert!(!tree.is_empty(), "the policy tree must not be empty");
        assert!(
            tree_node(&validated, 1, &COMMON_AUTHENTICATION).is_some(),
            "{}: the requested policy must appear at depth 1 of the tree, got {:?}",
            describe(&chain),
            tree_shape(&validated)
        );
        let below_root: Vec<ObjectIdentifier> = tree
            .iter()
            .filter(|n| n.depth == 1 && n.parent_policies == [ANY_POLICY])
            .map(|n| n.valid_policy)
            .collect();
        assert_eq!(
            below_root,
            [COMMON_AUTHENTICATION],
            "{}: §6.1.5(g)(iii) must leave only the requested policy below the anyPolicy root",
            describe(&chain)
        );
    }

    // The same paths, asked for a policy no certificate in the corpus asserts.
    assert!(
        !all.iter().any(|e| e.asserts(&ABSENT_POLICY)),
        "{ABSENT_POLICY} turned up in the corpus; pick another absent OID"
    );
    let mut absent = ValidationPolicy::new(PINNED_CLOCK);
    absent.initial_explicit_policy = true;
    absent.initial_policy_set = vec![ABSENT_POLICY];
    for entry in &depth1 {
        let chain = [*entry];
        let result = validate(&chain, &absent);
        assert!(
            matches!(result, Err(Error::PolicyViolation { .. })),
            "{}: {ABSENT_POLICY} is asserted nowhere, so the §6.1.5(g) intersection is empty and \
             an explicit policy cannot be satisfied; got {result:?}",
            describe(&chain)
        );
    }
}

// ---------------------------------------------------------------------------
// §6.1.4(a)-(b) policy mapping across the Federal Bridge
// ---------------------------------------------------------------------------

/// Across a Federal Bridge cross-certification, the issuer-domain policy is the
/// one a relying party must ask for, and the mapped-to policy is not.
///
/// Oracle: RFC 5280 §6.1.4(a)-(b). A `policyMappings` extension in the
/// certificate at depth *i* sets the `expected_policy_set` of the depth-*i*
/// node whose `valid_policy` is the `issuerDomainPolicy` to the corresponding
/// `subjectDomainPolicy` values, leaving that node's own `valid_policy` alone.
/// §6.1.5(g)(iii) then intersects `user-initial-policy-set` against the nodes
/// directly below the `anyPolicy` root, so the OID a relying party supplies is
/// one in the trust anchor's policy domain, not the bridged CA's. PKITS
/// §4.10.1 subparts 1 and 2 are the synthetic form of this; here it is a
/// production cross-certification, and the mapping asserted on is read out of
/// the bridge certificate's own `policyMappings` extension.
///
/// Would catch a mapping applied in the wrong direction — which would make the
/// subject-domain OID the one that works, and so silently accept paths under
/// policies the anchor never endorsed — a mapping that rewrites `valid_policy`
/// instead of `expected_policy_set`, and an intersection performed at the leaf
/// instead of below the `anyPolicy` root.
#[test]
fn a_bridge_mapping_makes_the_issuer_domain_policy_the_one_that_validates() {
    let all = corpus();
    let (sub_idx, bridge_idx) = bridge_mapping_path(&all);
    let chain = [&all[sub_idx], &all[bridge_idx]];

    let mappings = policy_mappings(&all[bridge_idx].cert);
    assert!(
        mappings.contains(&(COMMON_POLICY, FBCA_MEDIUM)),
        "[{bridge_idx}] {} must map {COMMON_POLICY} to {FBCA_MEDIUM}; it maps {mappings:?}",
        all[bridge_idx].subject
    );

    let mut issuer_domain = ValidationPolicy::new(PINNED_CLOCK);
    issuer_domain.initial_explicit_policy = true;
    issuer_domain.initial_policy_set = vec![COMMON_POLICY];
    let validated = validate(&chain, &issuer_domain).unwrap_or_else(|e| {
        panic!(
            "{}: {COMMON_POLICY} is mapped to {FBCA_MEDIUM}, which the subordinate asserts, so \
             the path must validate: {e:?}",
            describe(&chain)
        )
    });

    // §6.1.4(b): the depth-1 node keeps its issuer-domain valid_policy and
    // expects the subject-domain policy from the next certificate.
    let bridge_node = tree_node(&validated, 1, &COMMON_POLICY).unwrap_or_else(|| {
        panic!(
            "the tree must hold a depth-1 node for {COMMON_POLICY}, got {:?}",
            tree_shape(&validated)
        )
    });
    assert!(
        bridge_node.expected_policy_set.contains(&FBCA_MEDIUM),
        "the depth-1 {COMMON_POLICY} node must expect {FBCA_MEDIUM} from the next certificate, \
         got {:?}",
        bridge_node.expected_policy_set
    );
    let mapped_node = tree_node(&validated, 2, &FBCA_MEDIUM).unwrap_or_else(|| {
        panic!(
            "the mapped-to policy must appear at depth 2, got {:?}",
            tree_shape(&validated)
        )
    });
    assert_eq!(
        mapped_node.parent_policies,
        [COMMON_POLICY],
        "the depth-2 {FBCA_MEDIUM} node must descend from the mapped {COMMON_POLICY} node"
    );

    // §6.1.5(g)(iii): the subject-domain OID is not in the anchor's domain, so
    // asking for it leaves the intersection empty.
    let mut subject_domain = ValidationPolicy::new(PINNED_CLOCK);
    subject_domain.initial_explicit_policy = true;
    subject_domain.initial_policy_set = vec![FBCA_MEDIUM];
    let result = validate(&chain, &subject_domain);
    assert!(
        matches!(result, Err(Error::PolicyViolation { .. })),
        "{FBCA_MEDIUM} is the subject-domain half of the mapping, asserted by no certificate \
         below the anyPolicy root, so the intersection is empty; got {result:?}"
    );

    // And an OID that appears nowhere in the path at all.
    assert!(
        !all.iter().any(|e| e.asserts(&ABSENT_POLICY)),
        "{ABSENT_POLICY} turned up in the corpus; pick another absent OID"
    );
    let mut absent = ValidationPolicy::new(PINNED_CLOCK);
    absent.initial_explicit_policy = true;
    absent.initial_policy_set = vec![ABSENT_POLICY];
    let result = validate(&chain, &absent);
    assert!(
        matches!(result, Err(Error::PolicyViolation { .. })),
        "{ABSENT_POLICY} appears nowhere in the path, so §6.1.5 must reject; got {result:?}"
    );
}

/// `initial_policy_mapping_inhibit` flips the same bridge path from valid to
/// rejected, which is only possible if the mapping is what made it valid.
///
/// Oracle: RFC 5280 §6.1.1, where `initial-policy-mapping-inhibit` sets
/// `policy_mapping` to 0, and §6.1.4(b), where mappings are applied only while
/// `policy_mapping > 0`. [`bridge_mapping_path`] picked a subordinate that
/// asserts the mapped-to policy and not the issuer-domain policy, so with
/// mapping inhibited the depth-1 `COMMON_POLICY` node still expects only
/// `COMMON_POLICY`, finds no match in the subordinate, loses its only child and
/// is pruned by §6.1.3(d)(3) — leaving the §6.1.5(g) intersection against
/// `{COMMON_POLICY}` empty. No certificate in this corpus asserts `anyPolicy`,
/// so there is no wildcard node to carry the path instead.
///
/// This is the strongest evidence available that the §6.1.1 inputs are wired
/// through to real certificates and not only to PKITS vectors: the same bytes,
/// the same clock, one input changed, opposite outcomes.
#[test]
fn inhibiting_policy_mapping_rejects_the_bridge_path_that_mapping_validated() {
    let all = corpus();
    let (sub_idx, bridge_idx) = bridge_mapping_path(&all);
    let chain = [&all[sub_idx], &all[bridge_idx]];

    let mut allowed = ValidationPolicy::new(PINNED_CLOCK);
    allowed.initial_explicit_policy = true;
    allowed.initial_policy_set = vec![COMMON_POLICY];
    let control = validate(&chain, &allowed);
    assert!(
        control.is_ok(),
        "the control case must validate or the inhibited result proves nothing; got {control:?}"
    );

    let mut inhibited = allowed;
    inhibited.initial_policy_mapping_inhibit = true;
    let result = validate(&chain, &inhibited);
    assert!(
        matches!(result, Err(Error::PolicyViolation { .. })),
        "with policy mapping inhibited the bridged path has no valid policy under \
         {COMMON_POLICY}; got {result:?}"
    );
}
