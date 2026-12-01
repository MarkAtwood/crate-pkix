//! Path validation against the vendored trust stores: real issuers, real
//! signatures, real same-name ambiguity.
//!
//! `pkix-truststore/tests/vendored_stores.rs` drives one function over the
//! same corpus — the anchor profile check — and that is a small and simple
//! surface. Two thousand certificates agreeing with it is weak evidence.
//! This file drives [`pkix_path::validate_path`]: issuer selection, DER name
//! comparison, and signature verification with the publisher's own keys.
//!
//! # What the corpus supplies that a synthetic fixture cannot
//!
//! An ePassport country signing authority rolls its key by issuing a *link
//! certificate*: the old key signs a certificate for the new key, under the
//! same authority, so **the subject and issuer distinguished names are
//! identical**. `icao-csca` holds 224 such certificates against 385
//! self-signed roots, and 528 of its 609 members share their DN with another
//! member. Issuer-DN lookup alone therefore cannot pick an issuer — only the
//! key can — and that is exactly the case
//! `pkix-path/tests/anchor_validity.rs` builds two synthetic certificates to
//! reach. Here it arrives at scale, from sovereign PKIs, with signatures
//! that have to actually verify.
//!
//! # How a pair is chosen, and why there is no global clock
//!
//! For every certificate in a store, the candidates are the certificates
//! whose subject name DER equals its issuer name DER, excluding itself. Most
//! of this corpus is expired — five of India's seven roots, 34 live SHA-1
//! passport roots notwithstanding — so a single pinned clock would reduce
//! the test to whichever pairs happened to overlap it.
//!
//! Instead each pair carries its own clock, computed from the two validity
//! windows: `lo = max(notBefore)`, `hi = min(notAfter)`, and the pair is
//! exercised at `lo` when `lo <= hi`. A pair whose windows do not overlap at
//! all is counted and skipped, because no clock could validate it and that
//! is a fact about the certificates rather than about this code. The
//! consequence is that the test says nothing about the calendar and
//! everything about issuer selection and signature verification, and it
//! cannot rot as certificates expire.
//!
//! # Oracles
//!
//! The publisher's signatures. A candidate either signed the certificate or
//! did not, and nothing in this workspace decides which — the keys do. The
//! numbers pinned below are counted from the committed corpus; what makes
//! them meaningful rather than circular is
//! [`the_corpus_really_contains_same_name_ambiguity`], which fails if the
//! ambiguous case this file exists for is not actually present.

use std::collections::BTreeMap;
use std::path::PathBuf;

use der::{Decode as _, Encode as _};
use pkix_path::{DefaultVerifier, Error, TrustAnchor, ValidationPolicy};
use x509_cert::Certificate;

/// The stores worth walking, and what each yields.
///
/// `(store, pairs, ok, unevaluable, rejected, no_path, resolved, ambiguous)`.
///
/// The first five are per *pair* and account for each other exactly:
/// `pairs == ok + unevaluable + rejected + no_path`, asserted below. The last
/// two are per *leaf certificate*. Mixing the two units without saying so
/// was this table's first shape, and it made the numbers impossible to
/// reconcile — a leaf with five candidates contributes one `ok` and four
/// `rejected`, so successes never matched leaves.
///
/// `unevaluable` and `rejected` are pinned separately because without them
/// `resolved` says nothing. India resolves 55 of 105 pairs and the gap is
/// not 50 failures: SHA-1 is verify-only and opt-in in this workspace and
/// 45 of India's 112 CA certificates are SHA-1 signed. A table recording
/// only successes could not tell a deliberate algorithm policy from a
/// broken verifier.
///
/// A large `rejected` is expected, not alarming. `jp-gpki` is a bridge PKI
/// whose members share names freely, so most same-named candidates are
/// genuinely not the issuer and saying so is the correct answer.
///
/// # These numbers describe the default feature set
///
/// They are not feature-independent, and that is not a flaw in the table
/// but a fact about the workspace: `rsa-sha1` is opt-in, so enabling it
/// moves every SHA-1 pair out of `unevaluable` and into `ok` or `rejected`.
/// India alone has 45 SHA-1 CA certificates. The exact table is therefore
/// asserted only under default features; with `rsa-sha1` on, the floors in
/// [`enabling_more_algorithms_only_resolves_more`] apply instead, because
/// compiling in an algorithm can only ever move a pair *towards*
/// resolution. Every other test in this file holds under either.
/// One row of [`EXPECTED`]: the store name followed by its seven counts.
type Row = (
    &'static str,
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
);

/// The same row with an owned name, for comparing measured against pinned.
type Measured = (String, usize, usize, usize, usize, usize, usize, usize);

const EXPECTED: &[Row] = &[
    ("af-national", 2, 0, 0, 0, 2, 0, 0),
    ("android-attest", 0, 0, 0, 0, 0, 0, 0),
    ("apple-attest", 0, 0, 0, 0, 0, 0, 0),
    ("attest-tee", 9, 9, 0, 0, 0, 9, 0),
    ("br-icpbrasil", 179, 179, 0, 0, 0, 179, 0),
    ("caliptra-dice", 2, 0, 0, 2, 0, 0, 0),
    ("ch-admin", 9, 9, 0, 0, 0, 9, 0),
    ("cn-sm2", 93, 87, 0, 6, 0, 84, 3),
    ("codesign-apple", 20, 20, 0, 0, 0, 20, 0),
    ("codesign-microsoft", 7, 1, 1, 0, 5, 1, 0),
    ("codesign-sigstore", 2, 2, 0, 0, 0, 2, 0),
    ("dod", 45, 45, 0, 0, 0, 45, 0),
    ("eca", 8, 8, 0, 0, 0, 8, 0),
    ("eu-eidas", 68, 4, 4, 0, 60, 4, 0),
    ("fido-mds", 53, 47, 0, 0, 6, 37, 6),
    ("icao-csca", 1710, 512, 28, 155, 1015, 388, 297),
    ("in-cca", 105, 55, 43, 7, 0, 55, 0),
    ("jp-gpki", 579, 236, 1, 182, 160, 52, 40),
    ("kr-npki", 19, 7, 12, 0, 0, 7, 0),
    ("matter-paa", 2, 0, 0, 0, 2, 0, 0),
    ("ru-national", 9, 1, 0, 0, 8, 1, 0),
    ("rpki-rir", 0, 0, 0, 0, 0, 0, 0),
    ("tpm-ek-roots", 136, 136, 0, 0, 0, 136, 0),
    ("tr-kamusm", 30, 24, 6, 0, 0, 23, 1),
    ("uefi-oem-pk", 22, 20, 1, 0, 1, 20, 0),
    ("uefi-secureboot", 10, 10, 0, 0, 0, 10, 0),
    ("adobe-aatl", 80, 69, 9, 0, 2, 67, 2),
];

fn corpus_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../third_party/trust-stores")
}

/// Every certificate in one store, in file order, or `None` when the store
/// is absent — which is the normal state of a published crate, since
/// `cargo package` does not include the workspace root.
fn store_certs(store: &str) -> Option<Vec<Certificate>> {
    let path = corpus_root().join(store).join(format!("{store}-cas.pem"));
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("skipping {store}: no bundle at {}", path.display());
            return None;
        }
        Err(e) => panic!("{}: {e}", path.display()),
    };

    let mut out = Vec::new();
    let mut rest = text.as_str();
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        rest = &rest[start..];
        let end = rest
            .find("-----END CERTIFICATE-----")
            .expect("a BEGIN boundary should be followed by an END boundary")
            + "-----END CERTIFICATE-----".len();
        let (_, doc) = der::Document::from_pem(&rest[..end])
            .unwrap_or_else(|e| panic!("{store}[{}]: {e}", out.len()));
        // A block that does not decode is skipped rather than fatal. Three
        // `fido-mds` attestation roots carry a 21-octet serial number,
        // which RFC 5280 §4.1.2.2 caps at 20, so x509-cert's profile
        // refuses the INTEGER and they never become a `Certificate`.
        // Which certificates those are, and why, is pinned in
        // `pkix-truststore/tests/vendored_stores.rs` under `UNPARSEABLE`
        // -- that is where an unexpected new one fails. Skipping here
        // keeps the other 264 certificates of that store measurable;
        // panicking would make one publisher's malformed serial erase a
        // whole store from the path analysis. `pkix_truststore::from_pem`
        // takes the same view and reports such a block rather than
        // failing the bundle; this file does not use it only because it
        // needs `Certificate` values rather than anchors.
        if let Ok(cert) = Certificate::from_der(doc.as_bytes()) {
            out.push(cert);
        }
        rest = &rest[end..];
    }
    Some(out)
}

/// A DER-encoded `Name`, which is how issuer and subject are compared here.
///
/// Byte equality of the encoded name, not RFC 5280 §7.1 comparison. That is
/// deliberate and is the stricter choice: it finds the pairs a publisher
/// actually intended to chain, without this test needing to agree with the
/// implementation about name equivalence. A pair that §7.1 would match and
/// byte comparison would not is simply not exercised here, which understates
/// the corpus rather than overstating it.
fn name_der(name: &x509_cert::name::Name) -> Vec<u8> {
    name.to_der().expect("a parsed Name should re-encode")
}

struct Pair {
    /// Index of the certificate being validated.
    leaf: usize,
    /// Index of the candidate issuer.
    issuer: usize,
    /// A clock inside both validity windows.
    clock: u64,
}

/// Candidate pairs for one store: every certificate against every other
/// whose subject name equals its issuer name, where the windows overlap.
///
/// Returns `(pairs, candidates_per_leaf, no_overlap)`.
fn candidate_pairs(certs: &[Certificate]) -> (Vec<Pair>, BTreeMap<usize, usize>, usize) {
    let mut by_subject: BTreeMap<Vec<u8>, Vec<usize>> = BTreeMap::new();
    for (i, c) in certs.iter().enumerate() {
        by_subject
            .entry(name_der(c.tbs_certificate().subject()))
            .or_default()
            .push(i);
    }

    let anchors: Vec<Option<TrustAnchor>> = certs
        .iter()
        .map(|c| TrustAnchor::from_cert(c.clone()).ok())
        .collect();

    let mut pairs = Vec::new();
    let mut candidates_per_leaf = BTreeMap::new();
    let mut no_overlap = 0;

    for (leaf, cert) in certs.iter().enumerate() {
        let issuer_name = name_der(cert.tbs_certificate().issuer());
        let Some(candidates) = by_subject.get(&issuer_name) else {
            continue;
        };
        // A certificate is not its own issuer for this purpose: a genuinely
        // self-signed root with no same-name sibling has nothing to resolve
        // and is skipped, while a root that shares its name with a link
        // certificate does not skip, which is the point.
        let usable: Vec<usize> = candidates
            .iter()
            .copied()
            .filter(|&i| i != leaf && anchors[i].is_some())
            .collect();
        if usable.is_empty() {
            continue;
        }
        candidates_per_leaf.insert(leaf, usable.len());

        for issuer in usable {
            let (lnb, lna) = anchors[leaf]
                .as_ref()
                .map(|a| a.validity_unix)
                .unwrap_or_else(|| validity_of(cert));
            let (inb, ina) = anchors[issuer]
                .as_ref()
                .expect("filtered to Some above")
                .validity_unix;
            let lo = lnb.max(inb);
            let hi = lna.min(ina);
            if lo > hi {
                no_overlap += 1;
                continue;
            }
            pairs.push(Pair {
                leaf,
                issuer,
                clock: lo,
            });
        }
    }
    (pairs, candidates_per_leaf, no_overlap)
}

/// Validity of a certificate the anchor profile refused, so it has no
/// `TrustAnchor` to read it from. Such a certificate can still be a leaf.
fn validity_of(cert: &Certificate) -> (u64, u64) {
    let v = cert.tbs_certificate().validity();
    (
        v.not_before.to_unix_duration().as_secs(),
        v.not_after.to_unix_duration().as_secs(),
    )
}

struct Outcome {
    /// Candidate pairs whose validity windows overlap. Every pair lands in
    /// exactly one of the four `pairs_*` buckets below, and the test
    /// asserts that identity -- an outcome falling through a match arm
    /// would otherwise vanish silently.
    pairs: usize,
    /// Pairs where the candidate's key verified the signature.
    pairs_ok: usize,
    /// Pairs whose signature this build cannot evaluate at all, because
    /// the algorithm or key type is not compiled in. Counted apart from a
    /// signature that was evaluated and found wrong: collapsing the two
    /// makes everything else uninterpretable. SHA-1 is verify-only and
    /// opt-in here, and 45 of India's 112 CA certificates are SHA-1.
    pairs_unevaluable: usize,
    /// Pairs whose signature was evaluated and did not verify. For a
    /// candidate that merely shares a name with the real issuer this is
    /// the correct answer, so a large number here is expected in a corpus
    /// full of same-named roots.
    pairs_rejected: usize,
    /// Pairs that returned `NoTrustedPath`.
    ///
    /// Fully accounted for, and the account is worth reading because an
    /// earlier version of this comment got it wrong. These are **not**
    /// pairs where no signature was attempted, and no key-identifier
    /// filter is involved — `validate_path` has none, selecting anchors on
    /// name and validity window alone. The signature *is* attempted and
    /// the error is then deliberately reclassified: for a self-issued top
    /// certificate whose key differs from the anchor's, `validate_path`
    /// reads a failure at the top index as an RFC 5280 §3.2 name
    /// collision — "this anchor simply is not the issuer" — and keeps
    /// `NoTrustedPath` instead of reporting `SignatureInvalid`.
    ///
    /// For `icao-csca`, all 1071 are that: 1047 whose subject and issuer
    /// DER are byte-equal, and 24 more that are self-issued only under
    /// RFC 5280 §7.1, because China's CSCA encodes four of its five name
    /// attributes as `UTF8String` in the issuer field and
    /// `PrintableString` in the subject field. Those 24 looked unexplained
    /// only because this test's own notion of "self-issued" is a byte
    /// comparison while `validate_path`'s is §7.1. See
    /// `pkix-path/tests/names_match_mixed_string_types.rs`, which exists
    /// because of them.
    ///
    /// One consequence for the two columns above: the reclassification
    /// also swallows `SignatureNotVerified`, so for a self-issued leaf an
    /// unevaluable signature lands here rather than in `pairs_unevaluable`.
    /// Those columns therefore mean "evaluated, and not reclassified",
    /// which is why `icao-csca` shows a smaller `unevaluable` than its
    /// SHA-1 population would suggest.
    pairs_no_path: usize,
    /// Certificates for which exactly one *distinct candidate key*
    /// verified.
    leaves_resolved: usize,
    /// Of those, the ones whose issuer DN matched more than one candidate,
    /// so the name was not enough and the key decided. The column this
    /// file exists for.
    leaves_ambiguous: usize,
    /// Leaves verified by two candidates holding *different* public keys.
    ///
    /// Not the same as two candidates verifying. The AATL holds eight
    /// groups of certificates sharing a subject DN and a public key --
    /// cross-certifications and same-key reissues -- so a leaf whose
    /// issuer name matches two certificates carrying one key verifies
    /// under both, correctly. Demanding zero of *that* was this file's
    /// first wrong assertion. Two genuinely different keys verifying one
    /// signature would be remarkable, so that is what this counts.
    leaves_multiply_resolved: usize,
}

/// A certificate's public key *as a key*, used to tell two candidates
/// that differ only as certificates from two that differ in key.
///
/// # Why not the SPKI DER
///
/// It was the SPKI DER, which encodes the algorithm parameters as well
/// as the key, so one key published in two parameter forms compared as
/// two keys.
///
/// Israel's `CN=EPPCSCA,...,C=IL` does exactly that: blocks 20 and 543
/// of the ICAO corpus carry the identical public point, one behind a
/// `namedCurve` OID and one behind explicit parameters -- plausibly to
/// satisfy both RFC 5480 §2.1.1, which requires the first, and ICAO
/// Doc 9303 Part 12 §4.1.6.3, which requires the second. Once
/// `ec_named_curve` learned to read both forms, both certificates
/// verified the same document signer, and a test asserting that no
/// certificate verifies under two different keys failed on one key
/// wearing two encodings.
///
/// Keying on the resolved curve plus the public point instead makes the
/// comparison about the key. It also loses nothing the test was for: a
/// verifier that succeeded without checking a signature, or that
/// claimed an algorithm it does not implement, would still resolve a
/// leaf under genuinely different points.
fn key_identity(cert: &Certificate) -> Vec<u8> {
    let spki = cert.tbs_certificate().subject_public_key_info();
    let mut id = spki
        .algorithm
        .oid
        .to_der()
        .expect("an algorithm OID should re-encode");
    // For an EC key, the curve resolved from either parameter form, so
    // that the same point on the same curve is one identity however the
    // curve was spelled. A curve this crate cannot name falls back to
    // the parameters as written, which keeps unlike keys apart.
    if let Some(params) = spki.algorithm.parameters.as_ref() {
        let resolved = params
            .decode_as::<der::asn1::ObjectIdentifier>()
            .ok()
            .or_else(|| {
                let der = params.to_der().ok()?;
                let any = der::asn1::AnyRef::from_der(&der).ok()?;
                pkix_path::specified_curve::named_curve_from_specified(any)
            });
        match resolved {
            Some(oid) => id.extend_from_slice(&oid.to_der().expect("a curve OID should re-encode")),
            None => id.extend_from_slice(&params.to_der().expect("parameters should re-encode")),
        }
    }
    id.extend_from_slice(spki.subject_public_key.raw_bytes());
    id
}

fn walk(certs: &[Certificate]) -> Outcome {
    let (pairs, candidates_per_leaf, _no_overlap) = candidate_pairs(certs);

    let mut verified_keys: BTreeMap<usize, Vec<Vec<u8>>> = BTreeMap::new();
    let mut pairs_ok = 0;
    let mut pairs_unevaluable = 0;
    let mut pairs_rejected = 0;
    let mut pairs_no_path = 0;

    for pair in &pairs {
        let anchor = TrustAnchor::from_cert(certs[pair.issuer].clone())
            .expect("candidates were filtered to those that build an anchor");
        let policy = ValidationPolicy::new(pair.clock);
        match pkix_path::validate_path(
            &[certs[pair.leaf].clone()],
            &[anchor],
            &policy,
            &DefaultVerifier,
        ) {
            Ok(_) => {
                pairs_ok += 1;
                let key = key_identity(&certs[pair.issuer]);
                let keys = verified_keys.entry(pair.leaf).or_default();
                if !keys.contains(&key) {
                    keys.push(key);
                }
            }
            Err(Error::SignatureNotVerified { .. }) => pairs_unevaluable += 1,
            Err(Error::SignatureInvalid { .. }) => pairs_rejected += 1,
            Err(_) => pairs_no_path += 1,
        }
    }

    let mut leaves_resolved = 0;
    let mut leaves_ambiguous = 0;
    let mut leaves_multiply_resolved = 0;
    for (leaf, keys) in &verified_keys {
        match keys.len() {
            0 => {}
            1 => {
                leaves_resolved += 1;
                if candidates_per_leaf.get(leaf).copied().unwrap_or(0) > 1 {
                    leaves_ambiguous += 1;
                }
            }
            _ => leaves_multiply_resolved += 1,
        }
    }

    Outcome {
        pairs: pairs.len(),
        pairs_ok,
        pairs_unevaluable,
        pairs_rejected,
        pairs_no_path,
        leaves_resolved,
        leaves_ambiguous,
        leaves_multiply_resolved,
    }
}

/// The corpus really does contain certificates whose issuer cannot be chosen
/// by name.
///
/// Without this, every number below could be produced by a corpus of
/// unambiguous chains and the file's whole premise — that real PKIs produce
/// same-name issuer ambiguity and the key has to break the tie — would be
/// untested while appearing tested.
#[test]
fn the_corpus_really_contains_same_name_ambiguity() {
    let Some(certs) = store_certs("icao-csca") else {
        return;
    };
    let (_, candidates_per_leaf, _) = candidate_pairs(&certs);
    let ambiguous = candidates_per_leaf.values().filter(|&&n| n > 1).count();
    assert!(
        ambiguous > 0,
        "icao-csca should hold certificates with more than one same-named \
         candidate issuer; without them this file tests nothing it claims to"
    );
}

/// No certificate is verified by two different keys.
///
/// Would catch a signature check that passed on something other than the
/// signature — a name comparison standing in for a verification, or a
/// verifier returning success for an algorithm it does not implement. Among
/// same-named candidates that failure mode is otherwise invisible, because
/// the right answer is still in the set.
#[test]
fn no_certificate_is_verified_by_more_than_one_candidate_key() {
    for (store, ..) in EXPECTED {
        let Some(certs) = store_certs(store) else {
            continue;
        };
        let outcome = walk(&certs);
        assert_eq!(
            outcome.leaves_multiply_resolved, 0,
            "{store}: {} certificate(s) verified under two DIFFERENT public \
             keys, which one signature should not permit",
            outcome.leaves_multiply_resolved
        );
    }
}

/// Path validation over each store resolves the pairs it resolved when this
/// test was written.
///
/// Pinned rather than merely non-zero: a change that broke signature
/// verification for one algorithm, or that stopped trying candidates after
/// the first failure, would still leave some pairs resolving. The
/// `ambiguous_resolved` column is the one that matters — it counts the
/// certificates where the issuer DN matched more than one candidate and the
/// key chose correctly.
#[cfg_attr(
    feature = "rsa-sha1",
    ignore = "the pinned counts describe the default feature set; rsa-sha1 \
              moves SHA-1 pairs out of `unevaluable`. See \
              enabling_more_algorithms_only_resolves_more."
)]
#[test]
fn each_store_resolves_the_expected_paths() {
    let mut actual: Vec<Measured> = Vec::new();
    for (store, ..) in EXPECTED {
        let Some(certs) = store_certs(store) else {
            continue;
        };
        let o = walk(&certs);
        assert_eq!(
            o.pairs,
            o.pairs_ok + o.pairs_unevaluable + o.pairs_rejected + o.pairs_no_path,
            "{store}: pair outcomes do not account for every pair, so one \
             fell through the match and vanished"
        );
        actual.push((
            (*store).to_string(),
            o.pairs,
            o.pairs_ok,
            o.pairs_unevaluable,
            o.pairs_rejected,
            o.pairs_no_path,
            o.leaves_resolved,
            o.leaves_ambiguous,
        ));
    }

    let expected: Vec<Measured> = EXPECTED
        .iter()
        .filter(|(store, ..)| store_certs(store).is_some())
        .map(|(s, a, b, c, d, e, f, g)| ((*s).to_string(), *a, *b, *c, *d, *e, *f, *g))
        .collect();

    assert_eq!(
        actual,
        expected,
        "path resolution changed.\n\nactual, as an EXPECTED table:\n{}",
        actual
            .iter()
            .map(|(s, a, b, c, d, e, f, g)| format!(
                "    (\"{s}\", {a}, {b}, {c}, {d}, {e}, {f}, {g}),\n"
            ))
            .collect::<String>()
    );
}

/// Whatever the feature set, no store resolves fewer paths than the pinned
/// table records, and the accounting identity still holds.
///
/// Compiling in an algorithm can only move a pair out of `unevaluable` and
/// into `ok` or `rejected`; it can never un-resolve one that already
/// resolved. So the pinned `ok`, `resolved` and `ambiguous` columns are
/// floors under any feature set, and this test is what keeps
/// `--all-features` runs meaningful rather than skipped.
///
/// Would catch a verifier regression that only shows up with an optional
/// backend enabled -- precisely the configuration the exact table above
/// cannot speak to.
#[test]
fn enabling_more_algorithms_only_resolves_more() {
    for &(store, pairs, ok, _unevaluable, _rejected, _no_path, resolved, ambiguous) in EXPECTED {
        let Some(certs) = store_certs(store) else {
            continue;
        };
        let o = walk(&certs);
        assert_eq!(
            o.pairs, pairs,
            "{store}: the candidate pair set is feature-independent and changed"
        );
        assert_eq!(
            o.pairs,
            o.pairs_ok + o.pairs_unevaluable + o.pairs_rejected + o.pairs_no_path,
            "{store}: pair outcomes do not account for every pair"
        );
        assert!(
            o.pairs_ok >= ok,
            "{store}: {} pairs verified, fewer than the {ok} pinned; enabling \
             an algorithm must not un-verify a signature",
            o.pairs_ok
        );
        assert!(
            o.leaves_resolved >= resolved,
            "{store}: {} leaves resolved, fewer than the {resolved} pinned",
            o.leaves_resolved
        );
        assert!(
            o.leaves_ambiguous >= ambiguous,
            "{store}: {} ambiguous leaves resolved, fewer than the {ambiguous} \
             pinned -- same-name issuer selection regressed",
            o.leaves_ambiguous
        );
    }
}
