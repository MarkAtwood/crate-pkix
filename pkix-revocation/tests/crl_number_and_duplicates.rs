//! RFC 5280 §5.2.3's `cRLNumber`, and the ambiguity a duplicate entry
//! creates.
//!
//! Three findings from `PKIX-rhmc`, which x509-limbo surfaced once
//! `PKIX-ady7.3` stopped the loader dropping every CRL testcase. All three
//! were cases where this checker used a CRL it should not have, and the
//! first two are plain profile violations:
//!
//! | what | §5.2.3 says | was |
//! |---|---|---|
//! | no `cRLNumber` | MUST be in all CRLs | accepted |
//! | critical `cRLNumber` | MUST be non-critical | accepted |
//!
//! The third is not a profile rule. RFC 5280 §5.1.2.6 does not forbid a
//! duplicate `revokedCertificates` entry, and entry lookup returned the
//! *first* match — so a serial listed twice resolved by encoding order.
//! Two CRLs with the same entries in a different order gave different
//! answers about the same certificate.
//!
//! # Why a verifier enforces an issuer's profile rule at all
//!
//! Because the number decides which CRL supersedes which, and because the
//! crate already does
//! this elsewhere. §5.2.3's first paragraph says what `cRLNumber` is for:
//! it "allows users to easily determine when a particular CRL supersedes
//! another CRL" and the numbers "support the identification of
//! complementary complete CRLs and delta CRLs". A CRL that cannot be
//! ordered against the issuer's others cannot be shown to be current.
//!
//! The precedent is `nextUpdate`: §5.1.2.5 leaves it optional in the ASN.1
//! and this checker treats its absence as `CrlExpired`, because an
//! indefinitely valid CRL would let a stale list suppress a revocation.
//! §6.3.3 asks for neither check.
//!
//! The evidence that this refuses nothing real: **all 173 NIST PKITS CRLs
//! carry a `cRLNumber`**, and so do 22 of x509-limbo's 23 — the exception
//! being limbo's own negative testcase. What the enforcement did find was
//! that six of this workspace's own fixture generators omitted it, which
//! is why so many fixtures move in the same commit.
//!
//! Fixtures are built here rather than generated: each case needs one
//! CRL extension changed and nothing else, and re-signing is unnecessary
//! because none of these checks looks at the signature. `gen.py` under
//! `tests/fixtures/indirect-crl-crlsign` supplies the conforming
//! originals.

#![cfg(feature = "crl")]

use der::{Decode as _, Encode as _};
use pkix_path::{DefaultVerifier, TrustAnchor};
use pkix_revocation::{CrlChecker, Error, RevocationChecker as _};
use x509_cert::{Certificate, crl::CertificateList};

const NOW: u64 = 1_780_272_000;
const DIR: &str = "tests/fixtures/indirect-crl-crlsign";

const OID_CRL_NUMBER: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("2.5.29.20");

fn fixture(name: &str) -> Vec<u8> {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(DIR)
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {name}: {e}"))
}

fn load(name: &str) -> Certificate {
    Certificate::from_der(&fixture(name)).unwrap_or_else(|e| panic!("parse {name}: {e}"))
}

fn anchor() -> TrustAnchor {
    TrustAnchor::from_cert(load("ca.der")).expect("fixture CA is a usable trust anchor")
}

/// Re-encode `direct-crl.der` after `edit` has had the TBS list.
///
/// The signature is not recomputed, which bounds what this helper can be
/// used for: the `cRLNumber` checks all run *before* the CRL's signature
/// is verified, so an edited extension list reaches them. Editing the
/// *entry* list does not work — that is checked after the signature, so an
/// edited CRL reports `CrlSignatureInvalid` first. The duplicate-entry
/// cases therefore use properly signed fixtures from `gen.py` instead.
fn direct_crl_with(edit: impl FnOnce(&mut CertificateList)) -> Vec<u8> {
    let mut crl =
        CertificateList::from_der(&fixture("direct-crl.der")).expect("fixture CRL parses");
    edit(&mut crl);
    crl.to_der().expect("re-encode CRL")
}

fn check(crl_der: Vec<u8>) -> pkix_revocation::Result<()> {
    let checker =
        CrlChecker::new(crl_der, NOW, DefaultVerifier).expect("edited CRL is still well-formed");
    checker.check_revocation_against_anchor(&load("leaf.der"), &anchor())
}

/// The control: the committed fixture is conforming, so everything below
/// is attributable to the one thing each test changes.
#[test]
fn the_conforming_fixture_is_accepted() {
    check(fixture("direct-crl.der")).expect("the fixture CRL carries a non-critical cRLNumber");
}

/// §5.2.3: "CRL issuers conforming to this profile MUST include this
/// extension in all CRLs".
#[test]
fn a_crl_with_no_crl_number_is_refused() {
    let der = direct_crl_with(|crl| {
        crl.tbs_cert_list
            .crl_extensions
            .as_mut()
            .expect("fixture CRL carries extensions")
            .retain(|e| e.extn_id != OID_CRL_NUMBER);
    });
    match check(der) {
        Err(Error::CrlNumberMissing) => {}
        other => panic!("expected CrlNumberMissing, got: {other:?}"),
    }
}

/// A CRL with no `crlExtensions` field at all, which is the same defect
/// reached a different way — the field is OPTIONAL in the ASN.1, so this
/// is the shape a minimal encoder produces.
#[test]
fn a_crl_with_no_extensions_at_all_is_refused() {
    let der = direct_crl_with(|crl| crl.tbs_cert_list.crl_extensions = None);
    match check(der) {
        Err(Error::CrlNumberMissing) => {}
        other => panic!("expected CrlNumberMissing, got: {other:?}"),
    }
}

/// §5.2.3: "and MUST mark this extension as non-critical".
///
/// Distinct from the §5.2 unknown-critical-extension rule, which does not
/// fire here: `cRLNumber` is an extension this crate processes, so §5.2
/// permits using the CRL and §5.2.3 is what forbids the encoding.
#[test]
fn a_critical_crl_number_is_refused_and_is_a_different_error() {
    let der = direct_crl_with(|crl| {
        for e in crl
            .tbs_cert_list
            .crl_extensions
            .as_mut()
            .expect("fixture CRL carries extensions")
        {
            if e.extn_id == OID_CRL_NUMBER {
                e.critical = true;
            }
        }
    });
    match check(der) {
        Err(Error::CrlNumberCritical) => {}
        other => panic!("expected CrlNumberCritical, got: {other:?}"),
    }
}

/// An undecodable `cRLNumber` is no more orderable than an absent one, and
/// reaches the delta-pairing comparison if it is let through.
#[test]
fn an_undecodable_crl_number_is_refused() {
    let der = direct_crl_with(|crl| {
        for e in crl
            .tbs_cert_list
            .crl_extensions
            .as_mut()
            .expect("fixture CRL carries extensions")
        {
            if e.extn_id == OID_CRL_NUMBER {
                e.extn_value = der::asn1::OctetString::new(vec![0xff, 0xfe]).expect("wrap garbage");
            }
        }
    });
    match check(der) {
        Err(Error::CrlParseError(_)) => {}
        other => panic!("expected CrlParseError, got: {other:?}"),
    }
}

/// The ambiguity. Two entries for the leaf's own serial, and entry lookup
/// used to return the first — so the verdict depended on which the CA
/// encoded first.
#[test]
fn a_duplicate_entry_for_the_checked_serial_is_refused() {
    match check(fixture("direct-crl-dup-leaf.der")) {
        Err(Error::CrlDuplicateSerial) => {}
        other => panic!("expected CrlDuplicateSerial, got: {other:?}"),
    }
}

/// Scoped to the serial being asked about. A duplicate of some *other*
/// serial says nothing about this certificate, and refusing the whole CRL
/// for one would be a CA/Browser Forum profile rule rather than an RFC
/// 5280 one.
///
/// This is the limit that leaves x509-limbo's
/// `crl::structure::crl-duplicate-revoked-serial` disagreeing, where the
/// duplicated serial is not the leaf's. Recorded in
/// `pkix-lint/divergences.md`.
#[test]
fn a_duplicate_entry_for_another_serial_is_not_this_crls_problem() {
    check(fixture("direct-crl-dup-other.der"))
        .expect("a duplicate of an unrelated serial does not make the CRL unusable");
}

/// A single entry for the checked serial still reports the revocation —
/// the duplicate guard must not have cost the ordinary case.
#[test]
fn a_single_entry_for_the_checked_serial_still_revokes() {
    match check(fixture("direct-crl-revokes-leaf.der")) {
        Err(Error::Revoked { .. }) => {}
        other => panic!("expected Revoked, got: {other:?}"),
    }
}
