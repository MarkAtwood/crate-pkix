//! RFC 5280 §6.3.3(f), as amended by RFC 10007 §4: a v3 CRL issuer must
//! carry a KeyUsage extension and must assert `cRLSign`.
//!
//! The original step (f) only checked the bit "if a key usage extension is
//! present in the CRL issuer's certificate", while §4.2.1.3 had always
//! required a CRL issuer to have one. RFC 10007 resolves the disagreement
//! in favour of §4.2.1.3, scoping the presence requirement to v3 because
//! v1 and v2 certificates have no extensions field. `PKIX-4ech` is that
//! change; the KU-absent and v1 cases below are its tests.
//!
//! `check_crl_sign` enforces that, and it runs on one path only. The direct
//! case checks the certificate's own issuer, which is trusted to sign its
//! own CRL; the anchor case skips it, because an anchor is trusted by
//! construction. Only a separate cRLIssuer -- an indirect CRL -- reaches
//! it, and nothing in the suite built one with a non-conforming signer.
//! `Error::CrlSignMissing` had no test anywhere: the check could return
//! `Ok(())` for everything, and an indirect CRL signed by a certificate not
//! authorised to sign CRLs would have been accepted.
//!
//! Fixture rationale: `tests/fixtures/indirect-crl-crlsign/gen.py`. The two
//! candidate issuer certificates share a subject DN and a public key, so
//! the KeyUsage bit is the only difference between the accepting and the
//! refusing case.

#![cfg(feature = "crl")]

use der::Decode as _;
use pkix_path::DefaultVerifier;
use pkix_revocation::{CrlChecker, Error, RevocationChecker as _};
use x509_cert::Certificate;

mod support {
    pub mod raw_cert;
}

const NOW: u64 = 1_780_272_000;
const DIR: &str = "tests/fixtures/indirect-crl-crlsign";

fn fixture(name: &str) -> Vec<u8> {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(DIR)
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {name}: {e}"))
}

fn load(name: &str) -> Certificate {
    Certificate::from_der(&fixture(name)).unwrap_or_else(|e| panic!("parse {name}: {e}"))
}

fn check(issuer_cert: &str) -> pkix_revocation::Result<()> {
    let checker = CrlChecker::new_with_crl_issuer(
        fixture("indirect-crl.der"),
        load(issuer_cert),
        NOW,
        DefaultVerifier,
    )
    .expect("fixture is a valid DER-encoded CRL");
    checker.check_revocation(&load("leaf.der"), &load("ca.der"))
}

/// The control. With `cRLSign` asserted the indirect CRL is usable, so the
/// refusal below is attributable to the KeyUsage bit and not to the CRL,
/// the signature, the names or the window.
#[test]
fn an_indirect_crl_issuer_asserting_crl_sign_is_accepted() {
    check("crl-issuer-with-crlsign.der").expect("a cRLIssuer asserting cRLSign must be accepted");
}

/// The rule itself.
#[test]
fn an_indirect_crl_issuer_without_crl_sign_is_refused() {
    let r = check("crl-issuer-no-crlsign.der");
    assert!(
        matches!(r, Err(Error::CrlSignMissing)),
        "a cRLIssuer whose KeyUsage omits cRLSign must be refused with \
         CrlSignMissing, got: {r:?}"
    );
}

/// A discovered signer on an indirect CRL is not a domain violation on the
/// issuer path either.
///
/// `check_revocation` applies the same RFC 5280 §6.3.3 domain check the
/// anchor path does, under a condition that has to admit three situations
/// and refuse one:
///
///     crl_issuer_cert.is_none() || (signer_discovered && !indirect)
///
/// Loosen the inner conjunction to a disjunction and discovery mode alone
/// switches the check on, which refuses every indirect CRL found by
/// discovery -- their issuer DN differs from the certificate's by design,
/// which is what indirect means.
///
/// `anchor_path_signer.rs` covers the same rule against a `TrustAnchor`;
/// this is its twin on the entry point that takes an issuer certificate,
/// and the condition is written out separately in each.
#[test]
fn a_discovered_signer_on_an_indirect_crl_passes_the_domain_check() {
    let bundle = [load("crl-issuer-with-crlsign.der"), load("ca.der")];
    let checker = CrlChecker::new_with_signer_discovery(
        fixture("indirect-crl.der"),
        &bundle,
        NOW,
        DefaultVerifier,
    )
    .expect("the cRLIssuer is in the bundle and reaches a self-signed certificate");

    checker
        .check_revocation(&load("leaf.der"), &load("ca.der"))
        .expect("an indirect CRL's issuer is expected to differ from the certificate's");
}

// ---------------------------------------------------------------------------
// RFC 10007 §4: KeyUsage must be present, not merely consistent (PKIX-4ech)
// ---------------------------------------------------------------------------

/// The case RFC 10007 exists for, and the one the original algorithm
/// accepted.
///
/// `crl-issuer-no-keyusage.der` is v3, shares the subject DN and public key
/// with the other two candidates, and carries no KeyUsage extension at all
/// — so the same CRL verifies under it and the missing extension is the
/// only difference from the accepting case.
///
/// Under the pre-RFC-10007 step (f) this returned `Ok(())`: the check read
/// "if a key usage extension is present", found none, and imposed no
/// constraint. RFC 5280 §4.2.1.3 had meanwhile always required the
/// extension on a CRL issuer, so the two sections disagreed and an
/// implementation conforming to §6.3.3 accepted a certificate violating
/// §4.2.1.3.
#[test]
fn a_v3_crl_issuer_with_no_key_usage_is_refused() {
    match check("crl-issuer-no-keyusage.der") {
        Err(Error::CrlSignerKeyUsageMissing) => {}
        other => panic!(
            "a v3 cRLIssuer with no KeyUsage must be refused with \
             CrlSignerKeyUsageMissing (RFC 10007 §4); got: {other:?}"
        ),
    }
}

/// The two refusals are distinguishable, because the remediation differs:
/// one CA has to set a bit, the other has to add an extension.
#[test]
fn the_absent_and_unset_cases_are_different_errors() {
    let absent = check("crl-issuer-no-keyusage.der");
    let unset = check("crl-issuer-no-crlsign.der");
    assert!(
        matches!(absent, Err(Error::CrlSignerKeyUsageMissing)),
        "KeyUsage absent → CrlSignerKeyUsageMissing; got {absent:?}"
    );
    assert!(
        matches!(unset, Err(Error::CrlSignMissing)),
        "KeyUsage present, cRLSign clear → CrlSignMissing; got {unset:?}"
    );
}

/// RFC 10007 §4 exempts v1 and v2 outright: "this check is not performed
/// if the CRL issuer's key is certified using a version 1 (v1) or version
/// 2 (v2) X.509 certificate, as these versions do not have an extensions
/// field where the key usage extension can be included."
///
/// So the version changes the verdict rather than being incidental, and
/// this test holds the
/// implementation to the exemption rather than to a convenient reading of
/// it. Rejecting a v1 CRL issuer for lacking something it cannot carry is
/// the failure mode the carve-out exists to prevent.
///
/// The fixture is derived rather than generated: `crl-issuer-no-keyusage`
/// is rewritten to `Version::V1` with its extensions removed. Its own
/// signature no longer verifies afterwards, which does not matter here —
/// nothing on this path checks the CRL issuer certificate's signature, and
/// the CRL's signature verifies against the SPKI, which the edit leaves
/// untouched. A v1 certificate cannot be built with `cryptography`'s
/// `CertificateBuilder`, which always emits v3.
#[test]
fn a_v1_crl_issuer_with_no_key_usage_is_accepted() {
    let v1 = support::raw_cert::edit_cert(&load("crl-issuer-no-keyusage.der"), |raw| {
        raw.tbs_certificate.version = x509_cert::certificate::Version::V1;
        raw.tbs_certificate.extensions = None;
    });

    let checker =
        CrlChecker::new_with_crl_issuer(fixture("indirect-crl.der"), v1, NOW, DefaultVerifier)
            .expect("fixture is a valid DER-encoded CRL");

    checker
        .check_revocation(&load("leaf.der"), &load("ca.der"))
        .expect("RFC 10007 §4 exempts v1 from the KeyUsage presence requirement");
}

/// Same edit, but keeping the v3 version, to show the test above passes
/// because of the version and not because dropping the extensions list
/// happens to satisfy something.
///
/// This is the mutation that would otherwise go undetected: an
/// implementation that checked "does this certificate have any extensions"
/// instead of "is this certificate v3" would pass every other test here
/// and fail this one.
#[test]
fn the_v1_exemption_turns_on_the_version_and_not_on_the_extensions_list() {
    let v3_no_exts = support::raw_cert::edit_cert(&load("crl-issuer-no-keyusage.der"), |raw| {
        raw.tbs_certificate.extensions = None;
    });

    let checker = CrlChecker::new_with_crl_issuer(
        fixture("indirect-crl.der"),
        v3_no_exts,
        NOW,
        DefaultVerifier,
    )
    .expect("fixture is a valid DER-encoded CRL");

    match checker.check_revocation(&load("leaf.der"), &load("ca.der")) {
        Err(Error::CrlSignerKeyUsageMissing) => {}
        other => panic!(
            "a v3 cRLIssuer with an absent extensions list is still v3 and still \
             required to carry KeyUsage; got: {other:?}"
        ),
    }
}
