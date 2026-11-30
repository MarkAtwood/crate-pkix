//! In-process oracle: `rustls-webpki`.
//!
//! The comparison PKIX-ady7 exists to make. `rustls-webpki` is the
//! verifier the Rust TLS ecosystem actually uses, so "how does
//! `pkix-path` compare" means "compare against this, on the same
//! corpora, through the same harness" rather than against two numbers
//! quoted from two projects' READMEs.
//!
//! # What this oracle is and is not measuring
//!
//! It is measuring **path validation and peer identity**, which is what
//! both libraries do and what every corpus here states. It is not a
//! scoreboard. `webpki` set out to validate web PKI TLS chains and
//! deliberately does not implement certificate policy processing, policy
//! mapping or `inhibitAnyPolicy`; PKITS is 249 vectors largely about
//! exactly those. Counting that as 249 failures would be measuring a
//! design decision and calling it a defect, which PKIX-ady7 forbids and
//! which would also invite a reader to discount the whole table.
//!
//! So this oracle abstains where the question is one `webpki` declined
//! to answer — see [`OracleName::honours_policy_inputs`] — and the table
//! reports what each verifier *attempted*.
//!
//! [`OracleName::honours_policy_inputs`]: crate::OracleName::honours_policy_inputs
//!
//! # Three places this oracle makes a choice, and why
//!
//! **EKU: nothing is required.** `webpki` makes an
//! `ExtendedKeyUsageValidator` mandatory, and its two built-ins both
//! demand a purpose — `KeyUsage::server_auth()` requires
//! `id-kp-serverAuth`, `required_if_present` requires it of any
//! certificate that carries an EKU at all. Either would impose a policy
//! on PKITS, where certificates mostly carry no EKU and §4.x carries
//! vectors whose EKU is deliberately something else. That is the
//! harness making a choice neither library made, and it is the shape of
//! mistake PKIX-ady7.3.5 found eight of. [`AnyEku`] accepts whatever is
//! there, so both verifiers are asked the path question and neither is
//! charged for the other's defaults. `pkix-path`'s oracle runs
//! permissively for the same reason.
//!
//! **Revocation: wired when the corpus ships CRLs.** `webpki` has
//! `RevocationOptions`, and PKITS is revocation-heavy — leaving it
//! `None` there would fail chains for want of a CRL the corpus
//! supplied, which is a harness artefact and not a webpki verdict.
//! `UnknownStatusPolicy::Allow` because the chain's CRLs may not cover
//! every certificate in it, and "no CRL covers this certificate" is not
//! a revocation.
//!
//! **Trust anchor: the last certificate, as everywhere else here.**
//! `Chain` is leaf-first with the anchor last, and `webpki` takes
//! anchors as `TrustAnchor` rather than as certificates, so the last
//! certificate is converted with `anchor_from_trusted_cert`. A chain
//! whose last certificate is not a usable anchor is a harness error,
//! not a verdict — the same contract the other oracles keep.

use std::io;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pki_types::{CertificateDer, ServerName, UnixTime};
use webpki::{
    CertRevocationList, EndEntityCert, Error as WebpkiError, ExtendedKeyUsageValidator,
    KeyPurposeIdIter, OwnedCertRevocationList, RevocationOptionsBuilder, UnknownStatusPolicy,
    anchor_from_trusted_cert,
};

use crate::{Chain, Verdict};

/// An `ExtendedKeyUsageValidator` that requires nothing.
///
/// `webpki` has no "any EKU" built-in because no TLS caller wants one:
/// a TLS client is always asking about `id-kp-serverAuth`. A
/// differential harness comparing *path validation* does want one, for
/// the reason in the module documentation — imposing a purpose would
/// make the harness, not either library, decide the verdict on every
/// corpus vector whose certificates were not minted for TLS.
///
/// The iterator is still drained, so a malformed EKU extension is still
/// an error. `webpki` surfaces that as `Err` from the iterator, and
/// ignoring it would make this oracle more permissive than `webpki` is
/// rather than neutral about purpose.
#[derive(Clone, Copy, Debug, Default)]
pub struct AnyEku;

impl ExtendedKeyUsageValidator for AnyEku {
    fn validate(&self, iter: KeyPurposeIdIter<'_, '_>) -> Result<(), WebpkiError> {
        for purpose in iter {
            purpose?;
        }
        Ok(())
    }
}

/// Run `rustls-webpki` over the chain.
///
/// Returns:
/// - `Ok(Verdict::Pass)` when the path validates and every stated peer
///   identity is presented by the leaf.
/// - `Ok(Verdict::Fail { reason })` when `webpki` rejects either.
/// - `Err(io::Error)` for *harness* failures — a malformed chain, a
///   last certificate that is not a usable anchor. Surfaced separately
///   so a chain the harness cannot feed to the oracle is never silently
///   recorded as a verdict.
pub fn verify(chain: &Chain) -> io::Result<Verdict> {
    if !chain.root_in_chain {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "webpki oracle requires root_in_chain",
        ));
    }
    let (anchor_der, rest) = chain
        .certs_der
        .split_last()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty chain"))?;
    let (leaf_der, intermediates_der) = rest
        .split_first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "chain has no leaf"))?;

    let anchor_cert = CertificateDer::from(anchor_der.as_slice());
    let anchors = [anchor_from_trusted_cert(&anchor_cert)
        .map_err(|e| io::Error::other(format!("webpki: trust anchor undecodable: {e}")))?];

    let leaf_cert = CertificateDer::from(leaf_der.as_slice());
    // A leaf webpki will not parse is a verdict, not a harness failure:
    // the corpus handed us a certificate and webpki rejected it. That is
    // the answer.
    let leaf = match EndEntityCert::try_from(&leaf_cert) {
        Ok(leaf) => leaf,
        Err(e) => {
            return Ok(Verdict::Fail {
                reason: format!("webpki: {e:?}"),
            });
        }
    };

    let intermediates: Vec<CertificateDer<'_>> = intermediates_der
        .iter()
        .map(|der| CertificateDer::from(der.as_slice()))
        .collect();

    let now_secs = chain.validation_time_unix.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    });
    let now = UnixTime::since_unix_epoch(Duration::from_secs(now_secs));

    // Revocation, only when the corpus supplied CRLs. A CRL webpki will
    // not parse is dropped rather than failing the chain: the other
    // oracles treat an unusable CRL as "no determination", and a harness
    // that rejected the chain instead would be reporting its own
    // parse failure as webpki's verdict.
    let owned_crls: Vec<OwnedCertRevocationList> = chain
        .crls
        .iter()
        .filter_map(|der| OwnedCertRevocationList::from_der(der).ok())
        .collect();
    let crl_refs: Vec<CertRevocationList<'_>> = owned_crls
        .iter()
        .map(|c| CertRevocationList::Owned(c.clone()))
        .collect();
    let crl_borrows: Vec<&CertRevocationList<'_>> = crl_refs.iter().collect();
    let revocation = RevocationOptionsBuilder::new(&crl_borrows)
        .ok()
        .map(|b| b.with_status_policy(UnknownStatusPolicy::Allow).build());

    if let Err(e) = leaf.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        &anchors,
        &intermediates,
        now,
        AnyEku,
        revocation,
        None,
    ) {
        return Ok(Verdict::Fail {
            reason: format!("webpki: {e:?}"),
        });
    }

    // The path is valid. If the corpus states identities, every one of
    // them must be presented — same contract as the pkix-path oracle.
    for name in &chain.expected_peer_names {
        let Ok(server_name) = ServerName::try_from(name.as_str()) else {
            return Ok(Verdict::Fail {
                reason: format!("webpki: {name:?} is not a server name webpki accepts"),
            });
        };
        if let Err(e) = leaf.verify_is_valid_for_subject_name(&server_name) {
            return Ok(Verdict::Fail {
                reason: format!("webpki: identity {name:?}: {e:?}"),
            });
        }
    }

    Ok(Verdict::Pass)
}
