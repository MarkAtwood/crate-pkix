//! In-process oracle: `certval`, from Carl Wallace's `rust-pki`.
//!
//! The reason this oracle is worth its weight: it is the only external
//! one here that can be *told* a user-initial-policy-set. `openssl`
//! has the flags but nothing wires them up, pyca's `PolicyBuilder`
//! cannot express the input at all, and `webpki` deliberately does not
//! implement policy processing. So all three abstain on the 35 PKITS
//! vectors that state non-default policy inputs, and `pkix-path` has
//! been checked against nobody there.
//!
//! `certval` was written for the Federal PKI, where policy mapping and
//! `requireExplicitPolicy` are the normal case rather than a corner,
//! and it exposes all four RFC 5280 §6.1.1 inputs as path settings.
//! That makes it a real second opinion on exactly the part of
//! `pkix-path` nothing else here examines.
//!
//! # What this oracle does not do yet
//!
//! **Peer identity** and **required EKU**, for the same reason the
//! predicates exist: `certval`'s `validate_path` applies name
//! constraints, which is not the same question as "does this leaf
//! match the name the testcase asked for", and its
//! `set_extended_key_usage` has not been checked here against what
//! `required_leaf_ekus` means. Claiming either without verifying it is
//! how an oracle acquires a false column.
//!
//! # Revocation
//!
//! The CRLs are handed over through `AllCrlsSource`, which keeps the
//! testcase's bytes in memory and offers every one of them as a
//! candidate for every certificate. `certval`'s own concrete source,
//! `CrlSourceFolders`, reads a directory and was used here until
//! PKIX-7dux -- which meant writing the CRLs to a `tempfile::TempDir`
//! and keeping it alive for the call, and, worse, accepting its index:
//! it keys a CRL by the CRL's own IDP, AKID and issuer name and then
//! looks one up by the *certificate's*, and it drops any CRL outside
//! the time of interest. That silently narrowed the CRL set on ten of
//! 249 PKITS vectors, two of them because the vector ships a stale CRL
//! on purpose.
//!
//! Offering everything is not laziness: a candidate list is not a
//! decision. `certval` applies RFC 5280 §6.3.3 to each candidate --
//! signature against an authorised signer, IDP scope, issuer agreement
//! -- so a CRL that does not belong to the certificate is rejected
//! there. Strictness stays in the engine under test, which is where a
//! differential harness wants it.
//!
//! `PS_CHECK_REVOCATION_STATUS` defaults to **true** in `certval`, so
//! this is set explicitly in both directions rather than left alone: on
//! when the testcase ships CRLs, off when it ships none. Leaving the
//! default in place on a chain with no CRLs would ask `certval` to
//! determine revocation status with nothing to determine it from, and
//! an oracle's verdict should not depend on how a library resolves that.
//!
//! This matters more than it sounds. All 249 PKITS vectors ship a CRL
//! path, so an oracle that abstained on chains carrying CRLs would
//! contribute nothing to the one corpus whose policy vectors are the
//! reason this oracle exists. That was the first version of this file.
//!
//! # Four things that cost a night, recorded so they cost nobody else one
//!
//! Each produced a *plausible* wrong answer rather than a compile
//! error, which is why they were expensive. See PKIX-ypit.
//!
//! 1. **`TimeOfInterest::default()` is disabled**, not "now". A path
//!    built against it yields `Ok(())` with zero paths -- a silent
//!    empty result, not an error. Always set one explicitly.
//!
//! 2. **RSA verification sits behind `certval`'s own `rsa` feature.**
//!    With it off, the RSA branch is compiled out and falls through to
//!    `SignatureVerificationFailure` on a chain `openssl` verifies.
//!    ECDSA is *not* gated, so a P-256 chain validates throughout and
//!    hides it. `certval`'s defaults are `["remote", "webpki"]`, so
//!    turning defaults off to avoid its network code drops more than
//!    the network code.
//!
//! 3. **`PkiEnvironment::get_paths_for_target` shadows the
//!    `CertificateSource` trait method of the same name** and finds
//!    nothing. The call has to go to the source, passing the
//!    environment: `cs.get_paths_for_target(&pe, ..)`.
//!
//! 4. **`validate_path` does not check revocation.** It is a separate
//!    call, `check_revocation_local`, and a caller who does not make it
//!    gets `Ok(())` on a chain holding a revoked certificate. Supplying
//!    CRLs and setting `PS_CHECK_REVOCATION_STATUS` is not enough: the
//!    CRLs index, the setting reads back true, and the verdict is still
//!    a clean pass. This one was caught by a corpus rather than by
//!    reasoning -- the first revocation-wired run of PKITS had certval
//!    passing 46 vectors that pkix-path failed, among them
//!    `4.14.2 Invalid distributionPoint Test2`, where pkix-path reports
//!    the certificate revoked for keyCompromise and PKITS agrees.
//!    `check_revocation_local` is the synchronous one, for a caller
//!    doing its own retrieving; `check_revocation` is async and fetches.

use std::io;

use certval::{
    CertFile, CertSource, CertVector, CertificateSource, CertificationPath,
    CertificationPathResults, CertificationPathSettings, DefaultSignatureVerificationCache,
    Error as CertvalError, ObjectIdentifierSet, PathValidationStatus, PkiEnvironment, TaSource,
    TimeOfInterest, check_revocation_local, parse_cert,
};

use crate::{Chain, Verdict};

/// Validate `chain` with `certval` and report a [`Verdict`].
///
/// # Errors
///
/// Returns an error when the harness asked a question this oracle
/// cannot answer: a chain with no trust anchor in it, a certificate
/// `certval` will not parse, or a time of interest outside the range it
/// accepts. These are harness errors rather than verdicts, on the same
/// reasoning as the dispatch in `main`: an oracle that quietly declined
/// a chain would publish a comparison with a hole in it.
pub fn verify(chain: &Chain) -> io::Result<Verdict> {
    if !chain.root_in_chain {
        return Err(io::Error::other(
            "certval: chain carries no trust anchor (root_in_chain is false)",
        ));
    }
    let (anchor_der, rest) = chain
        .certs_der
        .split_last()
        .ok_or_else(|| io::Error::other("certval: empty chain"))?;
    let (leaf_der, intermediates) = rest
        .split_first()
        .ok_or_else(|| io::Error::other("certval: chain has an anchor but no leaf"))?;

    let mut ta = TaSource::new();
    ta.push(CertFile {
        filename: "anchor".into(),
        bytes: anchor_der.clone(),
    });
    ta.initialize()
        .map_err(|e| io::Error::other(format!("certval: trust anchor unusable: {e:?}")))?;

    let mut cs = CertSource::new();
    for (i, der) in intermediates.iter().enumerate() {
        cs.push(CertFile {
            filename: format!("intermediate{i}"),
            bytes: der.clone(),
        });
    }
    // `aux_certs_der` too, and leaving it out is a real bug rather than
    // a refinement. It holds the certificates of the source bundle that
    // are not links in the chain, and `Chain`'s own documentation says
    // what lives there: "Several PKITS §4.4 and §4.5 vectors ship a
    // CA's dedicated CRL-signing certificate exactly that way -- a
    // sibling of the chain, and the only certificate that verifies the
    // CRL's signature." Without them `certval` cannot check an indirect
    // CRL and returns RevocationStatusNotDetermined, which it treats as
    // a failure: 23 PKITS vectors that PKITS calls valid, among them
    // every `cRLIssuer` and `IDP with indirectCRL` case.
    for (i, der) in chain.aux_certs_der.iter().enumerate() {
        cs.push(CertFile {
            filename: format!("aux{i}"),
            bytes: der.clone(),
        });
    }

    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    pe.add_trust_anchor_source(Box::new(ta.clone()));
    pe.add_signature_cache(Box::new(DefaultSignatureVerificationCache::new()));

    // Explicit, never `TimeOfInterest::default()` -- see gotcha 1 above.
    // `validation_time_unix` is what the testcase stated; falling back
    // to the wall clock matches what the other oracles do when it is
    // absent.
    let now = chain.validation_time_unix.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    });
    let time_of_interest = TimeOfInterest::from_unix_secs(now).map_err(|e| {
        io::Error::other(format!("certval: time of interest {now} rejected: {e:?}"))
    })?;

    let mut settings = CertificationPathSettings::default();
    settings.set_time_of_interest(time_of_interest);
    apply_policy_inputs(&mut settings, chain);

    // No directory to hold open any more: `AllCrlsSource` keeps the
    // bytes. `CrlSourceFolders` needed a `TempDir` alive for the whole
    // call because it re-read the folder on demand, and it needed a time
    // of interest at index time, which is where it dropped a CRL that
    // did not cover it.
    wire_revocation(&mut pe, &mut settings, chain);

    cs.initialize(&settings)
        .map_err(|e| io::Error::other(format!("certval: cert source unusable: {e:?}")))?;
    cs.find_all_partial_paths(&pe, &settings);
    pe.add_certificate_source(Box::new(cs.clone()));

    let target = parse_cert(leaf_der, "leaf")
        .map_err(|e| io::Error::other(format!("certval: leaf unparseable: {e:?}")))?;

    let mut paths: Vec<CertificationPath> = vec![];
    // On the source, passing the environment -- see gotcha 3 above.
    if let Err(e) = cs.get_paths_for_target(&pe, &target, &mut paths, 0, time_of_interest) {
        return Ok(Verdict::Fail {
            reason: format!("certval: path building failed: {e:?}"),
        });
    }
    if paths.is_empty() {
        return Ok(Verdict::Fail {
            reason: "certval: no certification path to the trust anchor".to_string(),
        });
    }

    // Any path that validates is a pass, which is what every other
    // oracle here reports and what RFC 5280 §6.1 asks: whether *a*
    // valid path exists, not whether all candidates are valid.
    let mut last_err = None;
    // Counted rather than returned on. An undetermined revocation status
    // on ONE candidate path says nothing about the others, and this loop
    // exists because RFC 5280 §6.1 asks whether *a* valid path exists.
    // Returning at the first undetermined answer abandoned every
    // remaining candidate, which matters most exactly where there are
    // several: a self-issued certificate multiplies the candidate paths,
    // and PKITS §4.5's old-with-new and new-with-old vectors are built
    // to produce more than one. The oracle abstains only when NO
    // candidate produced a determinate answer.
    let mut undetermined = 0usize;
    for path in &mut paths {
        let mut results = CertificationPathResults::new();
        if let Err(e) = pe.validate_path(&pe, &settings, path, &mut results) {
            last_err = Some(e);
            continue;
        }
        // Separate call, and NOT optional -- see gotcha 4. `validate_path`
        // returning Ok says nothing about revocation.
        match check_revocation_local(&pe, &settings, path, &mut results) {
            Ok(()) => return Ok(Verdict::Pass),
            Err(CertvalError::PathValidation(
                PathValidationStatus::RevocationStatusNotDetermined,
            )) => undetermined += 1,
            Err(e) => last_err = Some(e),
        }
    }

    // An undetermined revocation status IS a verdict, and it is Fail.
    // RFC 5280 §6.3 makes a certificate whose status cannot be determined
    // one that has not been shown to be unrevoked, and a validator that
    // was asked to check revocation does not get to pass it.
    //
    // This was an abstention until PKIX-ypit.3, on the argument that
    // reporting it as Fail "manufactured 23 disagreements, all of which
    // PKITS calls valid and pkix-path passes". That was right about some
    // of them and wrong about more. Measured over PKITS, the abstentions
    // split 18/29:
    //
    //   29  PKITS calls the chain INVALID, pkix-path rejects it (all 29),
    //       and undetermined is the correct reason -- 4.4.1 Missing CRL,
    //       4.4.4 Bad CRL Signature, 4.4.5 Bad CRL Issuer Name, 4.4.6
    //       Wrong CRL, 4.4.8/9/10 Unknown CRL Extension, 4.7.4/5 keyUsage
    //       cRLSign False, the onlySomeReasons and onlyContains* scope
    //       cases, 4.15.1 deltaCRLIndicator No Base. Abstaining threw
    //       away twenty-nine three-way agreements.
    //
    //   18  PKITS calls the chain VALID and pkix-path passes it, and
    //       ground-truth agreement holds for pkix-path on all eighteen.
    //       They now appear as LooserThanWild divergences. The shared
    //       shape is NOT "indirect CRL" -- only nine are in §4.14 -- it
    //       is that the CRL's SIGNER IS NOT THE CERTIFICATE'S ISSUER:
    //
    //         a dedicated CRL-signing sibling   4.4.19, 4.5.6
    //         a self-issued rollover sibling    4.5.1, 4.5.4, and the
    //                                           five Valid Self-Issued
    //                                           policy and name-constraint
    //                                           vectors 4.9.6, 4.11.7,
    //                                           4.12.7, 4.12.9, 4.13.19
    //         an explicit cRLIssuer or IDP      4.14.24, .25, .28, .29,
    //                                           .30, .33
    //
    //       plus two reason-partitioned cases needing several CRLs
    //       combined (4.14.18, .19) and one distribution-point case
    //       (4.14.4).
    //
    //       AND THEY ARE NOT THIS ADAPTER'S FAULT. aux_certs_der already
    //       puts those signers in the CertSource, which an earlier round
    //       of PKIX-ypit.3 established changes nothing, and reading
    //       certval 0.2.0-rc.4 says why: CrlSourceFolders indexes a CRL
    //       under keys taken from the CRL and looks it up under keys
    //       taken from the CERTIFICATE.
    //
    //         dp_map      DER of the CRL's IssuingDistributionPoint
    //                     distributionPoint, looked up by the DER of the
    //                     certificate's CRLDistributionPoints entry
    //         skid_map    the CRL's AKID keyIdentifier -- the CRL
    //                     SIGNER's key id -- looked up by the
    //                     certificate's AKID keyIdentifier, which is the
    //                     certificate ISSUER's key id
    //         issuer_map  the CRL's issuer name, looked up by the
    //                     certificate's issuer name
    //
    //       skid_map and issuer_map are populated only when the CRL has
    //       no IDP. So when the CRL's signer is not the certificate's
    //       issuer, all three keys name a different entity and none can
    //       match. certval's own RevocationStatusCache::get_status says
    //       it outright: "A CRL verified by a different key than the one
    //       that issued the certificate can therefore never answer for
    //       it, no matter how its names line up."
    //
    //       So these eighteen are a limit of CrlSourceFolders, not of
    //       this adapter and not of certval's path validation. Supplying
    //       them would need a different CrlSource.
    //
    // Those 18 are OUR limitation and not certval's, which is why the
    // reason string says so: a divergence that can be explained is worth
    // more than an abstention nobody can see, and the previous rule hid
    // the 29 agreements and our own 18 failures in the same bucket.
    //
    // Only when nothing else decided it: a path that failed validation
    // outright is a real Fail with a better reason, and outranks an
    // undetermined sibling.
    if undetermined > 0 && last_err.is_none() {
        return Ok(Verdict::Fail {
            reason: format!(
                "certval: revocation status not determined on all {undetermined} \
                 candidate path(s) -- RFC 5280 §6.3 leaves the certificate \
                 unvalidated. Where the corpus calls the chain valid, the cause \
                 is CrlSourceFolders: it indexes a CRL under the CRL's own \
                 IDP, AKID and issuer name but looks it up under the \
                 certificate's, so a CRL whose signer is not the certificate's \
                 issuer is unreachable by any of the three keys."
            ),
        });
    }
    Ok(Verdict::Fail {
        reason: match last_err {
            Some(e) => format!("certval: no candidate path validated: {e:?}"),
            None => "certval: no candidate path validated".to_string(),
        },
    })
}

/// Every supplied CRL is a candidate for every certificate.
///
/// # Why this exists
///
/// `CrlSourceFolders` cannot find a CRL whose signer is not the
/// certificate's issuer, and the reason is structural rather than a
/// defect: it indexes a CRL under keys taken from the CRL -- the DER of
/// its `IssuingDistributionPoint` distribution point, its
/// `AuthorityKeyIdentifier` (which identifies the key that **signed the
/// CRL**), and its issuer name -- and then looks a CRL up under the
/// matching keys taken from the **certificate**: its
/// `CRLDistributionPoints` entry, its own AKID (which identifies the
/// **certificate issuer's** key), and its issuer name. The AKID and
/// issuer-name maps are populated only when the CRL carries no IDP.
///
/// So for a CRL signed by a dedicated CRL-signing sibling, by a
/// self-issued rollover certificate, or by an explicit `cRLIssuer`, all
/// three keys name a different entity and none can match. certval states
/// the consequence itself, in `RevocationStatusCache::get_status`: "A CRL
/// verified by a different key than the one that issued the certificate
/// can therefore never answer for it, no matter how its names line up."
///
/// Eighteen PKITS vectors are exactly that shape (PKIX-7dux).
///
/// # Why returning everything is safe, and not laziness
///
/// A candidate list is not a decision. certval's CRL processing applies
/// RFC 5280 §6.3.3 to each candidate: it verifies the CRL's signature
/// against a certificate authorised to sign CRLs for that issuer, checks
/// the `IssuingDistributionPoint` scope, and checks issuer agreement. A
/// CRL that does not belong to the certificate fails those checks and is
/// ignored, so offering extra candidates cannot manufacture a revocation
/// -- it can only let the right CRL be considered at all.
///
/// The strictness stays in certval, which is the point. The corpus hands
/// the harness exactly the CRLs a testcase intends; narrowing that set by
/// key would be the harness deciding something the engine under test is
/// there to decide.
///
/// # What it cannot reach
///
/// Delta CRLs. `add_crl_info` returns early for them -- "delta CRLs are
/// not supported (no base+delta merge)" -- and that is in certval's own
/// path rather than in the source, so no `CrlSource` can supply one.
/// Reason-partitioned CRLs needing several combined to cover all reasons
/// are a processing question too, not a lookup one.
#[derive(Debug, Default)]
struct AllCrlsSource {
    crls: Vec<Vec<u8>>,
}

impl certval::CrlSource for AllCrlsSource {
    fn get_all_crls(&self) -> certval::Result<Vec<Vec<u8>>> {
        Ok(self.crls.clone())
    }

    /// Every CRL, for any certificate. See the type's documentation: the
    /// filtering this does not do is filtering certval does properly.
    fn get_crls(&self, _cert: &certval::PDVCertificate) -> certval::Result<Vec<Vec<u8>>> {
        Ok(self.crls.clone())
    }

    /// Nothing is added at runtime. The harness is offline -- the
    /// `remote` feature is off precisely so a differential run cannot
    /// reach the network -- so the only CRLs that exist are the ones the
    /// testcase supplied at construction.
    fn add_crl(
        &self,
        _crl_buf: &[u8],
        _crl: &x509_cert::crl::CertificateList<x509_cert::certificate::Raw>,
        _uri: &str,
    ) -> certval::Result<()> {
        Ok(())
    }
}

/// Give `certval` the testcase's CRLs, or turn revocation off.
///
/// Infallible, and it used to be neither. With `CrlSourceFolders` this
/// wrote the CRLs to a `TempDir` the caller had to keep alive, converted
/// the path to UTF-8, and called `index_crls` -- three ways to fail, plus
/// a guard refusing a partial index. `AllCrlsSource` holds the bytes,
/// so there is no directory to lose, no path to encode and no index to
/// narrow.
fn wire_revocation(
    pe: &mut PkiEnvironment,
    settings: &mut CertificationPathSettings,
    chain: &Chain,
) {
    if chain.crls.is_empty() {
        // Explicitly off -- `PS_CHECK_REVOCATION_STATUS` defaults to
        // true, and asking for a revocation decision with nothing to
        // make it from leaves the verdict up to how `certval` resolves
        // "undetermined". An oracle's answer should not turn on that.
        settings.set_check_revocation_status(false);
        return;
    }
    pe.add_crl_source(Box::new(AllCrlsSource {
        crls: chain.crls.clone(),
    }));
    settings.set_check_revocation_status(true);
}

/// Carry the testcase's RFC 5280 §6.1.1 inputs into `certval`'s settings.
///
/// This is the whole reason the oracle exists, so it is deliberately
/// not conditional: when a testcase states the defaults, setting them
/// explicitly is identical to leaving them alone, and a single path
/// through the code is one fewer place for the two to drift.
fn apply_policy_inputs(settings: &mut CertificationPathSettings, chain: &Chain) {
    let inputs = &chain.initial_policy_inputs;
    if !inputs.policy_set.is_empty() {
        let oids: ObjectIdentifierSet = inputs.policy_set.iter().copied().collect();
        settings.set_initial_policy_set_from_oid_set(oids);
    }
    settings.set_initial_explicit_policy_indicator(inputs.explicit_policy);
    settings.set_initial_policy_mapping_inhibit_indicator(inputs.policy_mapping_inhibit);
    settings.set_initial_inhibit_any_policy_indicator(inputs.any_policy_inhibit);
}
