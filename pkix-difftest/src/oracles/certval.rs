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
//! `certval`'s only concrete CRL source reads a *directory*, so each
//! chain's CRLs are written to a `tempfile::TempDir` and that directory
//! handed to the environment -- the same shape the `openssl` oracle
//! already uses for its certificates, with the same RAII cleanup.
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
    CertificationPathResults, CertificationPathSettings, CrlSourceFolders,
    DefaultSignatureVerificationCache, Error as CertvalError, ObjectIdentifierSet,
    PathValidationStatus, PkiEnvironment, TaSource, TimeOfInterest, check_revocation_local,
    parse_cert,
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

    // Held for the whole call: dropping it removes the directory
    // `CrlSourceFolders` reads.
    let _crl_dir = wire_revocation(&mut pe, &mut settings, chain, time_of_interest)?;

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

/// Give `certval` the testcase's CRLs, or turn revocation off.
///
/// Returns the temporary directory holding the CRLs, which the caller
/// must keep alive: `CrlSourceFolders` reads that directory on demand,
/// so dropping it mid-validation removes the CRLs from under it.
///
/// # Errors
///
/// Returns an error when the CRLs cannot be written, or when none of
/// them could be indexed -- see the comment on the zero case.
fn wire_revocation(
    pe: &mut PkiEnvironment,
    settings: &mut CertificationPathSettings,
    chain: &Chain,
    time_of_interest: TimeOfInterest,
) -> io::Result<Option<tempfile::TempDir>> {
    if chain.crls.is_empty() {
        // Explicitly off -- `PS_CHECK_REVOCATION_STATUS` defaults to
        // true, and asking for a revocation decision with nothing to
        // make it from leaves the verdict up to how `certval` resolves
        // "undetermined". An oracle's answer should not turn on that.
        settings.set_check_revocation_status(false);
        return Ok(None);
    }
    let dir = tempfile::TempDir::new()?;
    for (i, crl) in chain.crls.iter().enumerate() {
        // The extension matters: `index_crls` skips every file whose
        // extension is not `crl`.
        std::fs::write(dir.path().join(format!("crl{i}.crl")), crl)?;
    }
    let path = dir
        .path()
        .to_str()
        .ok_or_else(|| io::Error::other("certval: CRL temp path is not UTF-8"))?;
    let crl_source = CrlSourceFolders::new(path);
    // The count is checked, not discarded. `index_crls` walks the
    // directory and skips quietly whatever it cannot use, so a return
    // of zero means this oracle is about to validate with nothing to
    // check revocation against -- and would report a clean Pass on a
    // revoked certificate. That is the one answer an oracle must never
    // give, so it is a harness error rather than a verdict.
    let indexed = crl_source
        .index_crls(time_of_interest)
        .map_err(|e| io::Error::other(format!("certval: CRLs unusable: {e:?}")))?;
    // EVERY supplied CRL must index, not merely one of them. The guard
    // used to be `indexed == 0` and the hazard it names applies just as
    // well to a partial index: the CRL that was dropped may be the one
    // carrying the revocation, so the oracle would validate against an
    // incomplete set and could report a clean Pass on a revoked
    // certificate. Nine PKITS vectors index partially --
    //
    //   1 of 2  4.4.11 Invalid Old CRL nextUpdate Test11
    //   1 of 2  4.4.12 Invalid pre2000 CRL nextUpdate Test12
    //   1 of 2  4.14.5 / .6 / .7 / .8 / .9  distributionPoint
    //   1 of 2  4.14.14 Invalid onlyContainsAttributeCerts Test14
    //   2 of 3  4.15.10 Invalid delta-CRL Test10
    //
    // -- and all nine were already abstaining with
    // RevocationStatusNotDetermined, so this changes no verdict today.
    // It changes what happens the next time a corpus supplies a CRL set
    // this interface silently narrows.
    //
    // `index_crls` skips a CRL that does not cover the time of interest,
    // which certval's own comment states, and 4.4.11 and 4.4.12 are
    // where that bites by design: both vectors ship a CRL whose
    // nextUpdate has passed, because noticing that is the thing under
    // test. The folder indexer drops it before validation can see it, so
    // the question PKITS asks cannot be put to certval through
    // CrlSourceFolders at all. That is a property of the interface, not
    // a defect in either implementation.
    if indexed != chain.crls.len() {
        return Err(io::Error::other(format!(
            "certval: only {indexed} of {} CRL(s) supplied could be indexed; \
             validating against a narrowed CRL set could report a clean pass \
             on a revoked certificate",
            chain.crls.len()
        )));
    }
    pe.add_crl_source(Box::new(crl_source));
    settings.set_check_revocation_status(true);
    Ok(Some(dir))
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
