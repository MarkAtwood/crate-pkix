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
            // "I could not find out" is not a verdict. Reporting it as
            // Fail would manufacture a disagreement with every oracle
            // that did find out, and on PKITS it manufactured 23 of
            // them -- every cRLIssuer and IDP-with-indirectCRL vector,
            // all of which PKITS calls valid and pkix-path passes. So
            // the chain leaves the comparison instead, counted and
            // named in the harness-error list rather than scored.
            Err(CertvalError::PathValidation(
                PathValidationStatus::RevocationStatusNotDetermined,
            )) => {
                return Err(io::Error::other(
                    "certval: revocation status not determined (indirect CRL \
                     or a CRL issuer this oracle could not match)",
                ));
            }
            Err(e) => last_err = Some(e),
        }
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
    if indexed == 0 {
        return Err(io::Error::other(format!(
            "certval: none of the {} CRL(s) supplied could be indexed",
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
