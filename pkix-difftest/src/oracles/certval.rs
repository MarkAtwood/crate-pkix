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
//! **Revocation.** The other four oracles all consume `chain.crls`.
//! `certval`'s only concrete CRL source is `CrlSourceFolders`, which
//! reads a directory, so wiring it means materialising each testcase's
//! CRLs on disk. Until that happens this oracle abstains on any chain
//! that ships a CRL rather than validating it with revocation checking
//! silently switched off -- which would pass a revoked chain and read
//! as a disagreement with the four oracles that got it right. See
//! `OracleName::honours_revocation`.
//!
//! **Peer identity** and **required EKU**, for the same reason the
//! predicates exist: `certval`'s `validate_path` applies name
//! constraints, which is not the same question as "does this leaf
//! match the name the testcase asked for", and its
//! `set_extended_key_usage` has not been checked here against what
//! `required_leaf_ekus` means. Claiming either without verifying it is
//! how an oracle acquires a false column.
//!
//! # Three things that cost a night, recorded so they cost nobody else one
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

use std::io;

use certval::{
    CertFile, CertSource, CertVector, CertificateSource, CertificationPath,
    CertificationPathResults, CertificationPathSettings, DefaultSignatureVerificationCache,
    ObjectIdentifierSet, PkiEnvironment, TaSource, TimeOfInterest, parse_cert,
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
        match pe.validate_path(&pe, &settings, path, &mut results) {
            Ok(()) => return Ok(Verdict::Pass),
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
