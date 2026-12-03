//! The Windows `CryptoAPI` chain engine as a differential oracle
//! (PKIX-nmya).
//!
//! `CertGetCertificateChain` is a peer implementation of what
//! `pkix-path` does: path building, signature verification, validity,
//! name constraints, basic constraints, certificate policies, EKU and
//! revocation, plus Microsoft's own layers on top. It is plausibly the
//! most-deployed path validator in existence.
//!
//! # Why a sixth oracle
//!
//! The five already here cluster tighter than the count suggests.
//! OpenSSL is C and its own lineage, pyca is the Python ecosystem, and
//! `webpki` and `certval` are both Rust and RustCrypto-adjacent. CAPI2
//! was written by Microsoft from the specification and shares code with
//! none of them. Independent lineage is the point of a differential
//! harness, and the evidence is from 2026-12-03: both defects found that
//! day came from OpenSSL disagreeing, the one oracle with no shared
//! ancestry with this workspace.
//!
//! # The inversion that makes it possible
//!
//! `PKIX-29w8` records that Windows exposes the *verdict* rather than
//! the *inputs*, which is what limits `pkix-truststore-system`: there is
//! no way to ask it for the effective anchor set. An oracle wants the
//! opposite. It does not want the anchor set — the testcase supplies
//! that — it wants pass or fail and a reason. The same API shape that
//! frustrates one role suits the other exactly.
//!
//! # Where the unsafe is
//!
//! Not here. [`pkix_capi_sys`] owns every `crypt32` call, so this crate
//! keeps `#![forbid(unsafe_code)]` along with the other 34. See that
//! crate's manifest for why it is a crate rather than a module.

use std::io;

use pkix_capi_sys::{
    ChainOutcome, describe_revocation_error, probe_revocation, probe_revocation_as_chain,
    verify_chain,
};

/// Set to `1` to print a line per chain naming the CRL counts and the
/// verdict. Off by default: 248 lines is what an experiment wants and
/// not what an oracle should emit for every run. The capi-oracle CI job
/// sets it.
const TRACE_VAR: &str = "PKIX_CAPI_TRACE";

use crate::{Chain, Verdict};

/// Run `chain` through the `CryptoAPI` chain engine.
///
/// # Errors
///
/// When the oracle could not be asked at all: a certificate `crypt32`
/// will not decode, a store or engine that will not open, or the chain
/// call failing outright. None of those is a verdict, and reporting one
/// as a failure would put a harness problem in the disagreement column.
pub fn verify(chain: &Chain) -> io::Result<Verdict> {
    let (leaf, rest) = chain
        .certs_der
        .split_first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "chain has no certificates"))?;

    // `Chain` is leaf-first and, while `root_in_chain` holds, its last
    // entry is the anchor. Everything between is an intermediate.
    let (anchors, mut additional) = match rest.split_last() {
        Some((anchor, mids)) if chain.root_in_chain => (vec![anchor.clone()], mids.to_vec()),
        // No anchor in the chain means nothing to trust, so the engine
        // can only report a partial chain. Asked anyway, so the
        // disagreement is visible rather than hidden behind an
        // abstention this oracle did not declare.
        _ => (Vec::new(), rest.to_vec()),
    };

    // `aux_certs_der` carries bundle members that are not links in the
    // chain -- a cross-signed alternative, a CA's dedicated CRL signer.
    // They go in the additional store so the engine may use them for
    // path building, which is why the loaders keep them.
    additional.extend(chain.aux_certs_der.iter().cloned());

    // The corpus's own CRLs, so revocation is checked from the testcase
    // and never from the network. Empty disables the revocation flags
    // rather than leaving every status undetermined -- see verify_chain.
    let report = verify_chain(
        leaf,
        &additional,
        &anchors,
        &chain.crls,
        chain.validation_time_unix,
    )?;

    // The CRL counts answer one question and are not folded into the
    // verdict reason, which would fragment the cause grouping in the
    // summary -- every chain would carry a different count and no two
    // rows would share a reason string. PKIX-yv70.
    if std::env::var(TRACE_VAR).as_deref() == Ok("1") {
        let verdict = match &report.outcome {
            ChainOutcome::Trusted => "pass".to_owned(),
            ChainOutcome::Rejected(reason) => format!("fail {reason}"),
        };
        eprintln!(
            "capi-trace: crls {}/{} anchors {} extra {} :: {} :: {verdict}",
            report.crls_accepted,
            report.crls_supplied,
            anchors.len(),
            additional.len(),
            chain.label,
        );

        // The engine reports CERT_TRUST_* bits for the chain as a whole,
        // which cannot distinguish "never searched the store it was
        // given" from "searched and could not match a CRL". Those are
        // different faults with different owners, so ask the two
        // questions directly, per certificate, bypassing the engine.
        // PKIX-yv70.
        //
        // chain.certs_der is leaf-first and its last element is the
        // anchor, which is what probe_revocation wants: each
        // certificate is probed against the next as its issuer.
        match probe_revocation(&chain.certs_der, &chain.crls, chain.validation_time_unix) {
            Ok(probes) => {
                for probe in probes {
                    eprintln!(
                        "capi-probe:   [{}] for_cert={} by_issuer={} verify={:#010x} {} reason={} stores={:#010x} {} fresh={:?} :: {}",
                        probe.index,
                        probe.crl_found_for_cert,
                        probe.crl_found_by_issuer,
                        probe.verify_error,
                        describe_revocation_error(probe.verify_error),
                        probe.verify_reason,
                        probe.verify_error_with_stores,
                        describe_revocation_error(probe.verify_error_with_stores),
                        probe.freshness_time,
                        chain.label,
                    );
                }
            }
            // A probe that cannot run is diagnostic output failing, not
            // a verdict: say so and leave the verdict alone.
            Err(e) => eprintln!("capi-probe:   UNAVAILABLE ({e}) :: {}", chain.label),
        }

        // And the same question asked the way the engine plausibly asks
        // it: the whole chain in one call, with the path offered as
        // issuer stores. A CRYPT_E_NO_REVOCATION_CHECK above that comes
        // back determinate here was never CryptoAPI's answer about the
        // corpus.
        match probe_revocation_as_chain(&chain.certs_der, &chain.crls, chain.validation_time_unix) {
            Ok(Some(probe)) => eprintln!(
                "capi-chain:   error={:#010x} {} reason={} stopped_at={} :: {}",
                probe.error,
                describe_revocation_error(probe.error),
                probe.reason,
                probe.stopped_at,
                chain.label,
            ),
            // Too short to ask about; the per-certificate lines above
            // already say everything there is to say.
            Ok(None) => {}
            Err(e) => eprintln!("capi-chain:   UNAVAILABLE ({e}) :: {}", chain.label),
        }
    }

    Ok(match report.outcome {
        ChainOutcome::Trusted => Verdict::Pass,
        ChainOutcome::Rejected(reason) => Verdict::Fail { reason },
    })
}
