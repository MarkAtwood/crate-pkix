//! The I/O-free core of AIA-augmented chain reassembly.
//!
//! [`Verifier::build_with_aia`](crate::Verifier) is a loop around one network
//! call. Everything else it does — pooling certificates, deduplicating URIs,
//! counting fetches against the caps, checking the deadline, finding which
//! certificates still lack an issuer, parsing responses, filtering to CA
//! certificates — is pure bookkeeping.
//!
//! That bookkeeping lives here, once, driven by a caller that supplies the
//! fetches. A synchronous caller calls `batch_fetch`; an asynchronous one
//! awaits it. Neither owns a copy of the policy.
//!
//! # I/O-free includes the clock
//!
//! Nothing here reads a clock. [`ChainBuildState::new`] is deterministic
//! and [`ChainBuilder::next_step`] takes the elapsed time as an
//! argument, so the caller that owns the I/O also owns the only clock
//! read — [`ChainBuilder::build_with`] does it with `Instant::elapsed`,
//! and a caller driving simulated time passes whatever it likes.
//!
//! It did not start that way. `ChainBuildState::new` called
//! `Instant::now()` and the deadline check read `started.elapsed()`,
//! which made this module's central type impossible to construct
//! deterministically and tied it to `std` — in a module whose name and
//! documentation both claim the opposite. PKIX-6h03.
//!
//! # Why this is not a duplicated orchestration layer
//!
//! The obvious way to add an async verify path is a parallel `AsyncVerifier`
//! with async copies of `verify_one`, `build_with_aia`, `try_build` and
//! `run_revocation_checks` — the shape `pkix-revocation-http` used for its own
//! async family. The problem specific to this crate is that
//! `build_with_aia` is where the AIA bounds from `PKIX-zkjb.7` live: the
//! per-certificate URI cap, the total fetch cap and the deadline. Two copies
//! of a *bound* drifting is a security regression, not a maintenance
//! annoyance — one path would silently accept more fetches than the other.
//!
//! Extracting the bounds instead of copying them makes that drift
//! structurally impossible. What remains duplicated between the sync and
//! async paths is the loop that calls the fetcher, which holds no policy.

use std::collections::HashSet;
use std::time::Instant;

use pkix_aia::Error as AiaError;
use pkix_path::{DecodeCertificate, PathCertificate};
use pkix_path::{SignatureVerifier, TrustAnchor, ValidationPolicy};
use pkix_path_builder::CertPool;
use x509_cert::Certificate;

use crate::{AiaConfig, Error, aia_extract, aia_response, orphans_on_paths};
use pkix_path::ValidatedPath;

/// What the path builder could make of the certificate pool as it stands.
///
/// Crate-private: the three cases exist to decide whether another AIA
/// fetch could help, which is the reassembly loop's business and not a
/// caller's.
enum PoolVerdict<C> {
    /// A chain that validates against the anchors and policy, with the
    /// [`ValidatedPath`] that validation produced.
    ///
    /// The path travels with the chain so nothing downstream has to
    /// recompute it. `ChainBuilder` validates against `self.policy`,
    /// which is the same policy `Verifier::verify_one` holds, so a
    /// second `validate_path` on the way out would be the identical
    /// call with the identical inputs -- see PKIX-q9hv.9.
    Validated(Vec<C>, ValidatedPath),
    /// Topologically complete candidates exist and none validates. The
    /// pool holds a certificate whose subject DN matches the issuer a
    /// child names but whose key did not sign it, so a fetch may still
    /// supply the one that did.
    ///
    /// Carries the path builder's own failure. It used to carry nothing:
    /// `NoValidPath`'s payload was dropped with `{ .. }` and the code
    /// recovered a diagnostic by rebuilding the chain with topology-only
    /// `build_path` and letting the caller re-validate it. That was a
    /// workaround for `last_error` being a rendered `String`, and it
    /// could report a different chain's failure, because
    /// `build_first_valid_path` prunes candidates by signature and
    /// `build_path` does not.
    OnlyUnvalidated(pkix_path_builder::Error),
    /// No candidate chain at all — an issuer is missing outright.
    Nothing,
}

/// What the reassembly loop should do next.
#[derive(Debug)]
pub enum BuildStep<C = Certificate> {
    /// A complete chain was built; stop. Carries the [`ValidatedPath`]
    /// the builder produced while checking it.
    ///
    /// The path comes with the chain because the builder already has it:
    /// a candidate only becomes `Built` by passing
    /// [`pkix_path::validate_path`], and handing back the chain alone
    /// left every caller to run that call again. Doing so is not just
    /// wasted work -- the signature verifier is caller-supplied and may
    /// be stateful, so a second pass can disagree with the first.
    Built(Vec<C>, ValidatedPath),
    /// Fetch these URIs, then call [`ChainBuilder::absorb`] with the results.
    Fetch(Vec<String>),
    /// Reassembly cannot continue.
    Failed(Error),
}

/// Mutable progress of one reassembly.
pub struct ChainBuildState<C = Certificate> {
    pool: CertPool<C>,
    /// Every URI visited, so each is fetched at most once across the whole
    /// reassembly rather than once per iteration.
    tried_uris: HashSet<String>,
    /// Remaining budget against [`AiaConfig::max_total_fetches`].
    fetches_left: usize,
    /// The most recent AIA failure, surfaced if reassembly ultimately fails.
    /// A fetch that failed is more informative to report than "no path
    /// found", which is what the path builder would otherwise say.
    /// The most recent fetch failure, which is the one a caller will see.
    ///
    /// Last wins, and earlier failures are discarded rather than
    /// collected. With five URIs where the first fails to resolve and the
    /// fifth answers 404, the caller is told about the 404 and never
    /// learns that a name did not resolve.
    ///
    /// "Last" means the last failing entry of the last batch absorbed,
    /// which follows the order the certificates listed their URIs. From
    /// outside this crate that order is arbitrary, so the surviving error
    /// is not the most severe or the most diagnostic one -- only the
    /// latest.
    ///
    /// It stays a single `Option` because [`Error::Aia`] carries exactly
    /// one [`AiaError`]. Reporting every failure means changing that
    /// public shape, which is a breaking change and a deliberate
    /// decision rather than a detail to settle here.
    last_aia_error: Option<AiaError>,
    iteration: usize,
}

impl<C: Clone> ChainBuildState<C> {
    /// Seeds the state with the caller-supplied chain.
    ///
    /// Deterministic: the same chain and config give the same state, and
    /// nothing here reads a clock. The elapsed time the deadline is
    /// measured against is an argument to
    /// [`ChainBuilder::next_step`], supplied by whoever owns the I/O.
    pub fn new(supplied_chain: &[C], config: &AiaConfig) -> Self {
        Self {
            pool: supplied_chain.iter().cloned().collect(),
            tried_uris: HashSet::new(),
            fetches_left: config.max_total_fetches,
            last_aia_error: None,
            iteration: 0,
        }
    }
}

/// The I/O-free half of reassembly.
///
/// Borrows what the bookkeeping needs and nothing else: notably not the
/// fetcher and not the revocation checker, which is what lets one copy serve
/// both the sync and async paths.
pub struct ChainBuilder<'a, V: SignatureVerifier> {
    /// Trust anchors the reassembled chain must reach.
    pub anchors: &'a [TrustAnchor],
    /// Signature verification backend, used while building to reject links
    /// that do not actually verify.
    pub sig_verifier: &'a V,
    /// Validation policy the path builder applies to candidate paths.
    pub policy: &'a ValidationPolicy,
    /// The bounds on fetching: per-certificate URI cap, total fetch cap,
    /// per-response certificate cap, depth and deadline.
    pub config: &'a AiaConfig,
}

impl<V: SignatureVerifier> ChainBuilder<'_, V> {
    /// Advances the reassembly to its next decision point.
    ///
    /// Returns [`BuildStep::Fetch`] when the caller must perform I/O; the caller
    /// then hands the results to [`absorb`](Self::absorb) and calls this
    /// again.
    /// `elapsed` is how long reassembly has been running, which the
    /// caller measures however it likes. It is compared against
    /// [`AiaConfig::deadline`] and used for nothing else, so a caller
    /// with no deadline configured may pass
    /// [`Duration::ZERO`][core::time::Duration::ZERO].
    pub fn next_step<C: PathCertificate + Clone>(
        &self,
        state: &mut ChainBuildState<C>,
        leaf: &C,
        elapsed: core::time::Duration,
    ) -> BuildStep<C> {
        // Past the depth cap: give the path builder one last attempt with the
        // fully-augmented pool before declaring depth exceeded. The final
        // iteration fetched certificates that the loop would otherwise never
        // try.
        if state.iteration >= self.config.max_depth {
            return match self.try_build(leaf, &state.pool) {
                Ok(PoolVerdict::Validated(built, validated)) => BuildStep::Built(built, validated),
                // At the cap, a pool that only fails validation still
                // tells the caller more than "we ran out of fetches", so
                // report why the certificates were rejected.
                Ok(PoolVerdict::OnlyUnvalidated(e)) => BuildStep::Failed(Error::PathBuild(e)),
                Ok(PoolVerdict::Nothing) | Err(_) => BuildStep::Failed(Error::AiaDepthExceeded),
            };
        }

        // `OnlyUnvalidated` falls through to the fetch below rather than
        // ending the loop. The pool holds something whose subject DN
        // matches the issuer the child names, and whose key did not sign
        // it: a stale intermediate from the wrong CA generation, say, or
        // one half of a cross-signed pair. An AIA fetch can supply the
        // certificate that does sign it, which is exactly the recovery
        // `is_aia_recoverable` admits `SignatureInvalid` for. Returning
        // here instead meant that recovery never ran.
        let verdict = match self.try_build(leaf, &state.pool) {
            Ok(PoolVerdict::Validated(built, validated)) => {
                return BuildStep::Built(built, validated);
            }
            Ok(unresolved) => unresolved,
            Err(e) => return BuildStep::Failed(e),
        };

        // Collect caIssuers URIs from certificates on candidate paths whose
        // issuer is still missing.
        let mut new_uris: Vec<String> = Vec::new();
        let mut over_limit = false;
        // A caIssuers URI this crate declined for its scheme, kept so the
        // failure can name it instead of reporting a bare "no path found".
        let mut excluded_uri: Option<String> = None;
        for cert in orphans_on_paths(leaf, &state.pool, self.anchors, self.sig_verifier) {
            if excluded_uri.is_none() {
                excluded_uri = aia_extract::ca_issuers_unsupported_uris(cert).next();
            }
            // `max_uris_per_cert` caps URIs FOLLOWED, which is what its
            // rustdoc promises, so it is counted here rather than imposed
            // as `.take()` on the iterator. Under `.take()` a URI skipped
            // for being a duplicate still consumed a slot: a certificate
            // listing `http://a`, `HTTP://A` and `http://b` with a cap of
            // two followed only `http://a`, because the second spelling
            // used the second slot and `http://b` was never examined.
            let mut followed = 0usize;
            for uri in aia_extract::ca_issuers_http_uris(cert) {
                if followed == self.config.max_uris_per_cert {
                    break;
                }
                // Keyed on the RFC 3986 §6.2.2.1 form, not the raw string:
                // `is_http_scheme` accepts `HTTP://` as readily as
                // `http://`, so two spellings of one URI used to arrive
                // here as two entries and spend two of `max_total_fetches`
                // on the same file.
                let key = aia_extract::uri_dedup_key(&uri);
                if state.tried_uris.contains(&key) {
                    continue;
                }
                if new_uris.len() == state.fetches_left {
                    over_limit = true;
                    break;
                }
                state.tried_uris.insert(key);
                // The fetcher gets what the certificate published, never
                // the folded key.
                new_uris.push(uri);
                followed += 1;
            }
        }

        if new_uris.is_empty() {
            if over_limit {
                return BuildStep::Failed(Error::AiaFetchLimitExceeded {
                    limit: self.config.max_total_fetches,
                });
            }
            // Nothing left to fetch. If the pool does hold a complete
            // candidate and it merely fails to validate, hand it over so
            // the caller sees the real defect instead of "no path found".
            if let PoolVerdict::OnlyUnvalidated(e) = verdict {
                return BuildStep::Failed(Error::PathBuild(e));
            }
            // The path builder found nothing and there are no URIs left to
            // try. A previous fetch failure is the more informative signal;
            // otherwise the honest answer is that no path can be completed.
            // Prefer a real failure over the diagnostic: a fetch that was
            // attempted and failed says more than a URI that was never
            // tried. Only when nothing was attempted does an excluded URI
            // become the most informative thing known — and it beats
            // `NoPathFound`, which would leave a caller whose fetcher
            // handles the scheme with no indication that a URI existed at
            // all, let alone that this crate dropped it.
            if state.last_aia_error.is_none()
                && let Some(uri) = excluded_uri
            {
                return BuildStep::Failed(Error::Aia(AiaError::UriUnsupported(uri)));
            }
            return BuildStep::Failed(state.last_aia_error.clone().map_or(
                Error::PathBuild(pkix_path_builder::Error::NoPathFound),
                Error::Aia,
            ));
        }

        if self.config.deadline.is_some_and(|d| elapsed >= d) {
            return BuildStep::Failed(Error::AiaDeadlineExceeded);
        }

        state.fetches_left -= new_uris.len();
        state.iteration += 1;
        BuildStep::Fetch(new_uris)
    }

    /// Folds fetch results into the pool.
    ///
    /// `results` is what the fetcher returned for the URIs
    /// [`next_step`](Self::next_step) handed over; `requested` is how many
    /// there were.
    ///
    /// Returns `Some(error)` when the reassembly must stop: nothing usable
    /// arrived, so another iteration would repeat itself.
    ///
    /// # If the fetcher returns the wrong number of results
    ///
    /// [`AiaFetcher::batch_fetch`](pkix_aia::AiaFetcher::batch_fetch)
    /// promises one result per URI, index-aligned, but it is an overridable
    /// trait method and nothing can make a consumer's implementation keep
    /// that promise.
    ///
    /// Either direction is a bug worth knowing about, so any mismatch trips
    /// a `debug_assert`. Too few results is the lossy case: the unanswered
    /// URIs are already in the tried set, so they are never requested again
    /// and the chain can fail to build where a correct fetcher would have
    /// completed it. Too many matters because the promise is *index*
    /// alignment — a fetcher returning the wrong count has lost track of
    /// which result belongs to which URI, and the entries that are absorbed
    /// may be answers to URIs other than the ones they are taken for.
    ///
    /// Release builds continue regardless: extra entries are ignored, so an
    /// implementation cannot inflate the work this does, and missing ones
    /// count as URIs that produced nothing, with the reassembly stopping on
    /// an error rather than looping if nothing usable arrived.
    ///
    /// It is deliberately not a hard assertion. The condition is a bug in
    /// the consumer's own fetcher, and turning it into a panic would take
    /// down path validation in production for a fault that degrades
    /// gracefully; a reachable panic inside certificate verification is a
    /// denial-of-service vector in its own right.
    pub fn absorb<C: PathCertificate + DecodeCertificate>(
        &self,
        state: &mut ChainBuildState<C>,
        results: Vec<Result<Vec<u8>, AiaError>>,
        requested: usize,
    ) -> Option<Error> {
        debug_assert_eq!(
            results.len(),
            requested,
            "AiaFetcher::batch_fetch must return exactly one result per URI, \
             index-aligned; returning {} for {requested} URIs drops or \
             invents results",
            results.len(),
        );
        let mut added_any = false;
        for result in results.into_iter().take(requested) {
            let parsed = result.and_then(|bytes| {
                aia_response::parse_ca_issuers_response::<C>(
                    &bytes,
                    self.config.max_certs_per_response,
                    self.config.max_response_bytes,
                )
            });
            match parsed {
                Ok(certs) => {
                    for cert in certs {
                        // Only CA certificates can be issuers, and one
                        // already pooled adds nothing but search work.
                        //
                        // Compared as certificates rather than as pool
                        // elements: two elements holding the same
                        // certificate are the same candidate whatever
                        // container they came in, and `PathCertificate`
                        // deliberately says nothing about equality.
                        let is_ca = pkix_path::cert_is_ca(cert.certificate()).unwrap_or(false);
                        let known = state
                            .pool
                            .iter()
                            .any(|c| c.certificate() == cert.certificate());
                        if is_ca && !known {
                            state.pool.add(cert);
                            added_any = true;
                        }
                    }
                }
                Err(e) => state.last_aia_error = Some(e),
            }
        }

        if added_any {
            None
        } else {
            // A fetch that was attempted and failed is the more
            // informative report, so it wins. Only when nothing failed
            // does the fallback apply, and then the truth is that the
            // fetches worked and produced no new issuer — not that
            // fetching is disabled, which is what this used to say. That
            // reading sends an operator to their configuration when the
            // fetcher is fine and the repository is stale or mispointed.
            Some(Error::Aia(
                state
                    .last_aia_error
                    .clone()
                    .unwrap_or(AiaError::NoNewIssuer),
            ))
        }
    }

    /// Asks the path builder what it can make of the current pool.
    fn try_build<C: PathCertificate + Clone>(
        &self,
        leaf: &C,
        pool: &CertPool<C>,
    ) -> crate::Result<PoolVerdict<C>> {
        match pkix_path_builder::build_first_valid_path(
            leaf,
            pool,
            self.anchors,
            self.policy,
            self.sig_verifier,
        ) {
            Ok((built, validated)) => Ok(PoolVerdict::Validated(built, validated)),
            Err(pkix_path_builder::Error::NoPathFound) => Ok(PoolVerdict::Nothing),
            Err(e @ pkix_path_builder::Error::NoValidPath { .. }) => {
                Ok(PoolVerdict::OnlyUnvalidated(e))
            }
            Err(e) => Err(Error::PathBuild(e)),
        }
    }
}

// ---------------------------------------------------------------------------
// Revocation, without owning the I/O either
// ---------------------------------------------------------------------------

/// One revocation check a caller must perform.
///
/// Produced by [`revocation_targets`]. The two variants exist because the
/// certificate at the top of a validated chain was issued by the trust anchor
/// rather than by another certificate in the chain, and
/// [`RevocationChecker`](pkix_revocation::RevocationChecker) has a separate
/// method for that case.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum RevocationTarget<'a> {
    /// Check `cert` against the certificate that issued it.
    Issuer {
        /// The certificate whose revocation status is in question.
        cert: &'a Certificate,
        /// Its issuer, the next certificate up the validated chain.
        issuer: &'a Certificate,
    },

    /// Check `cert`, which the trust anchor issued directly.
    ///
    /// Corresponds to
    /// [`RevocationChecker::check_revocation_against_anchor`](pkix_revocation::RevocationChecker::check_revocation_against_anchor).
    /// Note the security caveat recorded on that method: its default
    /// implementation returns `Ok(())`, so a checker that does not override it
    /// silently skips this certificate. A caller driving the checks itself
    /// does not inherit that default, and so does not inherit the footgun —
    /// this target is in the list and must be dealt with.
    Anchor {
        /// The certificate whose revocation status is in question.
        cert: &'a Certificate,
        /// The anchor that issued it.
        anchor: &'a TrustAnchor,
    },
}

/// The revocation checks a validated chain calls for.
///
/// Returned in chain order, leaf first. The caller performs them however it
/// likes — sequentially, concurrently, against a cache — and accepts the chain
/// only if every one reports not-revoked.
///
/// # Not every certificate in the chain is a target
///
/// A certificate carrying `noRevAvail` is omitted. [RFC 9608][rfc9608] §4
/// skips RFC 5280 §6.1.3 step (a)(3) — "the certificate is not revoked" —
/// when that extension is present, so there is no check to hand back. By
/// RFC 9608 §3 such a certificate names no CRL distribution point,
/// freshest CRL or OCSP responder, so there would be nothing to fetch
/// even if it were listed.
///
/// The list is therefore shorter than `chain`, and a caller must not
/// assume target *i* corresponds to `chain[i]`. Each target carries the
/// certificate it is about.
///
/// This is safe only because [`pkix_path::validate_path`] has already
/// refused any certificate that violates RFC 9608 §3 — see
/// [`pkix_path::has_no_rev_avail`]. A caller that builds this list from
/// an unvalidated chain gets a revocation-escape hatch for any
/// certificate carrying the extension.
///
/// # `ocsp-nocheck` is deliberately not skipped here
///
/// RFC 9608 §4 names it in the same sentence as `noRevAvail`, and this
/// function honours only the latter. The asymmetry is deliberate, and
/// the reason is that the two extensions are not equally safe to honour.
///
/// `noRevAvail` comes with RFC 9608 §3, which forbids it on a CA and
/// forbids the certificate from naming any CRL or OCSP location — so a
/// certificate that gets the skip provably has nowhere revocation
/// information could have been published, and `validate_path` refuses
/// one that does. `ocsp-nocheck` has no counterpart to that. RFC 6960
/// §4.2.2.2.1 introduces it for a responder certificate whose issuer
/// vouches for it for the certificate's lifetime, and nothing in the
/// extension's definition restricts where it may appear. Honouring it
/// for every chain would therefore let any certificate carrying
/// `1.3.6.1.5.5.7.48.1.5` opt out of revocation checking, with no
/// structural guard and no way to tell an intended use from an abuse.
///
/// So this crate keeps the narrower reading RFC 6960 intends: the bypass
/// applies to the one certificate a caller has identified as the
/// responder, in `verify_ocsp_responder_chain`, and nowhere else. That
/// is stricter than RFC 9608 §4's literal text and the stricter
/// direction is the safe one.
///
/// [rfc9608]: https://www.rfc-editor.org/rfc/rfc9608#section-4
///
/// # Why this is a list rather than a callback
///
/// The synchronous
/// [`RevocationChecker`](pkix_revocation::RevocationChecker) seam checks one
/// certificate at a time and the orchestration loops over them, so an
/// implementation cannot overlap the fetches even when it has several
/// independent OCSP endpoints to ask. Handing the caller the whole list lets
/// it issue them together, which is the practical reason an async consumer
/// wants this surface and not merely an awaitable version of the old one.
///
/// # Panics
///
/// Panics if `validated.anchor_index` is out of bounds for `anchors`. That
/// index comes from a [`ValidatedPath`] this crate produced against these same
/// anchors, so reaching it means a `ValidatedPath` was paired with a different
/// anchor set than it was validated against — a caller error that cannot be
/// represented in the return type without making every correct call handle an
/// impossible case.
#[must_use]
pub fn revocation_targets<'a, C: PathCertificate>(
    chain: &'a [C],
    anchors: &'a [TrustAnchor],
    validated: &ValidatedPath,
) -> Vec<RevocationTarget<'a>> {
    let anchor = &anchors[validated.anchor_index];
    chain
        .iter()
        .map(PathCertificate::certificate)
        .enumerate()
        // RFC 9608 §4: "If the noRevAvail certificate extension
        // specified in this document is present [...] then Step (a)(3)
        // is skipped." Step (a)(3) is RFC 5280 §6.1.3's "the
        // certificate is not revoked", so such a certificate is not a
        // revocation target at all.
        //
        // Dropping it here rather than short-circuiting inside a
        // checker is deliberate: this function is the one place that
        // decides what gets checked, so the sync path and a caller
        // driving the checks itself cannot disagree, and a skipped
        // certificate never reaches a fetcher — no CRL download, no
        // OCSP round trip, for a certificate that by §3 can have
        // neither.
        //
        // SAFETY OF THE SKIP. `validate_path` has already run and
        // refused any certificate violating RFC 9608 §3, so everything
        // reaching here that carries `noRevAvail` is not a CA and names
        // no CRL distribution point, freshest CRL or OCSP responder.
        // Without that guard this filter would be a revocation-escape
        // hatch for anyone who could get the extension into a
        // certificate. See `pkix_path::check_no_rev_avail_profile`.
        .filter(|(_, cert)| !pkix_path::has_no_rev_avail(cert))
        .map(|(i, cert)| {
            if i + 1 < chain.len() {
                RevocationTarget::Issuer {
                    cert,
                    issuer: chain[i + 1].certificate(),
                }
            } else {
                RevocationTarget::Anchor { cert, anchor }
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Convenience driver for callers who are synchronous anyway
// ---------------------------------------------------------------------------

impl<V: SignatureVerifier> ChainBuilder<'_, V> {
    /// Drives reassembly to completion, calling `fetch` for each round.
    ///
    /// The whole loop in one call, for a caller whose I/O is synchronous. An
    /// asynchronous caller writes the loop instead — a closure cannot return a
    /// future that borrows without boxing it, and a boxed future per round is
    /// a worse trade than ten lines at the call site:
    ///
    /// ```ignore
    /// let mut state = ChainBuildState::new(&chain, &config);
    /// let built = loop {
    ///     match builder.next_step(&mut state, leaf) {
    ///         BuildStep::Built(c) => break c,
    ///         BuildStep::Failed(e) => return Err(e),
    ///         BuildStep::Fetch(uris) => {
    ///             let results = my_async_client.get_all(&uris).await;
    ///             if let Some(e) = builder.absorb(&mut state, results, uris.len()) {
    ///                 return Err(e);
    ///             }
    ///         }
    ///     }
    /// };
    /// ```
    ///
    /// # Errors
    ///
    /// Whatever reassembly failed with: [`Error::AiaDepthExceeded`],
    /// [`Error::AiaFetchLimitExceeded`], [`Error::AiaDeadlineExceeded`],
    /// [`Error::Aia`] or [`Error::PathBuild`].
    pub fn build_with<F, C>(
        &self,
        supplied_chain: &[C],
        mut fetch: F,
    ) -> crate::Result<(Vec<C>, ValidatedPath)>
    where
        F: FnMut(&[&str]) -> Vec<Result<Vec<u8>, AiaError>>,
        C: PathCertificate + DecodeCertificate + Clone,
    {
        let leaf = supplied_chain
            .first()
            .ok_or(Error::PathBuild(pkix_path_builder::Error::NoPathFound))?;
        let mut state = ChainBuildState::new(supplied_chain, self.config);
        // The driver owns the clock, because the driver is what does the
        // I/O. `next_step` takes the elapsed time rather than reading it
        // (PKIX-6h03).
        let started = Instant::now();

        loop {
            match self.next_step(&mut state, leaf, started.elapsed()) {
                BuildStep::Built(built, validated) => return Ok((built, validated)),
                BuildStep::Failed(e) => return Err(e),
                BuildStep::Fetch(uris) => {
                    let refs: Vec<&str> = uris.iter().map(String::as_str).collect();
                    let results = fetch(&refs);
                    if let Some(e) = self.absorb(&mut state, results, uris.len()) {
                        return Err(e);
                    }
                }
            }
        }
    }
}
