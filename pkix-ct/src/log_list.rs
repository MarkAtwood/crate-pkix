//! Certificate Transparency log list — `CtLog` / `CtLogList`.
//!
//! A `CtLogList` is the trust anchor set for SCT verification: it
//! maps each log's `log_id` (the SHA-256 of the log's
//! `SubjectPublicKeyInfo` per RFC 6962 §3.2) to the log's verifying
//! key, along with descriptive metadata used to time-bound
//! verification (RFC 6962 §3.5 / §6.2: a log's `usable` window).
//!
//! pkix-ct ships no built-in log list. Consumers populate the list
//! from a source they trust. The Chrome / Google log_list.json schema
//! is parsed by [`CtLogList::from_google_log_list_json`] under the
//! `log-list-json` feature; other sources (Apple, browser-specific
//! lists, a private monitoring list) can be ingested by constructing
//! `CtLog` values and calling [`CtLogList::insert`] directly.
//!
//! # Google's log list carries an acceptable-use policy
//!
//! Chrome's log-list documentation offers the lists for certificate
//! submitters such as certification authorities and for CT monitors and
//! auditors, and says they "may not be used to facilitate CT enforcement in
//! TLS clients other than Chrome without explicit written permission from
//! Chrome's CT team."
//!
//! Quoted so a consumer knows it exists. It is Google's policy statement, not
//! a licence term on this crate, and it binds nothing here: an
//! acceptable-use policy draws its force from a service agreement accepted as
//! a condition of access, and fetching an unauthenticated public URL accepts
//! nothing. This crate supplies the mechanism, states the fact, and leaves
//! the judgement to the operator, who is better placed to make it.
//!
//! The warning inside the policy is worth more than its framing, though, and
//! applies whoever has permission. **A client that pins Google's log list
//! inherits Chrome's inclusion and retirement decisions on Chrome's
//! schedule.** Holding a stale copy means either rejecting good certificates
//! whose log is newer than the list, or believing CT is being enforced while
//! checking against a set that no longer describes the ecosystem. Neither
//! announces itself, which is why
//! [`from_google_log_list_json_verified`](CtLogList::from_google_log_list_json_verified)
//! exists: a list cheap to re-fetch and verify is a list that can be kept
//! current, and pinning a snapshot is the thing to avoid.
//!
//! Nothing here depends on Google's list. A private, vendor-specific or
//! self-operated list goes in through [`CtLogList::insert`] or the schema
//! parser, and no source is privileged over another.
//!
//! # Not every published list is signed
//!
//! Google publishes `log_list.json`, a detached `log_list.sig`, and the
//! signing key, so a fetched list can be authenticated — see
//! [`CtLogList::from_google_log_list_json_verified`].
//!
//! Apple's list, at `https://valid.apple.com/ct/log_list/current_log_list.json`,
//! is **not** signed: there is no detached signature published alongside it
//! and no signature field within it. A consumer ingesting it is trusting
//! HTTPS to Apple and nothing further. That is a materially weaker position
//! than the Google path offers, and worth knowing before treating the two
//! as interchangeable sources.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use sha2::{Digest, Sha256};

use crate::{Error, Result};

/// When a CT log became usable, as far as the log list records it.
///
/// This replaced an `Option<u64>` that could not distinguish two
/// states needing opposite answers: a log that never became usable, so
/// every SCT it signed must be rejected, and a log whose usable
/// timestamp the list simply does not carry, where imposing a lower
/// bound would reject historical SCTs for want of metadata. `None`
/// meant the first; `Some(0)` was pressed into service for the second,
/// which only worked because no timestamp precedes the Unix epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum UsableFrom {
    /// The log became usable at this timestamp, in milliseconds since
    /// the Unix epoch.
    ///
    /// An SCT older than this is not trustworthy even though the
    /// signature really is the log's.
    At(u64),
    /// The log is usable, or once was, and the list does not say when.
    ///
    /// No lower bound is imposed. Google's v3 schema records only a
    /// log's *current* state, so a readonly or retired log carries no
    /// usable timestamp while having certainly had one.
    Unrecorded,
    /// The log never reached the usable state.
    ///
    /// Every SCT it signed is rejected, whatever the timestamp. A
    /// `qualified` log sits here: accepted into the program, not yet
    /// trusted to vouch for anything.
    Never,
}

/// Metadata for one CT log.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct CtLog {
    /// Log identifier — SHA-256 of `key_der` per RFC 6962 §3.2.
    pub log_id: [u8; 32],
    /// The log's verifying key, encoded as a `SubjectPublicKeyInfo`
    /// DER blob. Typical CT logs use ECDSA P-256 keys; pkix-ct does
    /// not constrain the algorithm at this layer (the signature
    /// verifier — PKIX-baac.3 — does that via the
    /// [`pkix_path::SignatureVerifier`] trait).
    pub key_der: Vec<u8>,
    /// Human-readable description, typically the log's name (e.g.
    /// `"Google 'Argon2026h1' log"`).
    pub description: String,
    /// Submission base URL of the log. RFC 6962 §3 / §4 paths
    /// (`ct/v1/add-chain`, `ct/v1/get-proof-by-hash`, etc.) are
    /// resolved relative to this URL.
    ///
    /// # No invariant is enforced, and the trailing slash matters
    ///
    /// This crate stores the string and never dereferences it —
    /// `pkix-ct` performs no I/O — so nothing here checks that it
    /// parses as a URL, uses `https`, or ends in `/`. A caller that
    /// builds request paths from it owns all three questions.
    ///
    /// The trailing slash is the one that silently changes behaviour.
    /// Under RFC 3986 §5.3, resolving `ct/v1/get-proof-by-hash`
    /// against `https://ct.example/logs/argon/` gives
    /// `https://ct.example/logs/argon/ct/v1/get-proof-by-hash`, while
    /// resolving it against `https://ct.example/logs/argon` discards
    /// the last segment and gives
    /// `https://ct.example/logs/ct/v1/get-proof-by-hash`. One of those
    /// reaches the log.
    ///
    /// In practice the published list is uniform — all 35 entries of
    /// the vendored Chrome v3 snapshot are `https` and all 35 end in
    /// `/` — so a caller joining paths naively will work against it
    /// today. That is an observation about one snapshot of one source,
    /// not a guarantee this type makes, and a caller accepting a log
    /// list from anywhere else should normalise rather than assume.
    pub url: String,
    /// When the log became usable — see [`UsableFrom`] for the three
    /// states and what each means for the window check.
    pub usable_from: UsableFrom,
    /// Moment after which the log should not be relied on for new
    /// SCTs, in milliseconds since the Unix epoch. `None` means the
    /// log has not been retired. SCTs issued before this point are
    /// still valid; SCTs issued at or after it should be treated as
    /// untrusted.
    pub retired_at_ms: Option<u64>,
}

impl CtLog {
    /// Construct a `CtLog` from its constituent fields.
    ///
    /// No validation is performed here — callers using
    /// [`CtLogList::insert`] get `log_id == SHA-256(key_der)`
    /// consistency checked at insertion time.
    #[must_use]
    pub fn new(
        log_id: [u8; 32],
        key_der: Vec<u8>,
        description: String,
        url: String,
        usable_from: UsableFrom,
        retired_at_ms: Option<u64>,
    ) -> Self {
        Self {
            log_id,
            key_der,
            description,
            url,
            usable_from,
            retired_at_ms,
        }
    }
}

/// A set of trusted CT logs indexed by `log_id`.
///
/// # Equality
///
/// `PartialEq` and `Eq` are derived because `AGENTS.md`
/// non-negotiable #6 asks it of a cache-friendly result type:
/// "Cache-friendly result types ... MUST derive Clone + Debug +
/// PartialEq + Eq ... and SHOULD support serde::Serialize +
/// Deserialize behind a serde feature flag for cross-process /
/// persistent caches". A caller holding a verdict it computed earlier
/// needs to ask whether the log list it used still matches the one it
/// has now, and comparing two lists is how that question is asked.
///
/// Equality is over the logs the list holds, keyed by log ID, so it is
/// insertion-order independent: the same logs inserted in a different
/// order compare equal. That is the behaviour a cache key wants, and it
/// follows from the `BTreeMap` rather than being arranged.
///
/// `Hash` is deliberately absent. `BTreeMap` does not implement it, so
/// deriving it is not available, and a caller needing a hash key should
/// hash a serialized form rather than have one invented here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(into = "alloc::vec::Vec<CtLog>", try_from = "alloc::vec::Vec<CtLog>")
)]
pub struct CtLogList {
    logs: BTreeMap<[u8; 32], CtLog>,
}

impl CtLogList {
    /// Create an empty log list.
    #[must_use]
    pub fn new() -> Self {
        Self {
            logs: BTreeMap::new(),
        }
    }

    /// Insert a log into the list.
    ///
    /// Verifies that `log.log_id == SHA-256(log.key_der)` per RFC 6962
    /// §3.2. A mismatched `log_id` indicates a corrupted log-list
    /// source and is rejected.
    ///
    /// # An existing entry is replaced, and `Ok(())` does not say so
    ///
    /// Inserting a log whose `log_id` is already present overwrites the
    /// previous entry, and the return type cannot report it. A caller
    /// loading a list from an untrusted or merged source therefore
    /// cannot tell from `insert` alone whether it has thirty logs or
    /// thirty-one entries that collapsed into twenty-nine.
    ///
    /// Two ways to find out, both already available:
    ///
    /// - [`get`](Self::get) before inserting. `Some` means this call
    ///   will replace something.
    /// - [`len`](Self::len) across a batch. A count that did not rise by
    ///   the number of inserts had collisions.
    ///
    /// Returning the displaced [`CtLog`] the way `HashMap::insert`
    /// returns `Option<V>` would be the better shape and is not done
    /// here: it changes this function's signature, which is breaking
    /// for a caller matching on `Ok(())`. Recorded rather than taken.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ParseError`] if the consistency check fails.
    pub fn insert(&mut self, log: CtLog) -> Result<()> {
        let expected: [u8; 32] = Sha256::digest(&log.key_der).into();
        if expected != log.log_id {
            return Err(Error::ParseError);
        }
        self.logs.insert(log.log_id, log);
        Ok(())
    }

    /// Look up a log by its `log_id`.
    #[must_use]
    pub fn get(&self, log_id: &[u8; 32]) -> Option<&CtLog> {
        self.logs.get(log_id)
    }

    /// Number of logs in the list.
    #[must_use]
    pub fn len(&self) -> usize {
        self.logs.len()
    }

    /// Whether the list is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.logs.is_empty()
    }

    /// Iterate over the logs in `log_id` order.
    pub fn iter(&self) -> impl Iterator<Item = &CtLog> {
        self.logs.values()
    }

    /// Whether a log with this ID is in the list.
    ///
    /// Same answer as `get(log_id).is_some()`, which is what a caller
    /// writes without it.
    #[must_use]
    pub fn contains_log_id(&self, log_id: &[u8; 32]) -> bool {
        self.logs.contains_key(log_id)
    }

    /// Remove the log with this ID, returning it if it was there.
    ///
    /// For a log a program has stopped trusting — retired by its
    /// operator, or removed from the list a deployment follows —
    /// without rebuilding the list around it.
    pub fn remove(&mut self, log_id: &[u8; 32]) -> Option<CtLog> {
        self.logs.remove(log_id)
    }

    /// Remove every log.
    ///
    /// Leaves the list in the state [`CtLogList::new`] produces, for a
    /// caller reloading its trust state from a fresh source rather than
    /// merging into what it holds.
    pub fn clear(&mut self) {
        self.logs.clear();
    }

    /// Insert every log in `logs`, or none of them.
    ///
    /// For merging several sources — a program following Google's list
    /// plus logs of its own.
    ///
    /// # Why this is not `Extend`
    ///
    /// [`Extend::extend`] returns `()`, and this cannot: every log is
    /// checked for `log_id == SHA-256(key_der)` the way
    /// [`CtLogList::insert`] checks it, and a failure has to reach the
    /// caller. Implementing the trait would leave panicking or silently
    /// dropping the bad entry as the only options, and silently
    /// dropping one is how a program ends up trusting fewer logs than
    /// it believes it does.
    ///
    /// All-or-nothing for the same reason: a partial application would
    /// leave the caller holding a list it did not describe, with no
    /// indication of where the merge stopped. Every log is checked
    /// before any is stored.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ParseError`] if any log fails the consistency
    /// check, in which case the list is unchanged.
    pub fn try_extend<I: IntoIterator<Item = CtLog>>(&mut self, logs: I) -> Result<()> {
        let candidates: alloc::vec::Vec<CtLog> = logs.into_iter().collect();
        for log in &candidates {
            let expected: [u8; 32] = Sha256::digest(&log.key_der).into();
            if expected != log.log_id {
                return Err(Error::ParseError);
            }
        }
        for log in candidates {
            self.logs.insert(log.log_id, log);
        }
        Ok(())
    }

    /// Replace the validity window recorded for one log, reporting
    /// whether it was there.
    ///
    /// Metadata refresh: a log list reissued with a `retired` timestamp
    /// the earlier one did not carry changes when a log's SCTs are
    /// acceptable, and nothing about its key.
    ///
    /// # Why there is no `iter_mut`
    ///
    /// A `&mut CtLog` lets a caller write `key_der` without writing
    /// `log_id`, which is exactly the state [`CtLogList::insert`]
    /// refuses to create — and the map is keyed by `log_id`, so the
    /// entry would also stop being findable under the key it is filed
    /// at. Handing out `&mut` to the whole structure to let callers
    /// edit two timestamp fields would put that hole in the API
    /// permanently. This edits the fields that carry no such risk; a
    /// log whose key changed is a different log, and goes in through
    /// [`CtLogList::insert`].
    pub fn set_window(
        &mut self,
        log_id: &[u8; 32],
        usable_from: UsableFrom,
        retired_at_ms: Option<u64>,
    ) -> bool {
        match self.logs.get_mut(log_id) {
            Some(log) => {
                log.usable_from = usable_from;
                log.retired_at_ms = retired_at_ms;
                true
            }
            None => false,
        }
    }
}

/// Consuming iteration, for `for log in list`.
impl IntoIterator for CtLogList {
    type Item = CtLog;
    type IntoIter = alloc::collections::btree_map::IntoValues<[u8; 32], CtLog>;

    fn into_iter(self) -> Self::IntoIter {
        self.logs.into_values()
    }
}

/// Borrowing iteration, for `for log in &list`.
///
/// Equivalent to [`CtLogList::iter`], which stays because it is the
/// form that reads well in a method chain.
impl<'a> IntoIterator for &'a CtLogList {
    type Item = &'a CtLog;
    type IntoIter = alloc::collections::btree_map::Values<'a, [u8; 32], CtLog>;

    fn into_iter(self) -> Self::IntoIter {
        self.logs.values()
    }
}

// --- Google / Chrome log_list.json schema --------------------------------
//
// Behind feature `log-list-json` so the core CtLogList type is free of
// serde and JSON deps for embedded / no-alloc-extra consumers.

#[cfg(feature = "log-list-json")]
#[cfg_attr(docsrs, doc(cfg(feature = "log-list-json")))]
mod google_schema {
    use super::{CtLog, CtLogList, UsableFrom};
    use crate::{Error, Result};
    use alloc::vec::Vec;
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use serde::Deserialize;

    /// Top-level shape of <https://www.gstatic.com/ct/log_list/v3/log_list.json>.
    ///
    /// Schema documentation:
    /// <https://www.gstatic.com/ct/log_list/v3/log_list_schema.json>.
    /// Only the fields pkix-ct actually consumes are bound; everything
    /// else is permitted via serde's default behaviour of ignoring
    /// unknown fields.
    #[derive(Deserialize)]
    struct LogListJson {
        operators: Vec<OperatorJson>,
    }

    #[derive(Deserialize)]
    struct OperatorJson {
        logs: Vec<LogJson>,
        /// The Static CT API ("tiled") logs, which the v3 list carries
        /// in a second array beside `logs`.
        ///
        /// Reading only `logs` dropped these silently, and by late 2026
        /// that was most of the ecosystem: list version 98.14 held 26
        /// classic logs against 63 tiled, and 17 usable against 33. A
        /// caller then got `UnknownLog` for an SCT from a tiled log,
        /// which is the same answer a genuinely unknown log gives. See
        /// PKIX-vv3x.
        ///
        /// `default` because an operator may have only one kind, and
        /// because the key did not exist in older lists — a vendored
        /// snapshot from before tiling must still parse.
        #[serde(default)]
        tiled_logs: Vec<LogJson>,
    }

    #[derive(Deserialize)]
    struct LogJson {
        description: alloc::string::String,
        /// base64 SHA-256 of `key` (32 bytes once decoded).
        log_id: alloc::string::String,
        /// base64 DER-encoded SubjectPublicKeyInfo.
        key: alloc::string::String,
        /// Submission base URL.
        ///
        /// A classic entry calls this `url`; a tiled one calls it
        /// `submission_url` and adds a `monitoring_url` this crate has
        /// no use for. The alias lets one struct read both, because
        /// everything SCT verification needs — `log_id`, `key`,
        /// `state` — is identical between the two shapes, and the URL
        /// is stored without ever being dereferenced (see
        /// [`CtLog::url`]).
        #[serde(alias = "submission_url")]
        url: alloc::string::String,
        #[serde(default)]
        state: Option<LogStateJson>,
    }

    /// `state` is an object with exactly one of `pending`, `qualified`,
    /// `usable`, `readonly`, `retired`, or `rejected` as its key. We
    /// deserialize all six to determine which state the log is in and
    /// to extract timestamps from the active variant.
    #[derive(Deserialize, Default)]
    struct LogStateJson {
        #[serde(default)]
        pending: Option<StateEntryJson>,
        #[serde(default)]
        #[allow(dead_code)] // deserialized by serde to distinguish from rejected/pending
        qualified: Option<StateEntryJson>,
        #[serde(default)]
        usable: Option<StateEntryJson>,
        #[serde(default)]
        readonly: Option<StateEntryJson>,
        #[serde(default)]
        retired: Option<StateEntryJson>,
        #[serde(default)]
        rejected: Option<StateEntryJson>,
    }

    impl LogStateJson {
        /// Returns `true` if the log is in a state that should be
        /// excluded from the trusted log list (`rejected` or `pending`).
        fn is_excluded(&self) -> bool {
            self.rejected.is_some() || self.pending.is_some()
        }
    }

    #[derive(Deserialize)]
    struct StateEntryJson {
        /// RFC 3339 timestamp the log entered this state, e.g.
        /// `"2024-03-04T19:00:00Z"`.
        timestamp: alloc::string::String,
    }

    impl CtLogList {
        /// Parse the Google / Chrome `log_list.json` schema v3.
        ///
        /// The expected shape is documented at
        /// <https://www.gstatic.com/ct/log_list/v3/log_list_schema.json>.
        /// Unknown top-level fields (such as `version`,
        /// `log_list_timestamp`, `operators[*].email`, etc.) are
        /// ignored. Each log's `log_id` is verified to equal
        /// `SHA-256(key)` before insertion; a mismatch causes the
        /// whole parse to fail.
        ///
        /// # State filtering
        ///
        /// Google's schema assigns each log exactly one state:
        /// `pending`, `qualified`, `usable`, `readonly`, `retired`, or
        /// `rejected`. This method **skips** logs in the `rejected` and
        /// `pending` states — they are not trustworthy for SCT
        /// verification. Logs in all other states are imported:
        ///
        /// * `usable` — actively trusted;
        ///   [`UsableFrom::At`] carries the timestamp.
        /// * `readonly` — no longer accepting submissions but still
        ///   trusted for existing SCTs; the readonly timestamp is
        ///   stored as `retired_at_ms`.
        /// * `retired` — no longer operated but historical SCTs remain
        ///   valid; `retired_at_ms` is set.
        /// * `qualified` — accepted into the program but pre-usable, so
        ///   [`UsableFrom::Never`]: nothing it signed is trusted yet.
        /// * Logs with no `state` field are imported as-is.
        ///
        /// The v3 schema records only the *current* state, so a
        /// readonly or retired log carries no record of when it became
        /// usable, though it necessarily passed through `usable`. Those
        /// import as [`UsableFrom::Unrecorded`], which imposes no lower
        /// bound. The alternative, dropping their historical SCTs
        /// because a timestamp is missing from the metadata, would be
        /// the wrong answer to a question about the log's signature.
        ///
        /// # Errors
        ///
        /// Returns [`Error::ParseError`] on JSON syntax errors,
        /// invalid base64 in `log_id` or `key`, malformed timestamps,
        /// or a `log_id` ⇔ `key` mismatch.
        ///
        /// # This does not check Google's signature
        ///
        /// Google publishes `log_list.sig` alongside the list, and nothing
        /// here looks at it. The bytes are parsed on trust.
        ///
        /// That is the right function for a list you reviewed and committed
        /// yourself, or for one that reached you over a channel you already
        /// trust. For a list that was **fetched** — which is the normal case,
        /// since logs are added and retired continuously and deployments
        /// refetch on the order of weeks — use
        /// [`from_google_log_list_json_verified`](Self::from_google_log_list_json_verified)
        /// instead. A substituted list cannot forge an SCT for a log already
        /// in it, because a `log_id` is SHA-256 over the log's SPKI; what it
        /// can do is add a log the attacker controls, whose SCTs then verify.
        pub fn from_google_log_list_json(json: &str) -> Result<Self> {
            let parsed: LogListJson = serde_json::from_str(json).map_err(|_| Error::ParseError)?;
            let mut out = Self::new();
            for op in parsed.operators {
                // Both arrays, same handling: a tiled log differs from
                // a classic one only in how it spells its URL.
                for log in op.logs.into_iter().chain(op.tiled_logs) {
                    // Skip logs in excluded states (rejected, pending).
                    if log.state.as_ref().is_some_and(|s| s.is_excluded()) {
                        continue;
                    }

                    let log_id_bytes = BASE64.decode(&log.log_id).map_err(|_| Error::ParseError)?;
                    let log_id: [u8; 32] = log_id_bytes
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::ParseError)?;
                    let key_der = BASE64.decode(&log.key).map_err(|_| Error::ParseError)?;
                    let usable_at = log
                        .state
                        .as_ref()
                        .and_then(|s| s.usable.as_ref())
                        .map(|e| parse_rfc3339_to_unix_ms(&e.timestamp))
                        .transpose()?;
                    // A readonly log has stopped accepting submissions;
                    // treat its timestamp the same as a retirement date.
                    // If both retired and readonly are somehow present,
                    // retired takes precedence.
                    let retired_at_ms = log
                        .state
                        .as_ref()
                        .and_then(|s| s.retired.as_ref().or(s.readonly.as_ref()))
                        .map(|e| parse_rfc3339_to_unix_ms(&e.timestamp))
                        .transpose()?;
                    // A readonly or retired log was usable before it
                    // reached that state, but the schema does not
                    // record when, so say that rather than inventing a
                    // timestamp: `Unrecorded` imposes no lower bound
                    // and SCTs issued before `retired_at_ms` still
                    // verify. This used to be `Some(0)`, which worked
                    // only because nothing predates the Unix epoch.
                    let usable_from = match (usable_at, retired_at_ms) {
                        (Some(ts), _) => UsableFrom::At(ts),
                        (None, Some(_)) => UsableFrom::Unrecorded,
                        // No usable timestamp and not retired: the log
                        // has not been trusted yet. `qualified` is the
                        // state that lands here.
                        (None, None) => UsableFrom::Never,
                    };
                    out.insert(CtLog {
                        log_id,
                        key_der,
                        description: log.description,
                        url: log.url,
                        usable_from,
                        retired_at_ms,
                    })?;
                }
            }
            Ok(out)
        }

        /// Verifies Google's detached signature over `json`, then parses it.
        ///
        /// Google publishes the log list as three artifacts under
        /// `https://www.gstatic.com/ct/log_list/v3/`:
        ///
        /// | File | What it is |
        /// |--|--|
        /// | `log_list.json` | the list, passed here as `json` |
        /// | `log_list.sig` | a detached signature over those exact bytes |
        /// | `log_list_pubkey.pem` | the key that signs it |
        ///
        /// [`from_google_log_list_json`](Self::from_google_log_list_json)
        /// parses the first and ignores the other two. Prefer this function
        /// wherever the list was fetched rather than reviewed by hand.
        ///
        /// # Why this matters more than it looks
        ///
        /// A `log_id` is SHA-256 over the log's SPKI, which
        /// [`CtLogList`] checks. So a substituted list **cannot** forge an
        /// SCT for a log already in it. What a substituted list can do is
        /// **add a log the attacker controls**, after which SCTs from that
        /// log verify — which defeats the point of requiring SCTs at all.
        ///
        /// Unlike a DNSSEC root key, this list is not a long-lived constant:
        /// logs are added, frozen and retired continuously, so a deployment
        /// refetches on the order of weeks. Every one of those fetches is a
        /// chance to be handed a different list, which is why the signature
        /// is worth checking on each one rather than once at review time.
        ///
        /// # The key is yours to supply
        ///
        /// `signing_key_spki` is DER `SubjectPublicKeyInfo` — what
        /// `openssl pkey -pubin -outform DER` emits from the published PEM.
        /// This crate ships no key, for the same reason it ships no log
        /// list and `pkix-path` ships no root certificates: the trust
        /// decision is the caller's. Google's log-list signing key rotates
        /// far more rarely than the list it signs, so pinning it as data on
        /// your side is practical in a way pinning the list is not.
        ///
        /// [`pkix-ct-google`](https://docs.rs/pkix-ct-google) ships Google's
        /// current key as data for callers who would otherwise go and fetch
        /// it, with a generator that cross-checks it against Google's
        /// published list and a scheduled check for rotation.
        ///
        /// Note that Google publishes no out-of-band verification of
        /// the key itself — no fingerprint in a signed artifact, no copy in
        /// an independently distributed source tree. Its authenticity rests
        /// on HTTPS to `gstatic.com`, which is to say on the Web PKI that
        /// Certificate Transparency exists to police. The strongest check
        /// available is that a candidate key verifies Google's currently
        /// published list, which is worth doing when pinning one.
        ///
        /// # The algorithm is fixed, deliberately
        ///
        /// Verification is RSA PKCS#1 v1.5 with SHA-256, which is what
        /// Google signs with, and it is not a parameter. Letting a caller
        /// choose would let anything able to influence that choice downgrade
        /// the check; a change on Google's side is a format change that
        /// should require a visible code change here.
        ///
        /// # Errors
        ///
        /// - [`Error::InvalidSignature`] if the signature does not verify
        ///   over `json`, if `signing_key_spki` does not parse, or if the
        ///   verifier cannot handle an RSA/SHA-256 signature. These are one
        ///   variant on purpose: to a caller they all mean "do not trust
        ///   this list", and distinguishing them would invite treating some
        ///   as recoverable.
        /// - [`Error::ParseError`] if `json` is not UTF-8, or whatever
        ///   [`from_google_log_list_json`](Self::from_google_log_list_json)
        ///   reports once the signature has been accepted.
        ///
        /// Note the order: nothing is parsed until the signature verifies,
        /// so malformed JSON from an unverified source is reported as a
        /// signature failure rather than a parse failure.
        pub fn from_google_log_list_json_verified<V>(
            json: &[u8],
            detached_signature: &[u8],
            signing_key_spki: &[u8],
            verifier: &V,
        ) -> Result<Self>
        where
            V: pkix_path::SignatureVerifier,
        {
            use der::{Decode as _, Encode as _};

            /// `sha256WithRSAEncryption` (RFC 4055 §5).
            const SHA256_WITH_RSA: der::asn1::ObjectIdentifier =
                der::asn1::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");

            let spki = spki::SubjectPublicKeyInfoRef::from_der(signing_key_spki)
                .map_err(|_| Error::InvalidSignature)?;

            // RFC 4055 §5: the parameters field MUST be present and NULL for
            // this OID. Encoding it explicitly rather than passing None keeps
            // the AlgorithmIdentifier the same shape a certificate carries.
            let null = der::asn1::Null
                .to_der()
                .map_err(|_| Error::InvalidSignature)?;
            let algorithm = spki::AlgorithmIdentifierRef {
                oid: SHA256_WITH_RSA,
                parameters: Some(
                    der::asn1::AnyRef::from_der(&null).map_err(|_| Error::InvalidSignature)?,
                ),
            };

            verifier
                .verify_signature(algorithm, spki, json, detached_signature)
                .map_err(|_| Error::InvalidSignature)?;

            let text = core::str::from_utf8(json).map_err(|_| Error::ParseError)?;
            Self::from_google_log_list_json(text)
        }
    }

    /// The one timestamp spelling the Google log list schema produces:
    /// `YYYY-MM-DDTHH:MM:SS[.fff]Z`, with `T` and `Z` upper case.
    ///
    /// Measured, not assumed: all 267 timestamp strings in
    /// `tests/fixtures/log_list_v3_snapshot.json` are
    /// `NNNN-NN-NNTNN:NN:NNZ` exactly -- no fractional part, no numeric
    /// offset, nothing in lower case, no space for `T`. The fractional
    /// part is accepted anyway because the schema permits it and some
    /// test fixtures carry one.
    ///
    /// `version = 2` is what makes `[optional [...]]` available, which is
    /// how the fractional part is expressed without a second description.
    const LOG_LIST_TIMESTAMP: &[time::format_description::BorrowedFormatItem<'_>] = time::macros::format_description!(
        version = 2,
        "[year]-[month]-[day]T[hour]:[minute]:[second][optional [.[subsecond]]]Z"
    );

    /// Convert the Google log list's timestamp to milliseconds since
    /// the Unix epoch.
    ///
    /// # The format is spelled out rather than taken from `Rfc3339`
    ///
    /// [`time`]'s `well_known::Rfc3339` accepts everything RFC 3339
    /// permits, which is more than this schema produces: a numeric
    /// offset in place of `Z`, a space in place of `T` (§5.6's NOTE),
    /// and either designator in lower case (its ABNF is
    /// case-insensitive). This crate reads a *signed* document whose
    /// schema fixes one spelling, so anything else arriving here means
    /// something upstream is wrong and refusing it says so.
    ///
    /// Checking the trailing byte and then calling `Rfc3339` is not
    /// enough, and that is how this was first written: `ends_with('Z')`
    /// is satisfied by `2024-03-04 19:00:00Z`, which `Rfc3339` then
    /// parses happily. The whole shape has to be the thing enforced,
    /// which is what a format description does declaratively. The one
    /// below is a compile-time constant, so it costs no allocation and
    /// no runtime parse of the format string.
    ///
    /// Two consequences worth naming, both stricter than RFC 3339 and
    /// both intended here. A lower-case `z` is refused. So is a leap
    /// second: `23:59:60` is valid RFC 3339 and `Rfc3339` clamps it into
    /// the second written, while this refuses it outright. A CT log list
    /// carrying either is not the document this parser is for.
    ///
    /// # Why the epoch bound is checked here
    ///
    /// The parse yields a civil date with no offset -- the literal `Z`
    /// already said UTC -- and `unix_timestamp` is signed. RFC 3339 can
    /// express 1969 and `u64` cannot, so without the bound a wrapped
    /// negative would be a timestamp 584 million years in the future
    /// sitting inside a log's usable window.
    fn parse_rfc3339_to_unix_ms(s: &str) -> Result<u64> {
        let parsed =
            time::PrimitiveDateTime::parse(s, LOG_LIST_TIMESTAMP).map_err(|_| Error::ParseError)?;
        let utc = parsed.assume_utc();

        // Milliseconds, truncated: `nanosecond()` is 0..=999_999_999 and
        // the schema only ever carries ms precision.
        let secs = u64::try_from(utc.unix_timestamp()).map_err(|_| Error::ParseError)?;
        let millis = u64::from(utc.nanosecond() / 1_000_000);
        secs.checked_mul(1000)
            .and_then(|ms| ms.checked_add(millis))
            .ok_or(Error::ParseError)
    }

    #[cfg(test)]
    mod schema_tests {
        use super::*;

        /// Every separator is checked, in its own position.
        ///
        /// The format checks are chains of `||`, which is why each
        /// position needs its own malformed case: narrowed to `&&` the
        /// whole chain is satisfied by almost nothing, so a date with
        /// exactly one separator wrong is accepted and the fields are
        /// then read from the wrong offsets. Six mutants of those chains
        /// survived, one per `||`.
        ///
        /// Oracle: RFC 3339 §5.6 `date-time`, which fixes every one of
        /// these positions. Python refuses all of them too.
        /// The schema produces one spelling, and `LOG_LIST_TIMESTAMP`
        /// is what enforces it.
        ///
        /// Oracle: RFC 3339 §5.6 for the grammar, and Python's
        /// `datetime.fromisoformat` for the instants
        /// (`2024-03-04T19:00:00+00:00` -> 1709578800).
        #[test]
        fn the_schemas_timestamp_spelling_is_accepted() {
            assert_eq!(
                parse_rfc3339_to_unix_ms("2024-03-04T19:00:00Z").expect("well-formed"),
                1_709_578_800_000,
            );
            assert_eq!(
                parse_rfc3339_to_unix_ms("2024-03-04T19:00:00.500Z").expect("ms precision"),
                1_709_578_800_500,
            );
            // More than millisecond precision truncates rather than
            // failing; the schema does not produce it, and a log list
            // that did would still be readable.
            assert_eq!(
                parse_rfc3339_to_unix_ms("2024-03-04T19:00:00.123456Z").expect("µs precision"),
                1_709_578_800_123,
            );
            assert_eq!(
                parse_rfc3339_to_unix_ms("1970-01-01T00:00:00Z").expect("the epoch"),
                0,
            );
        }

        /// Every spelling RFC 3339 permits that this schema does not
        /// produce. All four parse cleanly under
        /// `time::well_known::Rfc3339`, which is why the format is
        /// spelled out instead.
        ///
        /// `2024-03-04 19:00:00Z` is the one that matters: it is why a
        /// trailing-byte check is not enough. The first version of this
        /// parser tested `ends_with('Z')` and then called `Rfc3339`,
        /// and that pair accepts the space form — the designator was
        /// right and the separator was not, and nothing looked at the
        /// separator.
        #[test]
        fn the_other_rfc3339_spellings_are_refused() {
            for (s, why) in [
                ("2024-03-04T19:00:00+00:00", "numeric offset for Z"),
                ("2024-03-04T20:00:00+01:00", "non-zero offset"),
                ("2024-03-04 19:00:00Z", "§5.6 NOTE space for T"),
                ("2024-03-04t19:00:00Z", "lower-case t"),
                ("2024-03-04T19:00:00z", "lower-case z"),
                ("2024-03-04T19:00:00Z ", "trailing space"),
            ] {
                assert!(parse_rfc3339_to_unix_ms(s).is_err(), "{s:?}: {why}");
            }
        }

        /// A leap second is refused rather than clamped.
        ///
        /// RFC 3339 §5.6 permits `60` in the seconds field, and
        /// `time::well_known::Rfc3339` clamps it to
        /// `23:59:59.999999999` — inside the second written. The
        /// format description refuses it, because `[second]` is
        /// `0..=59`.
        ///
        /// Stricter than the RFC, and intended: this parser reads a
        /// signed document whose schema emits whole-second UTC
        /// timestamps, so a leap second here is not a timestamp to cope
        /// with. Pinned because it is the one place the three
        /// implementations this has been through all disagree — the
        /// hand-rolled parser rolled it forward into the next minute,
        /// `Rfc3339` clamps it down, and this refuses it.
        #[test]
        fn a_leap_second_is_refused_rather_than_clamped_or_rolled() {
            assert!(parse_rfc3339_to_unix_ms("2016-12-31T23:59:60Z").is_err());
            // The two instants either side both read normally.
            assert_eq!(
                parse_rfc3339_to_unix_ms("2016-12-31T23:59:59Z").expect("the second before"),
                1_483_228_799_000,
            );
            assert_eq!(
                parse_rfc3339_to_unix_ms("2017-01-01T00:00:00Z").expect("the minute after"),
                1_483_228_800_000,
            );
        }

        /// Before the epoch: RFC 3339 can say it, `u64` cannot hold it,
        /// and the parse yields a signed timestamp. Without the bound a
        /// wrapped negative lands 584 million years in the future,
        /// inside every log's usable window.
        #[test]
        fn a_pre_epoch_timestamp_is_refused_not_wrapped() {
            assert!(parse_rfc3339_to_unix_ms("1969-12-31T23:59:59Z").is_err());
            assert!(parse_rfc3339_to_unix_ms("1900-01-01T00:00:00Z").is_err());
        }

        /// Three failures that were silent in the hand-rolled parser
        /// this replaced, kept as regression cases: wrong separators,
        /// out-of-range time fields, and a day the month does not have.
        #[test]
        fn the_hand_rolled_parsers_silent_failures_stay_refused() {
            for s in [
                "2024:03:04T19:00:00Z",
                "2024-03-04T99:99:99Z",
                "2024-03-04T24:00:00Z",
                "2024-02-31T19:00:00Z",
                "2023-02-29T19:00:00Z",
                "2100-02-29T19:00:00Z",
                "not-a-date",
                "",
                "2024-03-04T19:00:00",
            ] {
                assert!(parse_rfc3339_to_unix_ms(s).is_err(), "{s:?}");
            }
            // And the leap days that are real.
            assert!(parse_rfc3339_to_unix_ms("2024-02-29T19:00:00Z").is_ok());
            assert!(parse_rfc3339_to_unix_ms("2000-02-29T19:00:00Z").is_ok());
        }
        fn synthetic_log_list_json() -> alloc::string::String {
            use sha2::{Digest, Sha256};

            /// Encode key bytes as a log entry with the given state object.
            fn entry(key: &[u8], desc: &str, state_json: &str) -> alloc::string::String {
                let key_b64 = BASE64.encode(key);
                let id_b64 = BASE64.encode(Sha256::digest(key));
                alloc::format!(
                    r#"{{"description":"{desc}","log_id":"{id_b64}","key":"{key_b64}","url":"https://example.com/{desc}/","state":{state_json}}}"#
                )
            }

            let usable = entry(
                b"key-usable",
                "usable-log",
                r#"{"usable":{"timestamp":"2024-01-01T00:00:00Z"}}"#,
            );
            let readonly = entry(
                b"key-readonly",
                "readonly-log",
                r#"{"readonly":{"timestamp":"2025-06-01T00:00:00Z"}}"#,
            );
            let retired = entry(
                b"key-retired",
                "retired-log",
                r#"{"retired":{"timestamp":"2025-03-01T00:00:00Z"}}"#,
            );
            let qualified = entry(
                b"key-qualified",
                "qualified-log",
                r#"{"qualified":{"timestamp":"2024-06-01T00:00:00Z"}}"#,
            );
            let pending = entry(
                b"key-pending",
                "pending-log",
                r#"{"pending":{"timestamp":"2024-02-01T00:00:00Z"}}"#,
            );
            let rejected = entry(
                b"key-rejected",
                "rejected-log",
                r#"{"rejected":{"timestamp":"2024-05-01T00:00:00Z"}}"#,
            );

            alloc::format!(
                r#"{{"operators":[{{"name":"test","logs":[{usable},{readonly},{retired},{qualified},{pending},{rejected}]}}]}}"#
            )
        }

        #[test]
        fn filters_rejected_and_pending_logs() {
            let json = synthetic_log_list_json();
            let list = CtLogList::from_google_log_list_json(&json).unwrap();
            // 6 logs in the JSON, but rejected + pending are filtered out → 4
            assert_eq!(list.len(), 4);

            // Verify the four expected logs are present by description.
            let descriptions: alloc::vec::Vec<_> =
                list.iter().map(|l| l.description.as_str()).collect();
            assert!(descriptions.contains(&"usable-log"));
            assert!(descriptions.contains(&"readonly-log"));
            assert!(descriptions.contains(&"retired-log"));
            assert!(descriptions.contains(&"qualified-log"));
            // Verify the two excluded logs are absent.
            assert!(!descriptions.contains(&"pending-log"));
            assert!(!descriptions.contains(&"rejected-log"));
        }

        #[test]
        fn readonly_timestamp_stored_as_retired_at_ms() {
            let json = synthetic_log_list_json();
            let list = CtLogList::from_google_log_list_json(&json).unwrap();
            let readonly_log = list
                .iter()
                .find(|l| l.description == "readonly-log")
                .unwrap();
            // 2025-06-01T00:00:00Z = 1748736000000 ms
            // Oracle: python3 -c "import datetime; print(int(datetime.datetime(2025,6,1,tzinfo=datetime.timezone.utc).timestamp()*1000))"
            assert_eq!(readonly_log.retired_at_ms, Some(1_748_736_000_000));
            // Lower bound is unknown (the schema carries only the
            // current state), so the window is open below.
            assert_eq!(readonly_log.usable_from, UsableFrom::Unrecorded);
        }

        #[test]
        fn retired_log_window_open_below_closed_at_retirement() {
            let json = synthetic_log_list_json();
            let list = CtLogList::from_google_log_list_json(&json).unwrap();
            let retired_log = list
                .iter()
                .find(|l| l.description == "retired-log")
                .unwrap();
            // 2025-03-01T00:00:00Z = 1740787200000 ms
            // Oracle: python3 -c "import datetime; print(int(datetime.datetime(2025,3,1,tzinfo=datetime.timezone.utc).timestamp()*1000))"
            assert_eq!(retired_log.retired_at_ms, Some(1_740_787_200_000));
            assert_eq!(retired_log.usable_from, UsableFrom::Unrecorded);
        }

        #[test]
        fn usable_log_has_usable_from_ms() {
            let json = synthetic_log_list_json();
            let list = CtLogList::from_google_log_list_json(&json).unwrap();
            let usable_log = list.iter().find(|l| l.description == "usable-log").unwrap();
            // 2024-01-01T00:00:00Z = 1704067200000 ms
            // Oracle: python3 -c "import datetime; print(int(datetime.datetime(2024,1,1,tzinfo=datetime.timezone.utc).timestamp()*1000))"
            assert_eq!(usable_log.usable_from, UsableFrom::At(1_704_067_200_000));
            assert_eq!(usable_log.retired_at_ms, None);
        }
    }
}

// ---------------------------------------------------------------------------
// serde for CtLogList
// ---------------------------------------------------------------------------

/// `CtLogList` serializes as a plain sequence of [`CtLog`], not as the map
/// it stores internally.
///
/// Two reasons, and the second is the one that matters.
///
/// The map key is redundant: it *is* `SHA-256(key_der)` of the value it is
/// filed under, so writing it would store the same bytes twice and invite
/// the two copies to disagree.
///
/// More importantly, the round trip has to re-run the check.
/// [`CtLogList::insert`] enforces RFC 6962 §3.2 — `log_id ==
/// SHA-256(key_der)` — and rejects a mismatch as a corrupted source. A
/// plain `#[derive(Deserialize)]` on the struct would fill the `BTreeMap`
/// field directly and walk straight past that. The result would be a list
/// whose entries are filed under keys that do not match them, and since
/// [`CtLogList::get`] is how a caller maps a parsed SCT back to a trusted
/// log key, that means verifying an SCT against the wrong key — exactly
/// what the check exists to prevent.
///
/// Persisting a log list and reloading it is the use case this serde
/// support is for, so it is also precisely the path where the check must
/// run again.
#[cfg(feature = "serde")]
impl From<CtLogList> for alloc::vec::Vec<CtLog> {
    fn from(list: CtLogList) -> Self {
        list.logs.into_values().collect()
    }
}

/// Rebuilds the list through [`CtLogList::insert`], so a deserialized list
/// is held to the same RFC 6962 §3.2 consistency check as one built by hand
/// or parsed from Google's log list JSON.
///
/// # Errors
///
/// Returns [`Error::ParseError`] if any entry's `log_id` does not match
/// `SHA-256(key_der)`.
#[cfg(feature = "serde")]
impl TryFrom<alloc::vec::Vec<CtLog>> for CtLogList {
    type Error = crate::Error;

    fn try_from(logs: alloc::vec::Vec<CtLog>) -> Result<Self> {
        let mut list = Self::new();
        for log in logs {
            list.insert(log)?;
        }
        Ok(list)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // `vec!` explicitly, not from std's prelude: this crate is `no_std`
    // unless the `std` feature is on, and these tests build under
    // `--no-default-features --features log-list`.
    use alloc::vec;

    /// SHA-256 of a known SubjectPublicKeyInfo blob. We use a tiny made-up
    /// DER (not a real log key — these unit tests don't need a real one).
    /// The point is to exercise the consistency check.
    fn dummy_log(key_der: Vec<u8>) -> CtLog {
        let log_id: [u8; 32] = Sha256::digest(&key_der).into();
        CtLog {
            log_id,
            key_der,
            description: "test".into(),
            url: "http://example.com/ct/".into(),
            usable_from: UsableFrom::Never,
            retired_at_ms: None,
        }
    }

    #[test]
    fn insert_and_get() {
        let mut list = CtLogList::new();
        assert!(list.is_empty());
        let log = dummy_log(b"fake key der".to_vec());
        let log_id = log.log_id;
        list.insert(log.clone()).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list.get(&log_id), Some(&log));
        assert_eq!(list.get(&[0u8; 32]), None);
    }

    /// `AGENTS.md` non-negotiable #6's reason for wanting `PartialEq`:
    /// a caller asking whether the log list changed since it cached a
    /// verdict. See PKIX-q74z.8.
    #[test]
    fn log_lists_compare_by_content_not_insertion_order() {
        let a = dummy_log(b"key one".to_vec());
        let b = dummy_log(b"key two".to_vec());
        assert_ne!(a, b, "fixtures must differ for the test to mean anything");

        let mut forwards = CtLogList::new();
        forwards.insert(a.clone()).unwrap();
        forwards.insert(b.clone()).unwrap();

        let mut backwards = CtLogList::new();
        backwards.insert(b).unwrap();
        backwards.insert(a.clone()).unwrap();

        // The question a cache asks: same logs, so same list, whatever
        // order they arrived in.
        assert_eq!(forwards, backwards);

        // And a list that lost a log is not equal to one that has it.
        let mut partial = CtLogList::new();
        partial.insert(a).unwrap();
        assert_ne!(forwards, partial);
        assert_ne!(CtLogList::new(), partial);
    }

    /// `try_extend` promises all-or-nothing. A merge that applied the
    /// good entries and reported failure would leave a caller holding
    /// a list it did not describe. See PKIX-ppbr.34.
    #[test]
    fn try_extend_applies_everything_or_nothing() {
        let good = dummy_log(b"key one".to_vec());
        let also_good = dummy_log(b"key two".to_vec());
        let bad = CtLog {
            log_id: [0u8; 32], // not SHA-256 of key_der
            key_der: b"key three".to_vec(),
            description: "bad".into(),
            url: "http://example.com/ct/".into(),
            usable_from: UsableFrom::Never,
            retired_at_ms: None,
        };

        // The bad entry is last, so a naive loop would have stored the
        // two good ones before noticing.
        let mut list = CtLogList::new();
        assert_eq!(
            list.try_extend(vec![good.clone(), also_good.clone(), bad.clone()]),
            Err(Error::ParseError)
        );
        assert!(list.is_empty(), "a rejected merge must store nothing");

        // And first, so the failure is not merely order-dependent.
        assert_eq!(
            list.try_extend(vec![bad, good.clone(), also_good.clone()]),
            Err(Error::ParseError)
        );
        assert!(list.is_empty());

        // The same input without the bad entry goes in whole.
        list.try_extend(vec![good, also_good]).unwrap();
        assert_eq!(list.len(), 2);
    }

    #[test]
    fn remove_clear_and_contains() {
        let log = dummy_log(b"fake key der".to_vec());
        let log_id = log.log_id;
        let mut list = CtLogList::new();
        list.insert(log.clone()).unwrap();

        assert!(list.contains_log_id(&log_id));
        assert!(!list.contains_log_id(&[0u8; 32]));

        assert_eq!(list.remove(&log_id), Some(log));
        assert!(!list.contains_log_id(&log_id));
        assert_eq!(list.remove(&log_id), None, "removing twice is not an error");

        let second = dummy_log(b"another key".to_vec());
        list.insert(second).unwrap();
        list.clear();
        assert_eq!(list, CtLogList::new(), "clear leaves what new() makes");
    }

    /// The narrow alternative to `iter_mut`: the two fields that can be
    /// refreshed without invalidating the `log_id` the map is keyed by.
    #[test]
    fn set_window_updates_metadata_and_reports_absence() {
        let log = dummy_log(b"fake key der".to_vec());
        let log_id = log.log_id;
        let key_before = log.key_der.clone();
        let mut list = CtLogList::new();
        list.insert(log).unwrap();

        assert!(list.set_window(
            &log_id,
            UsableFrom::At(1_700_000_000_000),
            Some(1_800_000_000_000)
        ));
        let updated = list.get(&log_id).expect("still present under the same key");
        assert_eq!(updated.usable_from, UsableFrom::At(1_700_000_000_000));
        assert_eq!(updated.retired_at_ms, Some(1_800_000_000_000));
        assert_eq!(updated.key_der, key_before, "the key is not touched");

        assert!(!list.set_window(&[0u8; 32], UsableFrom::Never, None));
    }

    #[test]
    fn into_iterator_both_forms() {
        let a = dummy_log(b"key one".to_vec());
        let b = dummy_log(b"key two".to_vec());
        let mut list = CtLogList::new();
        list.insert(a).unwrap();
        list.insert(b).unwrap();

        assert_eq!((&list).into_iter().count(), 2, "for log in &list");
        assert_eq!(list.into_iter().count(), 2, "for log in list");
    }

    #[test]
    fn rejects_log_id_mismatch() {
        let mut list = CtLogList::new();
        let bad = CtLog {
            log_id: [0u8; 32], // not SHA-256 of key_der
            key_der: b"fake key der".to_vec(),
            description: "test".into(),
            url: "http://example.com/ct/".into(),
            usable_from: UsableFrom::Never,
            retired_at_ms: None,
        };
        assert_eq!(list.insert(bad), Err(Error::ParseError));
        assert!(list.is_empty());
    }

    #[test]
    fn iter_visits_all_in_log_id_order() {
        let mut list = CtLogList::new();
        list.insert(dummy_log(b"key1".to_vec())).unwrap();
        list.insert(dummy_log(b"key2".to_vec())).unwrap();
        list.insert(dummy_log(b"key3".to_vec())).unwrap();
        let collected: Vec<_> = list.iter().map(|l| l.key_der.clone()).collect();
        assert_eq!(collected.len(), 3);
        // Ordering is by log_id, which is unrelated to key_der content;
        // we just assert all three are present.
        assert!(collected.contains(&b"key1".to_vec()));
        assert!(collected.contains(&b"key2".to_vec()));
        assert!(collected.contains(&b"key3".to_vec()));
    }
}
