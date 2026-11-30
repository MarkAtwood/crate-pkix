//! A TTL-honouring cache in front of any [`AsyncTlsaResolver`].
//!
//! # Read [RFC 6698 §8.2][c] before using this
//!
//! That section's first instruction is not to do this:
//!
//! > implementations SHOULD rely on their DNS resolver for confirmation
//! > of an association between a TLSA record and a DNS name, rather than
//! > caching the result of previous domain name lookups. Many platforms
//! > already can cache domain name lookups locally when appropriate, and
//! > they SHOULD be configured to do so.
//!
//! A platform resolver already caches, and hickory's own response cache
//! applies underneath [`HickoryTlsaResolver`][super::HickoryTlsaResolver].
//! So this wrapper is not here to make DANE work; it is here because a
//! caller who wants a cache at the [`TlsaResponse`] layer -- one they can
//! inspect, persist, or share between resolvers -- should not have to
//! write the TTL arithmetic themselves and get it wrong.
//!
//! The same section says what such a caller owes:
//!
//! > If implementations cache the results of domain name lookups in order
//! > to achieve a performance improvement, they MUST observe the TTL
//! > information reported by DNS. Implementations that fail to follow this
//! > rule could be spoofed or have access denied when a previously
//! > accessed server's TLSA record changes, such as during a certificate
//! > rollover.
//!
//! Every design decision below follows from that MUST, and RFC 7671 §13
//! names the failure it prevents: "clients that cache stale TLSA records
//! will fail to validate the certificate chain of the updated server".
//!
//! # What is cached, and what is not
//!
//! | response | cached | why |
//! |---|---|---|
//! | `Secure` with records and a TTL | yes | a signed answer with a stated lifetime |
//! | `Insecure` with records and a TTL | yes | unsigned, but still an answer DNS gave a TTL for |
//! | any response with no TTL | **no** | nothing to expire against, so the MUST cannot be met |
//! | `Bogus` | **no** | see below |
//! | `Indeterminate` | **no** | not a determination |
//! | authenticated denial | **no** in practice | an absence has no RRset TTL -- see below |
//!
//! **`Bogus` is never cached.** A `Bogus` verdict means validation
//! failed, which is a statement about the answer this lookup got rather
//! than about the name. Caching it would let one transient failure --- a
//! replayed RRSIG, a misconfigured zone midway through a rollover, a
//! middlebox rewriting responses --- keep failing for the TTL's length
//! after its cause was fixed. Not caching it costs a lookup per attempt
//! while an attack is sustained, which is the cheaper of the two
//! mistakes: the attack already denies service, and the cache would
//! extend that denial past the attack.
//!
//! **`Indeterminate` is never cached** for the same reason in weaker
//! form: it means no determination was reached, usually because
//! something transient got in the way. There is nothing to remember.
//!
//! **An authenticated denial is a durable fact and still is not cached,**
//! which deserves saying because it is the one entry in that table that
//! is a limitation rather than a decision. A `Secure` response with no
//! records is a signed statement that no TLSA record exists, and it is
//! exactly as cacheable in principle as a positive answer. But its
//! lifetime is the SOA minimum of the negative response, not an RRset
//! TTL --- there is no RRset --- and [`TlsaResponse`] carries no TTL for
//! it because `HickoryTlsaResolver` cannot surface one through hickory's
//! `Lookup`. So the no-TTL rule catches it, and a denial costs a lookup
//! every time. `PKIX-hv1t` holds the question of plumbing the SOA
//! minimum through.
//!
//! # The clock is the caller's
//!
//! [`CachingTlsaResolver`] takes a closure returning the current Unix
//! time rather than reading a clock itself. Two reasons, and the second
//! is the one that made it a closure rather than a `SystemTime` call:
//!
//! * This crate's entry in `scripts/os-surface-baseline.toml` allows
//!   `env` and nothing else. Calling `SystemTime::now` here would add a
//!   `clock` hazard to a crate that has none, and the hazard belongs to
//!   whoever decided to read the clock.
//! * Expiry is then testable without sleeping. The tests advance an
//!   `AtomicU64` and assert what the cache does on either side of an
//!   expiry boundary, which a real clock can only approximate.
//!
//! A caller wanting the system clock writes it themselves:
//!
//! ```no_run
//! # use pkix_dane_resolver::{CachingTlsaResolver, HickoryTlsaResolver};
//! # use std::time::{SystemTime, UNIX_EPOCH};
//! # fn example(inner: HickoryTlsaResolver) {
//! let cached = CachingTlsaResolver::new(inner, 256, || {
//!     SystemTime::now()
//!         .duration_since(UNIX_EPOCH)
//!         .map_or(0, |d| d.as_secs())
//! });
//! # let _ = cached;
//! # }
//! ```
//!
//! A clock that goes backwards cannot make an entry live again: expiry
//! compares against a stored absolute instant, so a backwards step
//! leaves entries unexpired for longer, never un-expires one that was
//! already served as expired. A clock that jumps forward expires
//! entries early, which is the safe direction.
//!
//! [c]: https://www.rfc-editor.org/rfc/rfc6698#section-8.2

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use pkix_dane::{DaneError, DnssecStatus, TlsaName, TlsaResponse};

use crate::AsyncTlsaResolver;

/// One cached answer and the instant it stops being usable.
#[derive(Clone, Debug)]
struct Entry {
    response: TlsaResponse,
    /// Unix seconds. The entry is usable while `now < expires_at_unix`.
    expires_at_unix: u64,
}

/// A TTL-honouring cache in front of any [`AsyncTlsaResolver`].
///
/// See the [module docs](self) for what is cached, what is not, and why
/// the clock is a constructor argument. Read [RFC 6698 §8.2][c] first:
/// it would rather you configured your platform resolver.
///
/// [c]: https://www.rfc-editor.org/rfc/rfc6698#section-8.2
#[derive(Debug)]
pub struct CachingTlsaResolver<R, C> {
    inner: R,
    clock: C,
    max_entries: usize,
    entries: Mutex<HashMap<TlsaName, Entry>>,
}

impl<R, C> CachingTlsaResolver<R, C>
where
    R: AsyncTlsaResolver,
    C: Fn() -> u64 + Send + Sync,
{
    /// Wraps `inner`, holding at most `max_entries` cached answers.
    ///
    /// `max_entries` is a hard cap, not a target. The keys are names the
    /// caller supplies, so an unbounded map is a memory-growth vector
    /// for a caller that validates many hosts; see
    /// [`insert`](Self::insert_bounded) for what happens at the cap.
    ///
    /// `max_entries` of 0 disables caching entirely while leaving the
    /// wrapper in place, which is a useful thing to be able to configure
    /// without changing the resolver a caller holds.
    pub fn new(inner: R, max_entries: usize, clock: C) -> Self {
        Self {
            inner,
            clock,
            max_entries,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// The wrapped resolver.
    pub const fn inner(&self) -> &R {
        &self.inner
    }

    /// How many entries are held right now, expired ones included.
    ///
    /// Expired entries are removed when their name is looked up again or
    /// when the cap forces a purge, so this counts storage rather than
    /// usable answers. Exposed for tests and for a caller reporting on
    /// their own memory use.
    ///
    /// # Panics
    ///
    /// If another thread panicked while holding the lock.
    pub fn len(&self) -> usize {
        self.entries.lock().unwrap().len()
    }

    /// Whether the cache holds nothing.
    ///
    /// # Panics
    ///
    /// If another thread panicked while holding the lock.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Drops every entry.
    ///
    /// # Panics
    ///
    /// If another thread panicked while holding the lock.
    pub fn clear(&self) {
        self.entries.lock().unwrap().clear();
    }

    /// Whether this response may be cached at all, and for how long.
    ///
    /// `None` means it may not. The module docs have the table; this is
    /// that table in code, and the two live in one place deliberately so
    /// a change to either is visible as a change to both.
    fn cacheable_for(response: &TlsaResponse) -> Option<u32> {
        // A TTL of 0 is DNS for "do not cache this", per RFC 1035's
        // "Zero values are interpreted to mean that the RR can only be
        // used for the transaction in progress". Treat it as
        // uncacheable rather than as an entry that expires instantly,
        // so it never occupies a slot under the cap.
        let ttl = response.ttl_secs().filter(|t| *t > 0)?;

        // Exhaustive rather than a predicate, so a new `DnssecStatus`
        // variant is a compile error here instead of silently landing
        // on the cacheable side of a negation.
        match response.dnssec() {
            DnssecStatus::Secure | DnssecStatus::Insecure => {}
            DnssecStatus::Bogus | DnssecStatus::Indeterminate => return None,
        }

        Some(ttl)
    }

    /// Store `response` under `name`, enforcing the cap.
    ///
    /// At the cap, expired entries are dropped first. If that frees
    /// nothing, the entry whose expiry is soonest is evicted --- it is
    /// the one with least remaining value, and choosing by expiry rather
    /// than by access time means no per-entry bookkeeping and no
    /// dependence on how the caller interleaves lookups.
    fn insert_bounded(&self, name: &TlsaName, response: TlsaResponse, now: u64, ttl: u32) {
        if self.max_entries == 0 {
            return;
        }
        let expires_at_unix = now.saturating_add(u64::from(ttl));
        let mut map = self.entries.lock().unwrap();

        if map.len() >= self.max_entries && !map.contains_key(name) {
            map.retain(|_, e| now < e.expires_at_unix);
            while map.len() >= self.max_entries {
                let Some(victim) = map
                    .iter()
                    .min_by_key(|(_, e)| e.expires_at_unix)
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                map.remove(&victim);
            }
        }

        map.insert(
            name.clone(),
            Entry {
                response,
                expires_at_unix,
            },
        );
    }
}

#[async_trait]
impl<R, C> AsyncTlsaResolver for CachingTlsaResolver<R, C>
where
    R: AsyncTlsaResolver,
    C: Fn() -> u64 + Send + Sync,
{
    async fn resolve(&self, name: &TlsaName) -> Result<TlsaResponse, DaneError> {
        let now = (self.clock)();

        // Serve a live entry, and drop an expired one as we pass it so a
        // name that stops being queried does not pin memory forever.
        {
            let mut map = self.entries.lock().unwrap();
            match map.get(name) {
                Some(entry) if now < entry.expires_at_unix => {
                    return Ok(entry.response.clone());
                }
                Some(_) => {
                    map.remove(name);
                }
                None => {}
            }
        }

        let response = self.inner.resolve(name).await?;
        if let Some(ttl) = Self::cacheable_for(&response) {
            self.insert_bounded(name, response.clone(), now, ttl);
        }
        Ok(response)
    }
}
