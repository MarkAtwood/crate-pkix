//! `CachingTlsaResolver`: TTL expiry, the no-cache policies, and the cap.
//!
//! Every test drives an injected clock rather than sleeping. That is not
//! only faster: expiry is a comparison against an absolute instant, so
//! stepping a counter lets each test assert the answer on *both* sides of
//! a boundary, which a real clock can only approximate from one side.
//!
//! The inner resolver counts calls, because almost every claim here is
//! really a claim about whether the inner resolver was consulted.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use async_trait::async_trait;
use pkix_dane::{
    DaneError, DnssecStatus, TlsaMatchingType, TlsaName, TlsaProtocol, TlsaRecord, TlsaResponse,
    TlsaSelector, TlsaUsage,
};
use pkix_dane_resolver::{AsyncTlsaResolver, CachingTlsaResolver};

/// A resolver that returns a fixed response and counts how often it is asked.
struct Counting {
    response: TlsaResponse,
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl AsyncTlsaResolver for Counting {
    async fn resolve(&self, _name: &TlsaName) -> std::result::Result<TlsaResponse, DaneError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.response.clone())
    }
}

/// A clock the test moves by hand.
#[derive(Clone)]
struct TestClock(Arc<AtomicU64>);

impl TestClock {
    fn new(at: u64) -> Self {
        Self(Arc::new(AtomicU64::new(at)))
    }
    fn set(&self, at: u64) {
        self.0.store(at, Ordering::SeqCst);
    }
    fn reader(&self) -> impl Fn() -> u64 + Send + Sync + use<> {
        let inner = Arc::clone(&self.0);
        move || inner.load(Ordering::SeqCst)
    }
}

fn name() -> TlsaName {
    TlsaName::new(443, &TlsaProtocol::Tcp, "example.com").expect("valid name")
}

/// A usable record, so the response is a realistic positive answer.
fn record() -> TlsaRecord {
    // DANE-EE / SPKI / SHA2-256, with a 32-byte digest.
    TlsaRecord::new(
        TlsaUsage::DaneEe,
        TlsaSelector::Spki,
        TlsaMatchingType::Sha256,
        vec![0xAB; 32],
    )
}

fn harness(
    response: TlsaResponse,
    max_entries: usize,
    clock: &TestClock,
) -> (
    CachingTlsaResolver<Counting, impl Fn() -> u64 + Send + Sync + use<>>,
    Arc<AtomicUsize>,
) {
    let calls = Arc::new(AtomicUsize::new(0));
    let inner = Counting {
        response,
        calls: Arc::clone(&calls),
    };
    (
        CachingTlsaResolver::new(inner, max_entries, clock.reader()),
        calls,
    )
}

/// A second lookup inside the TTL is served from the cache; one after it
/// is not. Both sides of the boundary, and the boundary itself.
///
/// The entry is usable while `now < expires_at`, so at exactly
/// `start + ttl` it is already gone. That is the direction RFC 6698 §8.2
/// requires: an off-by-one that kept it would serve a record DNS had
/// stopped vouching for.
#[tokio::test]
async fn an_entry_is_served_until_its_ttl_elapses_and_not_after() {
    let clock = TestClock::new(1_000);
    let response = TlsaResponse::new_with_ttl(vec![record()], DnssecStatus::Secure, 300);
    let (cache, calls) = harness(response, 8, &clock);

    cache.resolve(&name()).await.expect("first lookup");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "first lookup must go out");

    // Inside the TTL.
    cache.resolve(&name()).await.expect("cached lookup");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "second must be cached");

    // One second before expiry: still cached.
    clock.set(1_000 + 299);
    cache.resolve(&name()).await.expect("still live");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "299s in, still cached");

    // Exactly at expiry: gone.
    clock.set(1_000 + 300);
    cache.resolve(&name()).await.expect("refetch");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "at start+ttl the entry must be expired, not live"
    );
}

/// A `Bogus` answer is never stored, so every attempt re-queries.
///
/// Caching it would let one transient validation failure keep failing
/// after its cause was fixed.
#[tokio::test]
async fn a_bogus_answer_is_never_cached() {
    let clock = TestClock::new(0);
    let response = TlsaResponse::new_with_ttl(vec![record()], DnssecStatus::Bogus, 3_600);
    let (cache, calls) = harness(response, 8, &clock);

    for _ in 0..3 {
        cache.resolve(&name()).await.expect("lookup");
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        3,
        "Bogus must not be cached even with a long TTL"
    );
    assert!(cache.is_empty(), "Bogus must not occupy a cache slot");
}

/// Nor is `Indeterminate`: it is the absence of a determination.
#[tokio::test]
async fn an_indeterminate_answer_is_never_cached() {
    let clock = TestClock::new(0);
    let response = TlsaResponse::new_with_ttl(vec![record()], DnssecStatus::Indeterminate, 3_600);
    let (cache, calls) = harness(response, 8, &clock);

    cache.resolve(&name()).await.expect("first");
    cache.resolve(&name()).await.expect("second");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(cache.is_empty());
}

/// An answer with no TTL is not cached, which is the whole reason
/// `TlsaResponse::new` and `new_with_ttl` are separate constructors.
#[tokio::test]
async fn an_answer_with_no_ttl_is_never_cached() {
    let clock = TestClock::new(0);
    // `new`, not `new_with_ttl`: no TTL reported.
    let response = TlsaResponse::new(vec![record()], DnssecStatus::Secure);
    let (cache, calls) = harness(response, 8, &clock);

    cache.resolve(&name()).await.expect("first");
    cache.resolve(&name()).await.expect("second");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "no TTL means no expiry to honour, so no caching"
    );
    assert!(cache.is_empty());
}

/// A zero TTL is DNS for "this answer is for this transaction only".
///
/// Treated as uncacheable rather than as an entry that expires instantly,
/// so it never occupies a slot under the cap.
#[tokio::test]
async fn a_zero_ttl_is_not_cached() {
    let clock = TestClock::new(0);
    let response = TlsaResponse::new_with_ttl(vec![record()], DnssecStatus::Secure, 0);
    let (cache, calls) = harness(response, 8, &clock);

    cache.resolve(&name()).await.expect("first");
    cache.resolve(&name()).await.expect("second");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(cache.is_empty(), "a zero-TTL answer must not take a slot");
}

/// An `Insecure` answer is cached: unsigned, but DNS still gave it a TTL.
#[tokio::test]
async fn an_insecure_answer_is_cached() {
    let clock = TestClock::new(0);
    let response = TlsaResponse::new_with_ttl(vec![record()], DnssecStatus::Insecure, 600);
    let (cache, calls) = harness(response, 8, &clock);

    cache.resolve(&name()).await.expect("first");
    cache.resolve(&name()).await.expect("second");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "Insecure is still an answer"
    );
}

/// The cap is a hard bound: inserting past it evicts rather than grows.
#[tokio::test]
async fn the_cache_never_exceeds_its_cap() {
    let clock = TestClock::new(0);
    let response = TlsaResponse::new_with_ttl(vec![record()], DnssecStatus::Secure, 3_600);
    let (cache, _calls) = harness(response, 3, &clock);

    for port in 1u16..=10 {
        let n = TlsaName::new(port, &TlsaProtocol::Tcp, "example.com").expect("valid name");
        cache.resolve(&n).await.expect("lookup");
        assert!(
            cache.len() <= 3,
            "cap exceeded at port {port}: {} entries",
            cache.len()
        );
    }
    assert_eq!(cache.len(), 3, "cap should be reached and held");
}

/// `max_entries` of 0 disables caching while leaving the wrapper in place.
#[tokio::test]
async fn a_zero_cap_disables_caching() {
    let clock = TestClock::new(0);
    let response = TlsaResponse::new_with_ttl(vec![record()], DnssecStatus::Secure, 3_600);
    let (cache, calls) = harness(response, 0, &clock);

    cache.resolve(&name()).await.expect("first");
    cache.resolve(&name()).await.expect("second");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(cache.is_empty());
}

/// A clock that steps backwards does not resurrect an expired entry.
///
/// Expiry compares against a stored absolute instant, so going backwards
/// can only keep entries alive longer -- never un-expire one already
/// dropped, because passing an expired entry removes it.
#[tokio::test]
async fn a_backwards_clock_does_not_resurrect_an_expired_entry() {
    let clock = TestClock::new(1_000);
    let response = TlsaResponse::new_with_ttl(vec![record()], DnssecStatus::Secure, 100);
    let (cache, calls) = harness(response, 8, &clock);

    cache.resolve(&name()).await.expect("first");
    clock.set(2_000); // well past expiry
    cache.resolve(&name()).await.expect("refetch");
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // Back before the original expiry. The refetched entry is live from
    // 2_000, so this is also inside *its* TTL -- the point is that no
    // third lookup resurrects the first entry's contents.
    clock.set(1_050);
    cache.resolve(&name()).await.expect("after the step back");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "the live entry is served; nothing is resurrected"
    );
}
