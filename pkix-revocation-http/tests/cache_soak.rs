#![cfg(any(feature = "crl", feature = "ocsp"))]
//! The deterministic soak PKIX-77k9.3's acceptance criterion asks for.
//!
//! No network, no sleeping, no wall clock: every instant is a value the
//! test chooses. The original criterion wanted a multi-hour run, which
//! would have hunted by waiting. A controlled clock forces the same
//! states in milliseconds, and forces them on every commit rather than
//! whenever someone remembers to run it.
//!
//! # What this adds over the per-item tests
//!
//! Each `cr8` fix already has its own test, and those prove the
//! mechanisms work once:
//!
//! | fix | mechanism | proved by |
//! |---|---|---|
//! | cr8.4 | stale-over-fresh rejected | `the_default_guarded_inserts_reject_a_rollback_and_a_staler_response` |
//! | cr8.5 | expired entries reclaimable | `prune_expired_reclaims_exactly_the_entries_that_can_no_longer_be_served` |
//! | cr8.2 | poisoned locks recovered | `a_poisoned_cache_still_stores_and_serves_entries` |
//! | cr8.6 | clock advance observed | `a_clock_driven_fetcher_sees_the_crl_expire` |
//!
//! What none of them does is run the mechanisms *repeatedly*. A leak
//! that drops an entry from one index and not another, or a guard that
//! admits one stale write in a hundred, survives a test that inserts
//! four entries and prunes once. These tests cycle.
//!
//! # Why assertions are on the cache's own accounting
//!
//! `InMemoryCache::len` and `prune_expired`'s return count, never
//! process RSS. RSS is allocator behaviour: it does not fall when a
//! `HashMap` releases entries, it moves for reasons unrelated to this
//! crate, and a test asserting on it fails in CI for reasons nobody can
//! reproduce. The question worth asking is whether the cache still
//! *holds* what it should, which is a number it can be asked for.
//!
//! # The feature gate above
//!
//! The cache types are gated behind `crl` or `ocsp`, and this crate's
//! default feature set is empty, so without the gate this target does
//! not compile for a default-features consumer. A workspace
//! `--all-features` run cannot see that; CI's "default features (what a
//! consumer gets)" job can, and did. `cache_public_api.rs` carries the
//! same gate for the same types -- this file was written without it.

use std::time::{Duration, SystemTime};

use pkix_revocation_http::{
    CachedCrl, CachedOcspResponse, CrlCacheKey, InMemoryCache, OcspCacheKey, RevocationCache,
};

fn at(s: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(s)
}

fn crl_key(n: usize) -> CrlCacheKey {
    CrlCacheKey {
        issuer_dn_der: vec![(n % 251) as u8, (n / 251) as u8],
        distribution_point_uri: Some(format!("http://crl.test/{n}.crl")),
    }
}

fn ocsp_key(n: usize) -> OcspCacheKey {
    OcspCacheKey {
        cert_serial: vec![(n % 97) as u8, (n / 97) as u8],
        issuer_key_hash: vec![(n % 251) as u8; 32],
        responder_url: format!("http://ocsp.test/{n}"),
    }
}

/// Rotate a full generation of entries past expiry, many times over, and
/// assert the cache comes back to its floor on every cycle.
///
/// The leak this is shaped to catch: an entry reclaimed from one index
/// but retained in another would make the floor climb by a constant each
/// generation. One generation cannot see that; twenty can.
#[test]
fn rotating_generations_past_expiry_returns_the_cache_to_its_floor() {
    const GENERATIONS: u64 = 20;
    const PER_GENERATION: usize = 50;

    let cache = InMemoryCache::new();
    let mut floors = Vec::new();

    for era in 0..GENERATIONS {
        // Each generation lives in its own window, so the previous one
        // is unambiguously expired by the time this one is inserted.
        let born = at(1_000_000 + era * 1_000);
        let dies = at(1_000_000 + era * 1_000 + 500);

        for n in 0..PER_GENERATION {
            // Keys are per-generation, which is the hard case: reusing
            // keys would let an overwrite hide a leak.
            let id = (era as usize) * PER_GENERATION + n;
            cache.put_crl(
                crl_key(id),
                CachedCrl::new(None, born, Some(dies), vec![0xAA; 16]),
            );
            cache.put_ocsp(
                ocsp_key(id),
                CachedOcspResponse::new(born, born, Some(dies), vec![0xBB; 16]),
            );
        }

        assert_eq!(
            cache.len(),
            PER_GENERATION * 2,
            "generation {era} should be the only thing held before pruning"
        );

        // Advance past this generation's death and reclaim.
        let reclaimed = cache.prune_expired(at(1_000_000 + era * 1_000 + 501));
        assert_eq!(
            reclaimed,
            PER_GENERATION * 2,
            "generation {era}: every entry was expired, so every entry \
             should have been reclaimed"
        );

        floors.push(cache.len());
    }

    // The floor is the whole point: it must be the same number every
    // time, not merely small.
    assert!(
        floors.iter().all(|&f| f == 0),
        "the cache must return to empty after each generation expires; \
         floors were {floors:?}, and a climbing floor is the leak this \
         test exists to find"
    );
}

/// A generation that is still live must survive a prune aimed at the one
/// before it. The mirror of the test above: proving entries go away is
/// only half of bounded memory, and a cache that discarded everything
/// would pass that half.
#[test]
fn pruning_one_generation_does_not_disturb_the_next() {
    let cache = InMemoryCache::new();

    for n in 0..30 {
        cache.put_crl(
            crl_key(n),
            CachedCrl::new(None, at(1_000), Some(at(2_000)), vec![0x01; 8]),
        );
    }
    for n in 100..130 {
        cache.put_crl(
            crl_key(n),
            CachedCrl::new(None, at(1_500), Some(at(9_000)), vec![0x02; 8]),
        );
    }
    assert_eq!(cache.len(), 60);

    let reclaimed = cache.prune_expired(at(2_001));
    assert_eq!(reclaimed, 30, "only the first generation had expired");
    assert_eq!(cache.len(), 30, "the live generation must still be held");

    for n in 100..130 {
        assert!(
            cache.get_crl(&crl_key(n)).is_some(),
            "entry {n} was live and must still be served"
        );
    }
}

/// The stale-over-fresh guard, run under sustained interleaving rather
/// than once.
///
/// cr8.4 was a cached OCSP fetcher able to store a stale response over a
/// fresh one. The existing test proves one stale write is refused; this
/// alternates fresh and stale writes many times and asserts the cache
/// never regresses, because a guard that admitted one write in a hundred
/// would read as correct in a single-shot test.
#[test]
fn interleaved_stale_writes_never_displace_a_fresher_entry() {
    let cache = InMemoryCache::new();
    let key = ocsp_key(7);

    // The fresh entry every stale write below will attempt to displace.
    let fresh_this = at(5_000);
    cache.put_ocsp(
        key.clone(),
        CachedOcspResponse::new(at(4_900), fresh_this, Some(at(9_000)), vec![0xFF; 4]),
    );

    let mut refusals = 0usize;
    for i in 1..=100u64 {
        // Each attempt is staler than the one before, and all are
        // staler than what is held.
        let staler = CachedOcspResponse::new(
            at(4_900 - i * 10),
            at(5_000 - i * 10),
            Some(at(9_000)),
            vec![i as u8; 4],
        );
        if !cache.put_ocsp_unless_staler(key.clone(), staler) {
            refusals += 1;
        }
        let held = cache.get_ocsp(&key).expect("the fresh entry is still held");
        assert_eq!(
            held.this_update(),
            fresh_this,
            "attempt {i} displaced the fresher entry"
        );
        assert_eq!(
            held.bytes(),
            &[0xFF; 4],
            "attempt {i} overwrote the payload"
        );
    }

    assert_eq!(
        refusals, 100,
        "every one of the hundred staler writes should have been refused"
    );
}
