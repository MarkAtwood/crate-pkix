//! Deterministic key material for the chain generator (PKIX-mg8u).
//!
//! Every generated certificate needs a signature that verifies, so the
//! generator has to sign as it builds. That raises two questions this
//! module answers: where the keys come from, and whether a generated
//! chain is reproducible.
//!
//! Reproducibility is the harder requirement, and it is why the keys are
//! not random. A property-based run that finds a disagreement is worth
//! nothing unless the chain can be rebuilt from the seed that produced
//! it, and a freshly generated key would make every rebuild a different
//! certificate. So the pool is a fixed sequence derived from a fixed
//! string, identical on every machine and every run, and a spec names a
//! key by index. ECDSA signing here is RFC 6979 deterministic as well,
//! so a spec plus this pool is a byte-identical certificate.
//!
//! The keys are P-256 because that is what every oracle in this harness
//! can verify without a feature flag: `pkix-path`'s default features
//! include `p256`, `webpki` supports it unconditionally, and OpenSSL and
//! pyca have supported it for a decade. A generator whose chains some
//! oracles cannot read would turn a verdict disagreement into an
//! abstention, which is the one outcome that teaches nothing.
//!
//! # These are not secrets
//!
//! The private keys are derived from a constant. Anyone reading this file
//! can reconstruct every one of them. That is the point -- they exist to
//! make test fixtures verifiable -- and it also means nothing produced
//! here may ever be used outside the harness. The certificates are not
//! trustworthy and the keys are not private.

use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest as _, Sha256};
use signature::Signer as _;
use spki::EncodePublicKey as _;

/// Number of keys in the pool.
///
/// Eight is enough for every shape the generator builds: the longest
/// chain it emits is shorter than that, and the cases that need two
/// certificates to share a key (cross-signing) or to differ only by key
/// (a self-issued link) ask for fewer keys than certificates rather than
/// more. A spec naming a key beyond the pool is a spec bug, and
/// [`KeyPool::signing_key`] says so rather than wrapping the index,
/// because wrapping would silently turn two distinct keys in a spec into
/// one and quietly change what the chain tests.
pub const POOL_SIZE: usize = 8;

/// The string the pool is derived from. Changing it changes every
/// generated certificate, so it is a constant rather than a parameter.
const SEED: &[u8] = b"pkix-difftest deterministic key pool v1";

/// A fixed set of P-256 keys, addressed by index.
///
/// Construction derives all [`POOL_SIZE`] keys, which costs eight scalar
/// multiplications. Build it once per run and share it; the type is
/// [`Clone`] but cloning copies the keys rather than re-deriving them.
#[derive(Clone, Debug)]
pub struct KeyPool {
    keys: Vec<SigningKey>,
}

impl Default for KeyPool {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyPool {
    /// Derives the pool. Deterministic: the same keys on every run.
    ///
    /// Each scalar is `SHA-256(SEED || index)`, re-hashed if it does not
    /// land in `[1, n)`. The retry is not dead code on principle -- a
    /// SHA-256 output exceeds the P-256 group order with probability
    /// about 2^-32, so it will not happen for these eight indices -- but
    /// a loop that cannot run is still better than an `expect` that
    /// could fire, and the loop keeps derivation total.
    #[must_use]
    pub fn new() -> Self {
        let mut keys = Vec::with_capacity(POOL_SIZE);
        for index in 0..POOL_SIZE {
            let mut digest = Sha256::new();
            digest.update(SEED);
            digest.update(u64::try_from(index).unwrap_or(0).to_be_bytes());
            let mut scalar = digest.finalize();
            loop {
                match SigningKey::from_bytes(&scalar) {
                    Ok(key) => {
                        keys.push(key);
                        break;
                    }
                    Err(_) => scalar = Sha256::digest(scalar),
                }
            }
        }
        Self { keys }
    }

    /// The signing key at `index`.
    ///
    /// # Panics
    ///
    /// If `index >= POOL_SIZE`. A spec names keys by index, and an index
    /// outside the pool is a bug in the spec rather than a condition a
    /// caller can recover from -- see [`POOL_SIZE`] for why this does
    /// not wrap instead.
    #[must_use]
    pub fn signing_key(&self, index: usize) -> &SigningKey {
        self.keys
            .get(index)
            .unwrap_or_else(|| panic!("key index {index} is outside the pool of {POOL_SIZE}"))
    }

    /// DER-encoded `SubjectPublicKeyInfo` for the key at `index`.
    ///
    /// # Panics
    ///
    /// If `index` is outside the pool, per [`signing_key`]. Encoding
    /// itself cannot fail for a P-256 public key: the point is on the
    /// curve by construction and the encoding is fixed-size.
    ///
    /// [`signing_key`]: Self::signing_key
    #[must_use]
    pub fn spki_der(&self, index: usize) -> Vec<u8> {
        self.signing_key(index)
            .verifying_key()
            .to_public_key_der()
            .expect("a P-256 public key should encode as SubjectPublicKeyInfo")
            .as_bytes()
            .to_vec()
    }

    /// Signs `message` with the key at `index`, returning DER-encoded
    /// `ECDSA-Sig-Value` (RFC 5480 §2.1, the form that goes in a
    /// certificate's `signatureValue`).
    ///
    /// SHA-256 is applied internally, so `message` is the TBS encoding
    /// rather than a digest. The signature is RFC 6979 deterministic,
    /// which is what makes a spec reproduce byte-for-byte.
    ///
    /// # Panics
    ///
    /// If `index` is outside the pool, per [`signing_key`].
    ///
    /// [`signing_key`]: Self::signing_key
    #[must_use]
    pub fn sign(&self, index: usize, message: &[u8]) -> Vec<u8> {
        let signature: Signature = self.signing_key(index).sign(message);
        signature.to_der().as_bytes().to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::{KeyPool, POOL_SIZE};

    /// The property the whole module exists for. If two pools disagreed,
    /// a proptest failure could not be replayed and a committed fixture
    /// could not be regenerated.
    #[test]
    fn the_pool_is_the_same_on_every_construction() {
        let a = KeyPool::new();
        let b = KeyPool::new();
        for index in 0..POOL_SIZE {
            assert_eq!(
                a.spki_der(index),
                b.spki_der(index),
                "key {index} differed between two pools"
            );
            assert_eq!(
                a.sign(index, b"message"),
                b.sign(index, b"message"),
                "signatures from key {index} differed, so ECDSA is not deterministic here"
            );
        }
    }

    /// Distinct indices must be distinct keys, or a spec that asks for
    /// two issuers would silently get one and the chain would not test
    /// what it says.
    #[test]
    fn distinct_indices_are_distinct_keys() {
        let pool = KeyPool::new();
        let mut seen: Vec<Vec<u8>> = Vec::new();
        for index in 0..POOL_SIZE {
            let spki = pool.spki_der(index);
            assert!(
                !seen.contains(&spki),
                "key {index} duplicates an earlier key in the pool"
            );
            seen.push(spki);
        }
    }

    #[test]
    #[should_panic(expected = "outside the pool")]
    fn an_index_past_the_pool_panics_rather_than_wrapping() {
        let _ = KeyPool::new().spki_der(POOL_SIZE);
    }
}
