//! A [`SignatureVerifier`] backed by `ring`: the harness's second
//! signature implementation.
//!
//! # Why a second implementation at all
//!
//! `pkix-difftest` could already vary which of `pkix-path`'s crypto
//! features were enabled, and `PKIX-hbzo.2` deleted the baseline that
//! claimed to be a second configuration, because enabling a different
//! `RustCrypto` curve does not vary *who does the arithmetic*. Every
//! configuration was `RustCrypto`, so the failure this dimension exists to
//! find -- two implementations disagreeing about one signature -- could
//! not be observed at all.
//!
//! `ring` is BoringSSL-derived with hand-written assembly and shares no
//! code with `RustCrypto`. `PKIX-hbzo.4` filed this as wolfCrypt work
//! blocked on a C-library linkage; ring reaches the same goal with no
//! linkage, and was already in `Cargo.lock` transitively through
//! `hickory-resolver`. wolfCrypt remains worth adding as a third.
//!
//! # What this verifier deliberately does NOT support
//!
//! ring's algorithm set is a subset of `pkix-path`'s, and the gap is
//! wide: no P-521, no Brainpool, no GOST, no SM2, no Ed448, no Ed521, no
//! ML-DSA. **That is not a disagreement and must never be counted as
//! one.** Those return [`VerificationErrorKind::UnsupportedAlgorithm`]
//! or [`VerificationErrorKind::UnsupportedKey`], which is the vocabulary
//! `pkix-path` already has for "this verifier does not do that" as
//! distinct from [`VerificationErrorKind::InvalidSignature`], which is
//! "this signature is wrong". A differential that folded the two
//! together would report ring's missing curves as hundreds of
//! disagreements and drown the one that mattered.
//!
//! The overlap -- RSA PKCS#1 v1.5 and PSS over SHA-256/384/512, ECDSA on
//! P-256 and P-384, Ed25519 -- is the Web PKI set, which is where a
//! disagreement would matter most.
//!
//! # `FOR_LEGACY_USE_ONLY`, on purpose
//!
//! ring's mainstream RSA verifiers require a 2048-bit modulus. PKITS is
//! built on 1024-bit RSA, so against the stock constants this verifier
//! would answer `UnsupportedKey` for most of NIST's suite and compare
//! nothing. The `RSA_PKCS1_1024_8192_*_FOR_LEGACY_USE_ONLY` constants
//! exist for exactly this and are used here. This is a test harness
//! comparing arithmetic, not a policy layer: refusing a weak key is
//! `pkix-path`'s job and `ValidationPolicy`'s, and doing it here as well
//! would only hide the comparison.

use der::Decode as _;
use der::Encode as _;
use der::asn1::ObjectIdentifier;
use pkix_path::{SignatureVerifier, VerificationError, VerificationErrorKind};
use ring::signature;
use spki::{AlgorithmIdentifierRef, SubjectPublicKeyInfoRef};

// Signature algorithms.
const OID_RSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const OID_RSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
const OID_RSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
const OID_RSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
const OID_ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const OID_ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

// Key algorithms and curves.
const OID_RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");

// PSS parameter pieces.
const OID_MGF1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.8");
const OID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const OID_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const OID_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");

/// Verify signatures with `ring`.
///
/// See the module documentation: the supported set is narrower than
/// `pkix-path`'s on purpose, and the narrowness is reported as
/// `Unsupported*` rather than as a bad signature.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RingVerifier;

/// Which ring PSS verifier, if any, can express these `RSASSA-PSS`
/// parameters.
///
/// ring's PSS verifiers fix the salt length at the digest length and
/// MGF-1 over the same digest. A certificate may legitimately use any
/// salt length, so a PSS signature ring cannot express is
/// `UnsupportedAlgorithm` -- NOT a bad signature.
///
/// **This is the function the first run of
/// `tests/two_implementations_agree.rs` caught being wrong.** It used to
/// search the parameter bytes for a SHA OID and pick the matching ring
/// verifier, ignoring the salt length entirely. Four ICAO CSCA roots use
/// SHA-256 with MGF-1 SHA-256 and `saltLength` **20** -- the RFC 4055
/// DEFAULT, which exists for SHA-1's 20-byte digest -- so ring was asked
/// to verify them as salt-32 signatures, correctly said no, and the
/// harness reported a disagreement between two implementations that were
/// both right. The parameters are now parsed with the same
/// `RsaPssParamsOwned` `pkix-path` uses, so the comparison differs in
/// the arithmetic and not in the reading.
fn ring_pss(
    params: Option<der::asn1::AnyRef<'_>>,
) -> Option<&'static dyn signature::VerificationAlgorithm> {
    use rsa::pkcs1::{RsaPssParamsOwned, TrailerField};

    let params = RsaPssParamsOwned::from_der(&params?.to_der().ok()?).ok()?;
    if params.mask_gen.oid != OID_MGF1 || params.trailer_field != TrailerField::BC {
        return None;
    }
    let hash = params.hash.oid;
    // MGF-1 must be over the same digest: ring offers no other pairing.
    if params.mask_gen.parameters.as_ref()?.oid != hash {
        return None;
    }
    // And the salt must be exactly the digest length.
    let (alg, digest_len): (&'static dyn signature::VerificationAlgorithm, u8) = match hash {
        OID_SHA256 => (&signature::RSA_PSS_2048_8192_SHA256, 32),
        OID_SHA384 => (&signature::RSA_PSS_2048_8192_SHA384, 48),
        OID_SHA512 => (&signature::RSA_PSS_2048_8192_SHA512, 64),
        _ => return None,
    };
    (params.salt_len == digest_len).then_some(alg)
}

/// The curve OID inside an `id-ecPublicKey` SPKI's parameters.
fn ec_curve(spki: &SubjectPublicKeyInfoRef<'_>) -> Option<ObjectIdentifier> {
    spki.algorithm
        .parameters?
        .decode_as::<ObjectIdentifier>()
        .ok()
}

impl SignatureVerifier for RingVerifier {
    fn verify_signature(
        &self,
        algorithm: AlgorithmIdentifierRef<'_>,
        issuer_spki: SubjectPublicKeyInfoRef<'_>,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), VerificationError> {
        let key_oid = issuer_spki.algorithm.oid;
        let key = issuer_spki
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| VerificationError::new(VerificationErrorKind::MalformedKey))?;

        let alg: &dyn signature::VerificationAlgorithm = match algorithm.oid {
            OID_RSA_SHA256 | OID_RSA_SHA384 | OID_RSA_SHA512 => {
                if key_oid != OID_RSA_ENCRYPTION {
                    return Err(VerificationError::new(
                        VerificationErrorKind::UnsupportedKey,
                    ));
                }
                // See the module docs for why these are the legacy
                // constants: PKITS is 1024-bit RSA throughout, and the
                // 2048-bit minimum would turn most of NIST's suite into
                // "unsupported" and compare nothing.
                match algorithm.oid {
                    OID_RSA_SHA256 => &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
                    OID_RSA_SHA384 => &signature::RSA_PKCS1_2048_8192_SHA384,
                    _ => &signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
                }
            }
            OID_RSA_PSS => {
                if key_oid != OID_RSA_ENCRYPTION {
                    return Err(VerificationError::new(
                        VerificationErrorKind::UnsupportedKey,
                    ));
                }
                match ring_pss(algorithm.parameters) {
                    Some(alg) => alg,
                    None => return Err(VerificationError::unsupported_algorithm()),
                }
            }
            OID_ECDSA_SHA256 | OID_ECDSA_SHA384 => {
                if key_oid != OID_EC_PUBLIC_KEY {
                    return Err(VerificationError::new(
                        VerificationErrorKind::UnsupportedKey,
                    ));
                }
                // ECDSA pairs a curve with a digest, and X.509 lets them
                // disagree, so all four combinations ring offers are
                // named rather than assuming SHA matches the curve size.
                match (ec_curve(&issuer_spki), algorithm.oid) {
                    (Some(OID_SECP256R1), OID_ECDSA_SHA256) => &signature::ECDSA_P256_SHA256_ASN1,
                    (Some(OID_SECP256R1), _) => &signature::ECDSA_P256_SHA384_ASN1,
                    (Some(OID_SECP384R1), OID_ECDSA_SHA256) => &signature::ECDSA_P384_SHA256_ASN1,
                    (Some(OID_SECP384R1), _) => &signature::ECDSA_P384_SHA384_ASN1,
                    // P-521 and every other curve: ring has none. Not a
                    // disagreement.
                    _ => {
                        return Err(VerificationError::new(
                            VerificationErrorKind::UnsupportedKey,
                        ));
                    }
                }
            }
            OID_ED25519 => {
                if key_oid != OID_ED25519 {
                    return Err(VerificationError::new(
                        VerificationErrorKind::UnsupportedKey,
                    ));
                }
                &signature::ED25519
            }
            // Brainpool, GOST, SM2, Ed448, Ed521, ML-DSA, SHA-1 and
            // RIPEMD-160: pkix-path verifies some of these and ring none.
            _ => return Err(VerificationError::unsupported_algorithm()),
        };

        signature::UnparsedPublicKey::new(alg, key)
            .verify(message, signature)
            .map_err(|_| VerificationError::new(VerificationErrorKind::InvalidSignature))
    }
}
