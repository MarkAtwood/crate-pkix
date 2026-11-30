//! The Russian national roots, and the RFC 4491 encodings.
//!
//! `gost_rfc7091_vector.rs` validates the verification equation against
//! the standard's own example. This covers what that example cannot:
//! the CryptoPro-A curve parameters, the two disagreeing byte orders RFC
//! 4491 specifies, and the hash-to-integer conversion the RFC's vector
//! says nothing about.
//!
//! A wrong byte order cannot produce a valid signature by accident, so
//! six real certificates verifying is a strong statement about all three
//! at once.

#![cfg(feature = "gost")]

use der::{Decode as _, Encode as _};
use std::path::PathBuf;
use x509_cert::Certificate;

/// GOST R 34.10-2012 with GOST R 34.11-2012, 256-bit: 1.2.643.7.1.1.3.2.
const OID_GOST_2012_256: &str = "1.2.643.7.1.1.3.2";
/// GOST R 34.10-2001 with GOST R 34.11-94: 1.2.643.2.2.3.
const OID_GOST_2001: &str = "1.2.643.2.2.3";

fn ru_national() -> Vec<(Certificate, Vec<u8>)> {
    let dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../third_party/trust-stores/ru-national");
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return out;
    };
    let mut pems: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "pem"))
        .collect();
    pems.sort();
    for path in pems {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let mut rest = text.as_str();
        while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
            rest = &rest[start..];
            let Some(e) = rest.find("-----END CERTIFICATE-----") else {
                break;
            };
            let end = e + "-----END CERTIFICATE-----".len();
            if let Ok((_, doc)) = der::Document::from_pem(&rest[..end])
                && let Ok(c) = Certificate::from_der(doc.as_bytes())
            {
                out.push((c, doc.as_bytes().to_vec()));
            }
            rest = &rest[end..];
        }
    }
    out
}

/// The verification key, from RFC 4491 §2.3.2.
///
/// The `subjectPublicKey` BIT STRING contains a DER `OCTET STRING`, and
/// *that* holds 64 octets: the first 32 are the **little-endian** `x`
/// and the second 32 the **little-endian** `y`. Both halves are reversed
/// here to the big-endian form the arithmetic takes.
fn verification_key(cert: &Certificate) -> Option<([u8; 32], [u8; 32])> {
    let spki = cert.tbs_certificate().subject_public_key_info();
    let bits = spki.subject_public_key.as_bytes()?;
    // The encapsulated OCTET STRING, not the BIT STRING content itself.
    let inner = <&der::asn1::OctetStringRef>::from_der(bits).ok()?;
    let raw = inner.as_bytes();
    if raw.len() != 64 {
        return None;
    }
    let mut x = [0u8; 32];
    let mut y = [0u8; 32];
    x.copy_from_slice(&raw[..32]);
    y.copy_from_slice(&raw[32..]);
    x.reverse();
    y.reverse();
    Some((x, y))
}

/// The signature, from RFC 4491 §2.2.2.
///
/// 64 raw octets, first 32 the **big-endian** `s` and second 32 the
/// **big-endian** `r`. Not a DER `SEQUENCE`, and `s` before `r` -- the
/// reverse of ECDSA. No reversal is needed, only the swap.
fn signature_rs(cert: &Certificate) -> Option<([u8; 32], [u8; 32])> {
    let raw = cert.signature().as_bytes()?;
    if raw.len() != 64 {
        return None;
    }
    let mut s = [0u8; 32];
    let mut r = [0u8; 32];
    s.copy_from_slice(&raw[..32]);
    r.copy_from_slice(&raw[32..]);
    Some((r, s))
}

/// Which byte order the digest takes when it becomes the integer alpha.
///
/// RFC 7091 §5.3 defines the integer-to-vector mapping but not how a
/// hash function's octet output maps onto that vector, and the RFC's
/// test example gives `e` without giving `M`, so it cannot settle it
/// either. This is the classic GOST interop question.
///
/// It is answered empirically below, which is legitimate because a wrong
/// order cannot produce a valid signature by chance: six independent
/// signatures agreeing is conclusive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DigestOrder {
    /// The digest octets read as a big-endian integer, unchanged.
    AsIs,
    /// The digest octets reversed first.
    Reversed,
}

fn message_representative(tbs: &[u8], oid: &str, order: DigestOrder) -> Option<[u8; 32]> {
    use streebog::digest::Digest as _;
    let digest: [u8; 32] = match oid {
        OID_GOST_2012_256 => streebog::Streebog256::digest(tbs).into(),
        OID_GOST_2001 => gost94::Gost94CryptoPro::digest(tbs).into(),
        _ => return None,
    };
    let mut e = digest;
    if order == DigestOrder::Reversed {
        e.reverse();
    }
    Some(e)
}

/// All six Russian national roots verify, and the digest byte order is
/// pinned by which one works.
#[test]
fn the_russian_national_roots_verify() {
    let certs = ru_national();
    assert!(!certs.is_empty(), "the ru-national store should parse");

    let mut per_order = [(DigestOrder::AsIs, 0usize), (DigestOrder::Reversed, 0usize)];
    let mut gost_certs = 0;
    for (cert, der_bytes) in &certs {
        let oid = cert.signature_algorithm().oid.to_string();
        if oid != OID_GOST_2012_256 && oid != OID_GOST_2001 {
            continue;
        }
        gost_certs += 1;
        let Some((qx, qy)) = verification_key(cert) else {
            panic!("a GOST certificate's key must be 64 octets per RFC 4491 §2.3.2");
        };
        let Some((r, s)) = signature_rs(cert) else {
            panic!("a GOST signature must be 64 octets per RFC 4491 §2.2.2");
        };
        let tbs = pkix_path::tbs_der_slice(der_bytes).expect("the signed bytes");
        for (order, count) in &mut per_order {
            let Some(e) = message_representative(tbs, &oid, *order) else {
                continue;
            };
            if pkix_path::gost_r3410::verify_cryptopro_a(&qx, &qy, &r, &s, &e) {
                *count += 1;
            }
        }
    }

    assert_eq!(gost_certs, 6, "the store holds six GOST-signed roots");
    let as_is = per_order[0].1;
    let reversed = per_order[1].1;
    eprintln!("GOST digest order: AsIs verified {as_is}/6, Reversed verified {reversed}/6");
    assert_eq!(
        (as_is, reversed),
        (0, 6),
        "exactly one digest byte order should verify all six, and it \
         should be Reversed -- GOST serialises its hash in the opposite \
         order to the integer convention. Getting (6, 0) would mean the \
         comment on `DigestOrder` is backwards; getting anything else \
         means the curve parameters or the RFC 4491 encodings are wrong"
    );
}

/// A key naming a different parameter set is refused, not verified
/// against CryptoPro-A anyway.
///
/// `GostR3410Verifier` reads `publicKeyParamSet` from
/// `GostR3410-2001-PublicKeyParameters` (RFC 4491 §2.3.1) and refuses
/// anything but `id-GostR3410-2001-CryptoPro-A-ParamSet`. Without that
/// check the verifier would quietly compute on CryptoPro-A for a key
/// declared on CryptoPro-B or on one of the TC26 sets -- verifying
/// against parameters nobody specified, which is the same unsoundness
/// `specified_curve` compares every curve parameter to avoid.
///
/// Built by taking a real certificate's key and signature and swapping
/// only the parameter-set OID, so nothing else can account for the
/// refusal.
#[test]
fn a_key_on_another_parameter_set_is_refused() {
    use pkix_path::{SignatureVerifier as _, VerificationErrorKind};

    let certs = ru_national();
    let (cert, _) = certs
        .iter()
        .find(|(c, _)| c.signature_algorithm().oid.to_string() == OID_GOST_2012_256)
        .expect("the store holds a GOST 2012 certificate");

    let spki = cert.tbs_certificate().subject_public_key_info();
    let key_bits = spki
        .subject_public_key
        .as_bytes()
        .expect("whole octets")
        .to_vec();

    // `GostR3410-2001-PublicKeyParameters` naming CryptoPro-**B**
    // (1.2.643.2.2.35.2) instead of A, with the same digest parameter
    // set the real certificates use.
    let params_der: Vec<u8> = {
        let b = der::asn1::ObjectIdentifier::new_unwrap("1.2.643.2.2.35.2");
        let digest = der::asn1::ObjectIdentifier::new_unwrap("1.2.643.7.1.1.2.2");
        let mut body = b.to_der().expect("OID encodes");
        body.extend_from_slice(&digest.to_der().expect("OID encodes"));
        let mut out = vec![0x30, u8::try_from(body.len()).expect("short")];
        out.extend_from_slice(&body);
        out
    };
    let params = der::asn1::AnyRef::from_der(&params_der).expect("parameters decode");

    let swapped = spki::SubjectPublicKeyInfo {
        algorithm: spki::AlgorithmIdentifier {
            oid: spki.algorithm.oid,
            parameters: Some(params),
        },
        subject_public_key: der::asn1::BitStringRef::from_bytes(&key_bits).expect("bits"),
    };

    let err = pkix_path::GostR3410Verifier
        .verify_signature(
            cert.signature_algorithm().into(),
            swapped,
            b"any message",
            cert.signature().as_bytes().expect("whole octets"),
        )
        .expect_err("a key on CryptoPro-B must not be verified on CryptoPro-A");
    assert_eq!(
        err.kind(),
        VerificationErrorKind::UnsupportedKey,
        "the curve the key names is unsupported, which is a statement \
         about this build rather than a defect in the certificate"
    );
}
