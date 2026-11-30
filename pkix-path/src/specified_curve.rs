//! Recognizing an X9.62 `SpecifiedECDomain` as a named curve.
//!
//! # Why this exists
//!
//! RFC 5480 §2.1.1 gives an EC key's `parameters` field two usable
//! forms:
//!
//! > ECParameters ::= CHOICE {
//! >   namedCurve         OBJECT IDENTIFIER
//! >   -- implicitCurve   NULL
//! >   -- specifiedCurve  SpecifiedECDomain
//! > }
//!
//! and requires the first:
//!
//! > The namedCurve field MUST be used [...] specifiedCurve MUST NOT be
//! > used.
//!
//! RFC 3279 §2.3.5, which it supersedes, permitted all three. And ICAO
//! Doc 9303 Part 12 §4.1.6.3 *requires* the form RFC 5480 forbids, for
//! every machine-readable travel document CSCA in the world:
//!
//! > Explicit EC domain parameters MUST be used.
//!
//! So the second form is not a curiosity. Of the 176 EC certificates in
//! `third_party/trust-stores/icao-csca/`, 172 carry explicit
//! parameters, and 79 of those name a curve this crate implements in
//! full.
//!
//! Without this module all 79 were unverifiable, because the curve was
//! read with `decode_as::<ObjectIdentifier>()`: a `SpecifiedECDomain`
//! SEQUENCE is not an OID, the decode failed, and a P-256 key became
//! `UnsupportedKey`. The arithmetic was present and unreachable.
//!
//! # What this module does *not* do
//!
//! It recognizes. It does not implement a curve from its parameters.
//! A certificate carrying brainpoolP384r1 explicitly is still
//! unsupported, because this crate has no brainpool arithmetic -- that
//! is a different gap, and 93 of the corpus certificates are in it.
//!
//! # Comparing every parameter, not just the prime
//!
//! Recognition requires `p`, `a`, `b`, the generator and the order to
//! all match. Matching on the prime alone would be unsound: a
//! certificate could carry P-384's prime with different coefficients,
//! which is a *different curve*, and verifying its signatures with
//! P-384's arithmetic would mean reading a key on a curve nobody
//! specified. The cofactor must be 1 or absent, which is what all three
//! of these curves have.

use der::{
    Reader as _,
    asn1::{AnyRef, BitStringRef, ObjectIdentifier, OctetStringRef, UintRef},
};

/// X9.62 `prime-field`. The only field type recognized here; the three
/// curves below are all over a prime field, so a characteristic-two
/// field is simply not one of them.
const OID_PRIME_FIELD: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.1.1");

/// Decode a hex literal to bytes at compile time.
///
/// The curve constants are written as the hex strings published in
/// FIPS 186-4 Appendix D and SEC 2 §2.4, so they can be compared
/// against those documents by eye. Spelling them as byte arrays would
/// make that audit much harder for no gain.
const fn hex<const N: usize>(s: &[u8]) -> [u8; N] {
    assert!(s.len() == N * 2, "hex literal has the wrong length");
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = (nibble(s[i * 2]) << 4) | nibble(s[i * 2 + 1]);
        i += 1;
    }
    out
}

const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("curve constants must be lowercase hex"),
    }
}

/// secp256r1 / P-256 / prime256v1, SEC 2 §2.4.2.
const P256_P: [u8; 32] = hex(b"ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
const P256_A: [u8; 32] = hex(b"ffffffff00000001000000000000000000000000fffffffffffffffffffffffc");
const P256_B: [u8; 32] = hex(b"5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b");
const P256_G: [u8; 65] = hex(
    b"046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2\
        964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51\
        f5",
);
const P256_N: [u8; 32] = hex(b"ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");

/// secp384r1 / P-384, SEC 2 §2.5.1.
const P384_P: [u8; 48] = hex(
    b"fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe\
        ffffffff0000000000000000ffffffff",
);
const P384_A: [u8; 48] = hex(
    b"fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe\
        ffffffff0000000000000000fffffffc",
);
const P384_B: [u8; 48] = hex(
    b"b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875a\
        c656398d8a2ed19d2a85c8edd3ec2aef",
);
const P384_G: [u8; 97] = hex(
    b"04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a\
        385502f25dbf55296c3a545e3872760ab73617de4a96262c6f5d9e98bf9292dc\
        29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e\
        5f",
);
const P384_N: [u8; 48] = hex(
    b"ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf\
        581a0db248b0a77aecec196accc52973",
);

/// secp521r1 / P-521, SEC 2 §2.6.1.
const P521_P: [u8; 66] = hex(
    b"01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
        ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
        ffff",
);
const P521_A: [u8; 66] = hex(
    b"01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
        ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
        fffc",
);
const P521_B: [u8; 66] = hex(
    b"0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef1\
        09e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b50\
        3f00",
);
const P521_G: [u8; 133] = hex(
    b"0400c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b\
        4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2\
        e5bd66011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd\
        17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94\
        769fd16650",
);
const P521_N: [u8; 66] = hex(
    b"01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
        fffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e9138\
        6409",
);

/// One curve recognizable from explicit parameters.
struct KnownCurve {
    /// The `namedCurve` OID callers dispatch on.
    oid: ObjectIdentifier,
    p: &'static [u8],
    a: &'static [u8],
    b: &'static [u8],
    /// Uncompressed generator, `0x04 || X || Y`.
    base: &'static [u8],
    order: &'static [u8],
}

const KNOWN: &[KnownCurve] = &[
    KnownCurve {
        oid: ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7"),
        p: &P256_P,
        a: &P256_A,
        b: &P256_B,
        base: &P256_G,
        order: &P256_N,
    },
    KnownCurve {
        oid: ObjectIdentifier::new_unwrap("1.3.132.0.34"),
        p: &P384_P,
        a: &P384_A,
        b: &P384_B,
        base: &P384_G,
        order: &P384_N,
    },
    KnownCurve {
        oid: ObjectIdentifier::new_unwrap("1.3.132.0.35"),
        p: &P521_P,
        a: &P521_A,
        b: &P521_B,
        base: &P521_G,
        order: &P521_N,
    },
];

/// Compare two big-endian magnitudes, ignoring leading zero octets.
///
/// X9.62 §E.2 fixes a `FieldElement` at `ceil(log2(p)/8)` octets, so a
/// conformant producer pads `a` and `b` to the field width and these
/// comparisons are already length-equal. Stripping anyway costs nothing
/// and accepts a producer that trimmed instead, which changes no value.
fn same_magnitude(x: &[u8], y: &[u8]) -> bool {
    let strip = |v: &[u8]| {
        let n = v.iter().take_while(|&&b| b == 0).count();
        v[n..].to_vec()
    };
    strip(x) == strip(y)
}

/// The `namedCurve` OID for an X9.62 `SpecifiedECDomain`, when its
/// parameters are those of a curve this crate implements.
///
/// `params` is an EC key's `AlgorithmIdentifier.parameters` already
/// known not to decode as an OID.
///
/// Returns `None` when the structure does not parse, the field is not a
/// prime field, the cofactor is present and not 1, or the parameters
/// match no known curve -- the last being the ordinary answer for the
/// brainpool and other curves this crate has no arithmetic for.
///
/// # Structure
///
/// ```text
/// SpecifiedECDomain ::= SEQUENCE {
///   version   INTEGER { ecdpVer1(1), ecdpVer2(2), ecdpVer3(3) },
///   fieldID   FieldID,
///   curve     Curve,
///   base      ECPoint,          -- OCTET STRING
///   order     INTEGER,
///   cofactor  INTEGER OPTIONAL,
///   hash      HashAlgorithm OPTIONAL
/// }
/// FieldID ::= SEQUENCE { fieldType OBJECT IDENTIFIER, parameters ANY }
/// Curve   ::= SEQUENCE { a OCTET STRING, b OCTET STRING,
///                        seed BIT STRING OPTIONAL }
/// ```
///
/// `seed` is read and discarded: X9.62 §E.1 makes it the input that
/// generated `b` verifiably, which is provenance for the curve rather
/// than a parameter of it. Two certificates differing only in `seed`
/// describe the same curve.
///
/// # Known false negative: a compressed generator
///
/// The generator is compared as bytes, so it must be in the
/// uncompressed form `0x04 || X || Y`. X9.62 §E.6 also permits the
/// compressed form, and a certificate using it for an otherwise
/// recognizable curve would come back `None`.
///
/// This is deliberate rather than overlooked. Recognizing it would mean
/// decompressing the point, which is field arithmetic this function has
/// no business doing, and the direction of the error is safe: the
/// answer is "I cannot name this curve", never a wrong name. All 172
/// explicit-parameter certificates in the ICAO corpus use the
/// uncompressed form, so nothing currently needs it; if that changes,
/// the fix is to compare `X` alone against the known generator's `X`
/// and the sign bit against its `Y`, not to start doing arithmetic
/// here.
#[must_use]
pub fn named_curve_from_specified(params: AnyRef<'_>) -> Option<ObjectIdentifier> {
    // `params.value()` is the SEQUENCE content, so the fields are read
    // directly rather than through another `sequence()` layer.
    let mut r = der::SliceReader::new(params.value()).ok()?;

    let version: UintRef<'_> = r.decode().ok()?;
    // ecdpVer1. Versions 2 and 3 add a verifiable-generation field that
    // this function would discard anyway, but accepting them would mean
    // claiming to understand a structure not checked here.
    if version.as_bytes() != [1] {
        return None;
    }

    let prime = r
        .sequence(|r| {
            let field_type: ObjectIdentifier = r.decode()?;
            let prime: UintRef<'_> = r.decode()?;
            Ok::<_, der::Error>((field_type, prime))
        })
        .ok()
        .and_then(|(ty, p)| (ty == OID_PRIME_FIELD).then_some(p))?;

    let (a, b) = r
        .sequence(|r| {
            let a: &OctetStringRef = r.decode()?;
            let b: &OctetStringRef = r.decode()?;
            // `seed` is optional; consume it so the nested reader has no
            // trailing data.
            if !r.is_finished() {
                let _seed: BitStringRef<'_> = r.decode()?;
            }
            Ok::<_, der::Error>((a, b))
        })
        .ok()?;

    let base: &OctetStringRef = r.decode().ok()?;
    let order: UintRef<'_> = r.decode().ok()?;

    // Cofactor is optional. All three curves here have h = 1, so a
    // cofactor that says otherwise describes a different group.
    // Any `hash` field after the cofactor is left unread: this function
    // returns from the parameters it has matched, and the reader is
    // dropped without a `finish()` that would reject the remainder.
    if !r.is_finished()
        && let Ok(cofactor) = r.decode::<UintRef<'_>>()
        && cofactor.as_bytes() != [1]
    {
        return None;
    }

    KNOWN
        .iter()
        .find(|c| {
            same_magnitude(prime.as_bytes(), c.p)
                && same_magnitude(a.as_bytes(), c.a)
                && same_magnitude(b.as_bytes(), c.b)
                && base.as_bytes() == c.base
                && same_magnitude(order.as_bytes(), c.order)
        })
        .map(|c| c.oid)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal `SpecifiedECDomain` from parts, so a test can
    /// alter one parameter and leave the rest conformant.
    fn domain(p: &[u8], a: &[u8], b: &[u8], base: &[u8], order: &[u8], cofactor: &[u8]) -> Vec<u8> {
        fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if body.len() < 0x80 {
                out.push(u8::try_from(body.len()).expect("checked above"));
            } else if body.len() < 0x100 {
                out.push(0x81);
                out.push(u8::try_from(body.len()).expect("checked above"));
            } else {
                out.push(0x82);
                out.extend_from_slice(
                    &u16::try_from(body.len())
                        .expect("test inputs are small")
                        .to_be_bytes(),
                );
            }
            out.extend_from_slice(body);
            out
        }
        /// An INTEGER needs a 0x00 prefix when the top bit is set, or
        /// it reads as negative.
        fn int(v: &[u8]) -> Vec<u8> {
            let v = &v[v.iter().take_while(|&&x| x == 0).count()..];
            let mut body = Vec::new();
            if v.first().is_some_and(|&b| b & 0x80 != 0) {
                body.push(0);
            }
            body.extend_from_slice(v);
            tlv(0x02, &body)
        }

        let field_id = {
            let mut s = tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x01, 0x01]); // prime-field
            s.extend_from_slice(&int(p));
            tlv(0x30, &s)
        };
        let curve = {
            let mut s = tlv(0x04, a);
            s.extend_from_slice(&tlv(0x04, b));
            tlv(0x30, &s)
        };
        let mut body = int(&[1]); // version
        body.extend_from_slice(&field_id);
        body.extend_from_slice(&curve);
        body.extend_from_slice(&tlv(0x04, base));
        body.extend_from_slice(&int(order));
        body.extend_from_slice(&int(cofactor));
        tlv(0x30, &body)
    }

    fn recognize(der: &[u8]) -> Option<ObjectIdentifier> {
        use der::Decode as _;
        named_curve_from_specified(AnyRef::from_der(der).expect("test DER should parse"))
    }

    /// A conformant P-256 domain is recognized, which is the premise
    /// every negative test below depends on.
    #[test]
    fn conformant_p256_is_recognized() {
        let der = domain(&P256_P, &P256_A, &P256_B, &P256_G, &P256_N, &[1]);
        assert_eq!(
            recognize(&der),
            Some(ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7")),
        );
    }

    /// P-384 and P-521 too, so the table is not just its first row.
    #[test]
    fn conformant_p384_and_p521_are_recognized() {
        let p384 = domain(&P384_P, &P384_A, &P384_B, &P384_G, &P384_N, &[1]);
        assert_eq!(
            recognize(&p384),
            Some(ObjectIdentifier::new_unwrap("1.3.132.0.34")),
        );
        let p521 = domain(&P521_P, &P521_A, &P521_B, &P521_G, &P521_N, &[1]);
        assert_eq!(
            recognize(&p521),
            Some(ObjectIdentifier::new_unwrap("1.3.132.0.35")),
        );
    }

    /// **The soundness test.** P-384's prime with a different `b` is a
    /// different curve, and must not be answered "P-384".
    ///
    /// Matching on the prime alone would pass this and hand a caller
    /// P-384's arithmetic for a key on a curve nobody specified. There
    /// is no certificate in any corpus that does this; the point is
    /// that recognition cannot be made to say otherwise.
    #[test]
    fn a_curve_sharing_only_the_prime_is_not_recognized() {
        let mut b = P384_B;
        b[47] ^= 1;
        let der = domain(&P384_P, &P384_A, &b, &P384_G, &P384_N, &[1]);
        assert_eq!(recognize(&der), None, "b differs, so the curve differs");
    }

    /// Same for the coefficient `a`, the generator and the order: each
    /// alone is enough to make it a different group.
    #[test]
    fn altering_any_single_parameter_prevents_recognition() {
        let mut a = P256_A;
        a[31] ^= 1;
        assert_eq!(
            recognize(&domain(&P256_P, &a, &P256_B, &P256_G, &P256_N, &[1])),
            None,
            "a differs",
        );

        let mut g = P256_G;
        g[64] ^= 1;
        assert_eq!(
            recognize(&domain(&P256_P, &P256_A, &P256_B, &g, &P256_N, &[1])),
            None,
            "generator differs",
        );

        let mut n = P256_N;
        n[31] ^= 1;
        assert_eq!(
            recognize(&domain(&P256_P, &P256_A, &P256_B, &P256_G, &n, &[1])),
            None,
            "order differs",
        );

        let mut p = P256_P;
        p[31] ^= 1;
        assert_eq!(
            recognize(&domain(&p, &P256_A, &P256_B, &P256_G, &P256_N, &[1])),
            None,
            "prime differs",
        );
    }

    /// A cofactor other than 1 describes a different group even with
    /// every other parameter matching.
    #[test]
    fn a_cofactor_other_than_one_prevents_recognition() {
        let der = domain(&P256_P, &P256_A, &P256_B, &P256_G, &P256_N, &[2]);
        assert_eq!(recognize(&der), None);
    }

    /// A brainpool curve is not recognized, because this crate has no
    /// brainpool arithmetic. Recognition must not claim a curve it
    /// cannot compute on.
    ///
    /// Uses brainpoolP256r1's real parameters (RFC 5639 §3.4), which is
    /// 22 certificates of the ICAO corpus.
    #[test]
    fn brainpool_is_not_recognized() {
        let p: [u8; 32] = hex(b"a9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e5377");
        let a: [u8; 32] = hex(b"7d5a0975fc2c3057eef67530417affe7fb8055c126dc5c6ce94a4b44f330b5d9");
        let b: [u8; 32] = hex(b"26dc5c6ce94a4b44f330b5d9bbd77cbf958416295cf7e1ce6bccdc18ff8c07b6");
        let g: [u8; 65] = hex(
            b"048bd2aeb9cb7e57cb2c4b482ffc81b7afb9de27e1e3bd23c23a4453bd9ace32\
              62547ef835c3dac4fd97f8461a14611dc9c27745132ded8e545c1d54c72f046997",
        );
        let n: [u8; 32] = hex(b"a9fb57dba1eea9bc3e660a909d838d718c397aa3b561a6f7901e0e82974856a7");
        let der = domain(&p, &a, &b, &g, &n, &[1]);
        assert_eq!(
            recognize(&der),
            None,
            "brainpoolP256r1 is a real curve, but not one this crate implements",
        );
    }

    /// Garbage, a truncated structure and an empty input are refused
    /// rather than panicking.
    #[test]
    fn malformed_input_is_refused_without_panicking() {
        use der::Decode as _;
        for bad in [
            vec![0x30, 0x00],
            vec![0x30, 0x03, 0x02, 0x01, 0x01],
            vec![0x30, 0x02, 0xff, 0xff],
        ] {
            let any = AnyRef::from_der(&bad).expect("these are well-formed TLVs");
            assert_eq!(named_curve_from_specified(any), None);
        }
    }

    /// Version 2 and 3 carry a verifiable-generation field this parser
    /// does not check, so they are refused rather than silently read as
    /// version 1.
    #[test]
    fn only_ecdp_version_one_is_accepted() {
        let mut der = domain(&P256_P, &P256_A, &P256_B, &P256_G, &P256_N, &[1]);
        // The version INTEGER is the first element of the SEQUENCE: its
        // value byte sits after the outer header (0x30 0x81 len) and
        // the INTEGER header (0x02 0x01).
        let v = der
            .iter()
            .position(|&b| b == 0x02)
            .expect("the version INTEGER should be present")
            + 2;
        der[v] = 2;
        assert_eq!(recognize(&der), None, "ecdpVer2 is not read as ecdpVer1");
    }
}
