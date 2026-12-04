//! GOST R 34.10 signature verification, implemented here because no
//! crate provides it.
//!
//! # Why this file exists
//!
//! `streebog` and `gost94` give the GOST hash functions, but nothing on
//! crates.io implements the GOST R 34.10 *signature* scheme. And unlike
//! [`crate::brainpool_p512r1`] -- a missing curve under an algorithm
//! this crate already had -- GOST R 34.10 is its own signature
//! equation, so none of the ECDSA machinery applies.
//!
//! Six self-issued roots in `third_party/trust-stores/ru-national/` are
//! signed with it, from the Russian Ministry of Digital Development
//! (`dit@digital.gov.ru`, earlier `dit@minsvyaz.ru`). All six use one
//! curve, `id-GostR3410-2001-CryptoPro-A-ParamSet`, which is what makes
//! this tractable: a family would not have been.
//!
//! # Why there was an argument against doing it
//!
//! Our OpenSSL has no GOST at all -- the engine is gone from modern
//! builds, and `openssl list -signature-algorithms` shows nothing. So
//! unlike every other primitive added to this crate, there is no second
//! implementation to differential-test against. Writing a signature
//! verifier with nothing independent to check it against is how you ship
//! one that quietly accepts bad signatures.
//!
//! # What replaces the oracle
//!
//! RFC 7091 §7 reproduces GOST R 34.10-2012's own test example, and it
//! gives the *intermediate* values -- `e`, `v`, `z1`, `z2`, `x_C`, `r`,
//! `s` -- not just a verdict. That is better than an oracle for finding
//! a mistake, because a wrong step is localised instead of just
//! producing "invalid".
//!
//! The example is on `id-GostR3410-2001-TestParamSet`, not CryptoPro-A,
//! so both curves are defined here. The verification equation is
//! curve-independent, so:
//!
//! - the **RFC vector** validates the equation, on its own curve;
//! - the **six certificates** validate the CryptoPro-A parameters and
//!   the X.509 encoding conventions, since a wrong byte order cannot
//!   produce a valid signature by accident.
//!
//! Together those cover what an oracle would have.
//!
//! # The encoding conventions, which are the trap
//!
//! RFC 4491 specifies two byte orders and they disagree with each other:
//!
//! - **The public key** (§2.3.2) is a DER `OCTET STRING` *inside* the
//!   `subjectPublicKey` BIT STRING, 64 octets, first 32 the
//!   **little-endian** `x` and second 32 the **little-endian** `y`.
//! - **The signature** (§2.2.2) is 64 raw octets, first 32 the
//!   **big-endian** `s` and second 32 the **big-endian** `r`.
//!
//! So the key is little-endian, the signature is big-endian, and `s`
//! comes before `r` -- the reverse of ECDSA's `SEQUENCE { r, s }`, and
//! not a `SEQUENCE` at all.
//!
//! # This is a stopgap
//!
//! If a `gost-r34-10` crate appears, delete this and depend on it. The
//! curve parameters here are the ones it will use.

/// id-GostR3410-2001-CryptoPro-A-ParamSet (RFC 4357 §11.4)
pub mod cryptopro_a {
    use elliptic_curve::bigint::{Odd, U256};

    /// The curve.
    #[derive(Copy, Clone, Debug, Default, Eq, PartialEq, PartialOrd, Ord)]
    pub struct GostCryptoProA;

    const MODULUS_HEX: &str = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd97";
    const ORDER_HEX: &str = "ffffffffffffffffffffffffffffffff6c611070995ad10045841b09b761b893";
    const ORDER: Odd<U256> = Odd::<U256>::from_be_hex(ORDER_HEX);

    /// The base field, modulo p. Its own module because
    /// `monty_field_params!` emits a `use`.
    // `primefield 0.14.0`'s `monty_field_params!` calls the deprecated
    // `crypto_bigint::Uint::bits`. The call is upstream's, this
    // workspace builds with `-D warnings`, and the attribute is scoped
    // to the module so it stops applying the moment a `primefield`
    // release uses `bit_width`. Same note as `brainpool_p512r1`.
    #[expect(deprecated)]
    mod field {
        use super::MODULUS_HEX;
        use elliptic_curve::bigint::U256;
        use elliptic_curve::{
            ff::PrimeField,
            ops::BatchInvert,
            subtle::{Choice, ConstantTimeEq, CtOption},
        };

        primefield::monty_field_params! {
            name: FieldParams,
            modulus: MODULUS_HEX,
            uint: U256,
            byte_order: primefield::ByteOrder::BigEndian,
            multiplicative_generator: 7,
            doc: "Montgomery parameters for this curve's field modulus"
        }
        primefield::monty_field_element! {
            name: FieldElement,
            params: FieldParams,
            uint: U256,
            doc: "Element of the base field"
        }
        primefield::monty_field_arithmetic! {
            name: FieldElement,
            params: FieldParams,
            uint: U256
        }
        impl BatchInvert for FieldElement {}

        #[cfg(test)]
        mod tests {
            use super::{FieldElement, U256};
            primefield::test_primefield!(FieldElement, U256);
        }
    }

    /// The scalar field, modulo q.
    // `primefield 0.14.0`'s `monty_field_params!` calls the deprecated
    // `crypto_bigint::Uint::bits`. The call is upstream's, this
    // workspace builds with `-D warnings`, and the attribute is scoped
    // to the module so it stops applying the moment a `primefield`
    // release uses `bit_width`. Same note as `brainpool_p512r1`.
    #[expect(deprecated)]
    mod scalar {
        use super::{GostCryptoProA, ORDER, ORDER_HEX};
        use elliptic_curve::bigint::U256;
        use elliptic_curve::{
            ff::PrimeField,
            ops::BatchInvert,
            scalar::{FromUintUnchecked, IsHigh},
            subtle::{Choice, ConstantTimeEq, ConstantTimeGreater as _, CtOption},
        };

        primefield::monty_field_params! {
            name: ScalarParams,
            modulus: ORDER_HEX,
            uint: U256,
            byte_order: primefield::ByteOrder::BigEndian,
            multiplicative_generator: 2,
            doc: "Montgomery parameters for this curve's scalar modulus"
        }
        primefield::monty_field_element! {
            name: Scalar,
            params: ScalarParams,
            uint: U256,
            doc: "Element of the scalar field"
        }
        primefield::monty_field_arithmetic! {
            name: Scalar,
            params: ScalarParams,
            uint: U256
        }
        primefield::monty_field_reduce! {
            name: Scalar,
            params: ScalarParams,
            uint: U256,
        }
        elliptic_curve::scalar_impls!(GostCryptoProA, Scalar);
        primeorder::wnaf::impl_wnaf_size_for_scalar!(Scalar);
        impl BatchInvert for Scalar {}

        impl AsRef<Scalar> for Scalar {
            fn as_ref(&self) -> &Scalar {
                self
            }
        }
        impl FromUintUnchecked for Scalar {
            type Uint = U256;
            fn from_uint_unchecked(uint: Self::Uint) -> Self {
                Self::from_uint_unchecked(uint)
            }
        }
        impl IsHigh for Scalar {
            fn is_high(&self) -> Choice {
                const MODULUS_SHR1: U256 = ORDER.as_ref().shr_vartime(1);
                self.to_canonical().ct_gt(&MODULUS_SHR1)
            }
        }

        #[cfg(test)]
        mod tests {
            use super::{Scalar, U256};
            primefield::test_primefield!(Scalar, U256);
        }
    }

    pub use self::{field::FieldElement, scalar::Scalar};

    impl elliptic_curve::Curve for GostCryptoProA {
        type FieldBytesSize = elliptic_curve::consts::U32;
        type Uint = U256;
        const ORDER: Odd<U256> = ORDER;
    }
    impl elliptic_curve::PrimeCurve for GostCryptoProA {}
    impl elliptic_curve::point::PointCompression for GostCryptoProA {
        const COMPRESS_POINTS: bool = false;
    }

    /// Affine point on this curve.
    pub type AffinePoint = primeorder::AffinePoint<GostCryptoProA>;
    /// Projective point on this curve.
    pub type ProjectivePoint = primeorder::ProjectivePoint<GostCryptoProA>;

    impl elliptic_curve::CurveArithmetic for GostCryptoProA {
        type AffinePoint = AffinePoint;
        type ProjectivePoint = ProjectivePoint;
        type Scalar = Scalar;
    }
    impl elliptic_curve::hazmat::FieldArithmetic for GostCryptoProA {
        type FieldElement = FieldElement;
    }
    impl elliptic_curve::PrimeCurveArithmetic for GostCryptoProA {
        type CurveGroup = ProjectivePoint;
    }

    impl primeorder::PrimeCurveParams for GostCryptoProA {
        type PointArithmetic = primeorder::point_arithmetic::EquationAIsGeneric;
        type Backend = primeorder::mul_backend::VariableOnly;

        const EQUATION_A: FieldElement = FieldElement::from_hex_vartime(
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd94",
        );
        const EQUATION_B: FieldElement = FieldElement::from_hex_vartime(
            "00000000000000000000000000000000000000000000000000000000000000a6",
        );
        const GENERATOR: (FieldElement, FieldElement) = (
            FieldElement::from_hex_vartime(
                "0000000000000000000000000000000000000000000000000000000000000001",
            ),
            FieldElement::from_hex_vartime(
                "8d91e471e0989cda27df505a453f2b7635294f2ddf23e3b122acc99c9e9f1e14",
            ),
        );
    }
}

/// id-GostR3410-2001-TestParamSet (RFC 7091 §7.1)
pub mod test_param_set {
    use elliptic_curve::bigint::{Odd, U256};

    /// The curve.
    #[derive(Copy, Clone, Debug, Default, Eq, PartialEq, PartialOrd, Ord)]
    pub struct GostTestParamSet;

    const MODULUS_HEX: &str = "8000000000000000000000000000000000000000000000000000000000000431";
    const ORDER_HEX: &str = "8000000000000000000000000000000150fe8a1892976154c59cfc193accf5b3";
    const ORDER: Odd<U256> = Odd::<U256>::from_be_hex(ORDER_HEX);

    /// The base field, modulo p. Its own module because
    /// `monty_field_params!` emits a `use`.
    // `primefield 0.14.0`'s `monty_field_params!` calls the deprecated
    // `crypto_bigint::Uint::bits`. The call is upstream's, this
    // workspace builds with `-D warnings`, and the attribute is scoped
    // to the module so it stops applying the moment a `primefield`
    // release uses `bit_width`. Same note as `brainpool_p512r1`.
    #[expect(deprecated)]
    mod field {
        use super::MODULUS_HEX;
        use elliptic_curve::bigint::U256;
        use elliptic_curve::{
            ff::PrimeField,
            ops::BatchInvert,
            subtle::{Choice, ConstantTimeEq, CtOption},
        };

        primefield::monty_field_params! {
            name: FieldParams,
            modulus: MODULUS_HEX,
            uint: U256,
            byte_order: primefield::ByteOrder::BigEndian,
            multiplicative_generator: 7,
            doc: "Montgomery parameters for this curve's field modulus"
        }
        primefield::monty_field_element! {
            name: FieldElement,
            params: FieldParams,
            uint: U256,
            doc: "Element of the base field"
        }
        primefield::monty_field_arithmetic! {
            name: FieldElement,
            params: FieldParams,
            uint: U256
        }
        impl BatchInvert for FieldElement {}

        #[cfg(test)]
        mod tests {
            use super::{FieldElement, U256};
            primefield::test_primefield!(FieldElement, U256);
        }
    }

    /// The scalar field, modulo q.
    // `primefield 0.14.0`'s `monty_field_params!` calls the deprecated
    // `crypto_bigint::Uint::bits`. The call is upstream's, this
    // workspace builds with `-D warnings`, and the attribute is scoped
    // to the module so it stops applying the moment a `primefield`
    // release uses `bit_width`. Same note as `brainpool_p512r1`.
    #[expect(deprecated)]
    mod scalar {
        use super::{GostTestParamSet, ORDER, ORDER_HEX};
        use elliptic_curve::bigint::U256;
        use elliptic_curve::{
            ff::PrimeField,
            ops::BatchInvert,
            scalar::{FromUintUnchecked, IsHigh},
            subtle::{Choice, ConstantTimeEq, ConstantTimeGreater as _, CtOption},
        };

        primefield::monty_field_params! {
            name: ScalarParams,
            modulus: ORDER_HEX,
            uint: U256,
            byte_order: primefield::ByteOrder::BigEndian,
            multiplicative_generator: 2,
            doc: "Montgomery parameters for this curve's scalar modulus"
        }
        primefield::monty_field_element! {
            name: Scalar,
            params: ScalarParams,
            uint: U256,
            doc: "Element of the scalar field"
        }
        primefield::monty_field_arithmetic! {
            name: Scalar,
            params: ScalarParams,
            uint: U256
        }
        primefield::monty_field_reduce! {
            name: Scalar,
            params: ScalarParams,
            uint: U256,
        }
        elliptic_curve::scalar_impls!(GostTestParamSet, Scalar);
        primeorder::wnaf::impl_wnaf_size_for_scalar!(Scalar);
        impl BatchInvert for Scalar {}

        impl AsRef<Scalar> for Scalar {
            fn as_ref(&self) -> &Scalar {
                self
            }
        }
        impl FromUintUnchecked for Scalar {
            type Uint = U256;
            fn from_uint_unchecked(uint: Self::Uint) -> Self {
                Self::from_uint_unchecked(uint)
            }
        }
        impl IsHigh for Scalar {
            fn is_high(&self) -> Choice {
                const MODULUS_SHR1: U256 = ORDER.as_ref().shr_vartime(1);
                self.to_canonical().ct_gt(&MODULUS_SHR1)
            }
        }

        #[cfg(test)]
        mod tests {
            use super::{Scalar, U256};
            primefield::test_primefield!(Scalar, U256);
        }
    }

    pub use self::{field::FieldElement, scalar::Scalar};

    impl elliptic_curve::Curve for GostTestParamSet {
        type FieldBytesSize = elliptic_curve::consts::U32;
        type Uint = U256;
        const ORDER: Odd<U256> = ORDER;
    }
    impl elliptic_curve::PrimeCurve for GostTestParamSet {}
    impl elliptic_curve::point::PointCompression for GostTestParamSet {
        const COMPRESS_POINTS: bool = false;
    }

    /// Affine point on this curve.
    pub type AffinePoint = primeorder::AffinePoint<GostTestParamSet>;
    /// Projective point on this curve.
    pub type ProjectivePoint = primeorder::ProjectivePoint<GostTestParamSet>;

    impl elliptic_curve::CurveArithmetic for GostTestParamSet {
        type AffinePoint = AffinePoint;
        type ProjectivePoint = ProjectivePoint;
        type Scalar = Scalar;
    }
    impl elliptic_curve::hazmat::FieldArithmetic for GostTestParamSet {
        type FieldElement = FieldElement;
    }
    impl elliptic_curve::PrimeCurveArithmetic for GostTestParamSet {
        type CurveGroup = ProjectivePoint;
    }

    impl primeorder::PrimeCurveParams for GostTestParamSet {
        type PointArithmetic = primeorder::point_arithmetic::EquationAIsGeneric;
        type Backend = primeorder::mul_backend::VariableOnly;

        const EQUATION_A: FieldElement = FieldElement::from_hex_vartime(
            "0000000000000000000000000000000000000000000000000000000000000007",
        );
        const EQUATION_B: FieldElement = FieldElement::from_hex_vartime(
            "5fbff498aa938ce739b8e022fbafef40563f6e6a3472fc2a514c0ce9dae23b7e",
        );
        const GENERATOR: (FieldElement, FieldElement) = (
            FieldElement::from_hex_vartime(
                "0000000000000000000000000000000000000000000000000000000000000002",
            ),
            FieldElement::from_hex_vartime(
                "08e2a8a0e65147d4bd6316030e16d19c85c97f0a9ca267122b96abbcea7e8fc8",
            ),
        );
    }
}
/// GOST R 34.10 signature verification, RFC 7091 §6.2 ("Algorithm II").
///
/// Defined once per curve by this macro rather than generically, because
/// the `elliptic_curve` trait bounds needed to write it generically are
/// considerably longer than the function.
///
/// Every argument is a 32-octet **big-endian** integer, so the caller
/// owns the byte-order conversions that RFC 4491 makes inconsistent
/// between the key and the signature. That is deliberate: the orders are
/// the part of GOST most likely to be got wrong, and keeping them out of
/// here means the arithmetic can be checked against the RFC's test
/// vector without any encoding in the way.
macro_rules! gost_verify_for_curve {
    ($fn_name:ident, $curve:ty, $scalar:ty) => {
        /// `true` when the signature verifies.
        ///
        /// `e_be` is the message representative from RFC 7091 §6.2 step
        /// 3, already reduced to 32 big-endian octets by the caller.
        pub fn $fn_name(
            qx_be: &[u8; 32],
            qy_be: &[u8; 32],
            r_be: &[u8; 32],
            s_be: &[u8; 32],
            e_be: &[u8; 32],
        ) -> bool {
            use elliptic_curve::{
                PrimeField as _, bigint::U256, point::AffineCoordinates as _,
                sec1::FromSec1Point as _,
            };

            // Step 1: 0 < r < q and 0 < s < q. `from_repr` is the check
            // -- it returns `None` for a value at or above the modulus --
            // and the zero test is explicit.
            let r = <$scalar>::from_repr((*r_be).into());
            let s = <$scalar>::from_repr((*s_be).into());
            let (Some(r), Some(s)) = (Option::<$scalar>::from(r), Option::<$scalar>::from(s))
            else {
                return false;
            };
            if bool::from(r.is_zero()) || bool::from(s.is_zero()) {
                return false;
            }

            // Step 3: e = alpha mod q, and e = 1 when that is zero.
            // `reduce` rather than `from_repr`: alpha is a hash and may
            // exceed q, which is not an error here but a reduction.
            let e = <$scalar as elliptic_curve::bigint::Reduce<U256>>::reduce(
                &U256::from_be_slice(e_be),
            );
            let e = if bool::from(e.is_zero()) {
                <$scalar>::ONE
            } else {
                e
            };

            // Step 4: v = e^-1 mod q. `e` is non-zero by the line above,
            // so the inverse exists.
            let Some(v) = Option::<$scalar>::from(e.invert()) else {
                return false;
            };

            // Step 5: z1 = s*v, z2 = -r*v.
            let z1 = s * v;
            let z2 = -(r * v);

            // The verification key as a point, via its SEC1 uncompressed
            // encoding. Going through SEC1 rather than setting
            // coordinates directly is what checks that Q is actually on
            // the curve: a point that is not is refused here instead of
            // producing arithmetic on a curve nobody specified.
            let mut sec1 = [0u8; 65];
            sec1[0] = 0x04;
            sec1[1..33].copy_from_slice(qx_be);
            sec1[33..65].copy_from_slice(qy_be);
            let Ok(point) = elliptic_curve::sec1::Sec1Point::<$curve>::from_bytes(&sec1) else {
                return false;
            };
            let q_affine = Option::<primeorder::AffinePoint<$curve>>::from(
                primeorder::AffinePoint::<$curve>::from_sec1_point(&point),
            );
            let Some(q_affine) = q_affine else {
                return false;
            };

            // Step 6: C = z1*P + z2*Q, then R = x_C mod q.
            let generator = primeorder::ProjectivePoint::<$curve>::GENERATOR;
            let c = generator * z1 + primeorder::ProjectivePoint::<$curve>::from(q_affine) * z2;
            // The identity has no x-coordinate to compare, so a signature
            // that produces it cannot verify. Checked on the projective
            // point, before `to_affine` has to invent coordinates for it.
            if bool::from(elliptic_curve::group::Group::is_identity(&c)) {
                return false;
            }
            let x_c = c.to_affine().x();
            // x_C is a FIELD element and R is a SCALAR: the comparison in
            // step 6 is `x_C mod q`, and p != q, so reducing is required
            // rather than a reinterpretation of the same number.
            let big_r = <$scalar as elliptic_curve::bigint::Reduce<U256>>::reduce(
                &U256::from_be_slice(&x_c),
            );

            // Step 7.
            big_r == r
        }
    };
}

gost_verify_for_curve!(
    verify_cryptopro_a,
    cryptopro_a::GostCryptoProA,
    cryptopro_a::Scalar
);
gost_verify_for_curve!(
    verify_test_param_set,
    test_param_set::GostTestParamSet,
    test_param_set::Scalar
);
