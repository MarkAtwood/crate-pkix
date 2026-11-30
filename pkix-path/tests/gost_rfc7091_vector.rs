//! GOST R 34.10-2012's own test example, from RFC 7091 §7.
//!
//! This is what stands in for a differential oracle. Our OpenSSL has no
//! GOST at all and no Rust crate implements the signature scheme, so
//! `pkix_path::gost_r3410` has nothing to be compared against. RFC 7091
//! §7 reproduces the standard's reference appendix, and because it gives
//! the intermediate values as well as the result, a wrong step is
//! localised rather than merely producing "invalid".
//!
//! The example is on `id-GostR3410-2001-TestParamSet`, which is why that
//! curve is defined alongside the CryptoPro-A one the real certificates
//! use. The verification equation is curve-independent, so this test
//! covers the equation and
//! `pkix-path/tests/gost_ru_national_roots.rs` covers the CryptoPro-A
//! parameters and the RFC 4491 encodings.

#[cfg(feature = "gost")]
mod vector {
    /// Verification key Q, RFC 7091 §7.1.7.
    const QX: &str = "7f2b49e270db6d90d8595bec458b50c58585ba1d4e9b788f6689dbd8e56fd80b";
    const QY: &str = "26f1b489d6701dd185c8413a977b3cbbaf64d1c593d26627dffb101a87ff77da";
    /// Signature, RFC 7091 §7.2.
    const R: &str = "41aa28d2f1ab148280cd9ed56feda41974053554a42767b83ad043fd39dc0493";
    const S: &str = "01456c64ba4642a1653c235a98a60249bcd6d3f746b631df928014f6c5bf9c40";
    /// The message representative e, RFC 7091 §7.2 and §7.3. Given
    /// directly by the RFC, which is why this test does not hash
    /// anything: the example states e without stating M, so it validates
    /// steps 1 and 4 through 7 and says nothing about the hash-to-integer
    /// conversion. That conversion is pinned by the certificate test
    /// instead, where a wrong byte order cannot verify by accident.
    const E: &str = "2dfbc1b372d89a1188c09c52e0eec61fce52032ab1022e8e67ece6672b043ee5";

    fn b32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        assert_eq!(s.len(), 64, "a 32-octet value is 64 hex characters");
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("valid hex");
        }
        out
    }

    /// The RFC's example verifies.
    #[test]
    fn the_standards_own_example_verifies() {
        assert!(
            pkix_path::gost_r3410::verify_test_param_set(
                &b32(QX),
                &b32(QY),
                &b32(R),
                &b32(S),
                &b32(E),
            ),
            "RFC 7091 §7's test example must verify; it is the only \
             independent check this implementation has"
        );
    }

    /// And a single altered bit does not.
    ///
    /// Without this the test above is satisfied by a function that
    /// returns `true`, which is the failure mode that matters most for
    /// an implementation with no oracle behind it.
    #[test]
    fn one_altered_bit_fails() {
        for (what, mut bytes) in [
            ("r", b32(R)),
            ("s", b32(S)),
            ("e", b32(E)),
            ("Qx", b32(QX)),
            ("Qy", b32(QY)),
        ] {
            bytes[31] ^= 0x01;
            let (qx, qy, r, s, e) = match what {
                "r" => (b32(QX), b32(QY), bytes, b32(S), b32(E)),
                "s" => (b32(QX), b32(QY), b32(R), bytes, b32(E)),
                "e" => (b32(QX), b32(QY), b32(R), b32(S), bytes),
                "Qx" => (bytes, b32(QY), b32(R), b32(S), b32(E)),
                _ => (b32(QX), bytes, b32(R), b32(S), b32(E)),
            };
            assert!(
                !pkix_path::gost_r3410::verify_test_param_set(&qx, &qy, &r, &s, &e),
                "flipping one bit of {what} must not still verify",
            );
        }
    }

    /// `r` or `s` at or above the group order is refused at step 1,
    /// rather than reduced and then checked.
    #[test]
    fn an_out_of_range_scalar_is_refused() {
        let all_ff = [0xffu8; 32];
        assert!(
            !pkix_path::gost_r3410::verify_test_param_set(
                &b32(QX),
                &b32(QY),
                &all_ff,
                &b32(S),
                &b32(E),
            ),
            "RFC 7091 §6.2 step 1 requires 0 < r < q",
        );
        assert!(
            !pkix_path::gost_r3410::verify_test_param_set(
                &b32(QX),
                &b32(QY),
                &b32(R),
                &all_ff,
                &b32(E),
            ),
            "RFC 7091 §6.2 step 1 requires 0 < s < q",
        );
        let zero = [0u8; 32];
        assert!(
            !pkix_path::gost_r3410::verify_test_param_set(
                &b32(QX),
                &b32(QY),
                &zero,
                &b32(S),
                &b32(E),
            ),
            "r = 0 is out of range",
        );
    }
}
