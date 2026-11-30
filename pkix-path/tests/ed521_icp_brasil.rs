//! The one certificate `pkix_path::ed521` exists to verify.
//!
//! ICP-Brasil's `AC Raiz Brasileira v7`, in
//! `third_party/trust-stores/br-icpbrasil/`. It is self-signed, so it is
//! its own complete test case, and it is the **only** real Ed521
//! signature available anywhere -- DOC-ICP-01.01 publishes no test
//! vectors and no other implementation exists to borrow one from.
//!
//! That is why the module warns against general use, and why this file
//! leans on negative cases: a single positive signature proves the happy
//! path and nothing else, so the refusals below are most of the
//! coverage there is.
//!
//! The module was developed against an independent Python
//! implementation written from DOC-ICP-01.01 in the same session, with
//! its intermediate values (decompressed `A` and `R`, the reduced `k`,
//! and `[S]B`) compared step by step. That cross-check is not
//! reproducible from this repository, which is part of why the module
//! says not to trust it beyond this certificate.

#![cfg(feature = "ed521")]

use der::{Decode as _, Encode as _};
use std::path::PathBuf;
use x509_cert::Certificate;

/// `id-Ed521` as ICP-Brasil assigns it. Not stated numerically in
/// DOC-ICP-01.01; see the module docs on why the certificate itself is
/// the authority for this binding.
const OID_ED521: &str = "1.3.6.1.4.1.44588.2.1";

fn ac_raiz_v7() -> Option<(Certificate, Vec<u8>)> {
    let dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../third_party/trust-stores/br-icpbrasil");
    let mut pems: Vec<PathBuf> = std::fs::read_dir(&dir)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "pem"))
        .collect();
    pems.sort();
    for path in pems {
        let text = std::fs::read_to_string(&path).ok()?;
        let mut rest = text.as_str();
        while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
            rest = &rest[start..];
            let e = rest.find("-----END CERTIFICATE-----")?;
            let end = e + "-----END CERTIFICATE-----".len();
            if let Ok((_, doc)) = der::Document::from_pem(&rest[..end])
                && let Ok(c) = Certificate::from_der(doc.as_bytes())
                && c.signature_algorithm().oid.to_string() == OID_ED521
            {
                return Some((c, doc.as_bytes().to_vec()));
            }
            rest = &rest[end..];
        }
    }
    None
}

/// The key, signature and signed bytes, in the forms `verify` takes.
fn parts(cert: &Certificate, der_bytes: &[u8]) -> ([u8; 66], [u8; 132], Vec<u8>) {
    let spki = cert.tbs_certificate().subject_public_key_info();
    let key_bits = spki
        .subject_public_key
        .as_bytes()
        .expect("the key is whole octets");
    assert_eq!(
        key_bits.len(),
        66,
        "DOC-ICP-01.01 gives b = 528, so a key is 66 octets"
    );
    let sig_bits = cert.signature().as_bytes().expect("whole octets");
    assert_eq!(
        sig_bits.len(),
        132,
        "a signature is 2b/8 = 132 octets, R then S"
    );
    let mut key = [0u8; 66];
    let mut sig = [0u8; 132];
    key.copy_from_slice(key_bits);
    sig.copy_from_slice(sig_bits);
    let tbs = pkix_path::tbs_der_slice(der_bytes)
        .expect("the signed bytes")
        .to_vec();
    let _ = cert.tbs_certificate().to_der();
    (key, sig, tbs)
}

/// It verifies.
#[test]
fn the_ac_raiz_v7_signature_verifies() {
    let Some((cert, der_bytes)) = ac_raiz_v7() else {
        panic!("the br-icpbrasil store should hold AC Raiz Brasileira v7");
    };
    let (key, sig, tbs) = parts(&cert, &der_bytes);
    assert!(
        pkix_path::ed521::verify(&key, &sig, &tbs),
        "the AC Raiz Brasileira v7 self-signature must verify; it is the \
         only real Ed521 signature this implementation has"
    );
}

/// And altering any input does not.
///
/// Without these the test above is satisfied by a function returning
/// `true`, which for a module with no test vectors is the failure mode
/// that matters most.
#[test]
fn altering_any_input_fails() {
    let Some((cert, der_bytes)) = ac_raiz_v7() else {
        return;
    };
    let (key, sig, tbs) = parts(&cert, &der_bytes);

    let mut tampered_msg = tbs.clone();
    tampered_msg[tbs.len() / 2] ^= 0x01;
    assert!(
        !pkix_path::ed521::verify(&key, &sig, &tampered_msg),
        "a signature over altered bytes must not verify"
    );

    // R, the first half of the signature.
    let mut bad_r = sig;
    bad_r[0] ^= 0x01;
    assert!(
        !pkix_path::ed521::verify(&key, &bad_r, &tbs),
        "altering R must not still verify"
    );

    // S, the second half.
    let mut bad_s = sig;
    bad_s[66] ^= 0x01;
    assert!(
        !pkix_path::ed521::verify(&key, &bad_s, &tbs),
        "altering S must not still verify"
    );

    let mut bad_key = key;
    bad_key[0] ^= 0x01;
    assert!(
        !pkix_path::ed521::verify(&bad_key, &sig, &tbs),
        "altering the public key must not still verify"
    );
}

/// `S >= L` is refused rather than reduced.
///
/// RFC 8032 §5.2.7 requires `S` to be already reduced. Accepting an
/// unreduced `S` would make every signature malleable: `S + L` would
/// verify wherever `S` does, giving two distinct encodings of one
/// signature. That matters for anything deduplicating by signature
/// bytes.
#[test]
fn an_unreduced_s_is_refused() {
    let Some((cert, der_bytes)) = ac_raiz_v7() else {
        return;
    };
    let (key, sig, tbs) = parts(&cert, &der_bytes);
    let mut big_s = sig;
    // All-ones is far above L, which is 519 bits.
    big_s[66..].fill(0xff);
    assert!(
        !pkix_path::ed521::verify(&key, &big_s, &tbs),
        "S outside [0, L) must be refused"
    );
}

/// A non-canonical `y >= p` is refused at decoding.
///
/// The encoding is 527 bits of `y` plus a sign bit, so a `y` at or above
/// `p = 2^521 - 1` is representable and invalid. Accepting it would give
/// a second encoding of a valid point.
#[test]
fn a_non_canonical_y_is_refused() {
    let Some((cert, der_bytes)) = ac_raiz_v7() else {
        return;
    };
    let (_, sig, tbs) = parts(&cert, &der_bytes);
    // y = all ones below the sign bit, which exceeds p.
    let mut bad = [0xffu8; 66];
    bad[65] = 0x7f;
    assert!(
        !pkix_path::ed521::verify(&bad, &sig, &tbs),
        "a y >= p must be refused as non-canonical"
    );
}
