//! Ed448 in ICP-Brasil, root and subordinates.
//!
//! `third_party/trust-stores/br-icpbrasil/` holds four Ed448
//! certificates: the self-signed `AC Raiz Brasileira v6` and three
//! subordinates it issued -- INMETRO's CA, `AC Certisign OM-BR` and
//! `AC Soluti OM-BR`. No browser root program ships an Ed448 CA, so
//! this store is the only place a validator built against the web PKI
//! would meet one.
//!
//! The self-signature census in `every_root_verifies.rs` sees only the
//! root, because the other three are not self-issued. This covers what
//! that cannot: that the subordinates verify **against the root's key**,
//! which is the case that matters for a real chain.

#![cfg(feature = "ed448")]

use der::{Decode as _, Encode as _};
use pkix_path::{DefaultVerifier, SignatureVerifier as _};
use std::path::PathBuf;
use x509_cert::Certificate;

/// `id-Ed448`, RFC 8410 §3.
const OID_ED448: &str = "1.3.101.113";

fn br_icpbrasil() -> Vec<(Certificate, Vec<u8>)> {
    let dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../third_party/trust-stores/br-icpbrasil");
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

fn verify_against(cert: &Certificate, der_bytes: &[u8], issuer: &Certificate) -> bool {
    let Ok(tbs) = pkix_path::tbs_der_slice(der_bytes) else {
        return false;
    };
    let Ok(spki_der) = issuer.tbs_certificate().subject_public_key_info().to_der() else {
        return false;
    };
    let Ok(spki) = spki::SubjectPublicKeyInfoRef::from_der(&spki_der) else {
        return false;
    };
    let Some(sig) = cert.signature().as_bytes() else {
        return false;
    };
    DefaultVerifier
        .verify_signature(cert.signature_algorithm().into(), spki, tbs, sig)
        .is_ok()
}

/// All four Ed448 certificates verify, each against its own issuer.
///
/// The store holds a genuine three-level Ed448 hierarchy, not three
/// siblings under the root:
///
/// ```text
/// AC Raiz Brasileira v6   (self-signed)
///   └── INMETRO
///         ├── AC Certisign OM-BR
///         └── AC Soluti OM-BR
/// ```
///
/// An earlier version of this test asserted every subordinate named the
/// v6 root as issuer, which is false for the two leaves. Resolving each
/// certificate's issuer by DN instead exercises the whole chain, which
/// is the thing worth checking: an Ed448 signature made by an
/// intermediate is the case a real validation meets, and the
/// self-signature census in `every_root_verifies.rs` cannot see it.
#[test]
fn the_ed448_chain_verifies() {
    let certs = br_icpbrasil();
    let ed448: Vec<_> = certs
        .iter()
        .filter(|(c, _)| c.signature_algorithm().oid.to_string() == OID_ED448)
        .collect();
    assert_eq!(
        ed448.len(),
        4,
        "the store holds four Ed448 certificates: AC Raiz v6, INMETRO, \
         and the two OM-BR leaves"
    );

    let mut verified = 0;
    for (cert, der_bytes) in &ed448 {
        // The issuer is whichever certificate in the store carries the
        // matching subject -- itself, for the self-signed root.
        let issuer = certs
            .iter()
            .map(|(c, _)| c)
            .find(|c| c.tbs_certificate().subject() == cert.tbs_certificate().issuer())
            .unwrap_or_else(|| {
                panic!(
                    "no certificate in the store has the subject {} names as \
                     its issuer",
                    cert.tbs_certificate().subject()
                )
            });
        assert!(
            verify_against(cert, der_bytes, issuer),
            "{} must verify against its issuer {}",
            cert.tbs_certificate().subject(),
            issuer.tbs_certificate().subject(),
        );
        verified += 1;
    }
    assert_eq!(verified, 4, "all four should verify");

    // And the hierarchy really is three deep, so this is not four
    // self-signed certificates in a trench coat.
    let self_issued = ed448
        .iter()
        .filter(|(c, _)| c.tbs_certificate().subject() == c.tbs_certificate().issuer())
        .count();
    assert_eq!(
        self_issued, 1,
        "exactly one of the four is self-issued: the v6 root"
    );
}

/// A tampered message does not verify.
///
/// Ed448's arithmetic is upstream's, not this workspace's, so this is
/// lighter than the equivalent for `ed521` -- it checks the wiring (the
/// RFC 8410 raw-octet encodings, the empty context) rather than the
/// curve.
#[test]
fn a_tampered_ed448_message_fails() {
    let certs = br_icpbrasil();
    let Some((root, root_der)) = certs.iter().find(|(c, _)| {
        c.signature_algorithm().oid.to_string() == OID_ED448
            && c.tbs_certificate().subject() == c.tbs_certificate().issuer()
    }) else {
        panic!("AC Raiz Brasileira v6 should be present");
    };
    let tbs = pkix_path::tbs_der_slice(root_der).expect("signed bytes");
    let mut tampered = tbs.to_vec();
    tampered[tbs.len() / 2] ^= 0x01;

    let spki_der = root
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .expect("re-encodes");
    let spki = spki::SubjectPublicKeyInfoRef::from_der(&spki_der).expect("decodes");
    let sig = root.signature().as_bytes().expect("whole octets");
    assert!(
        DefaultVerifier
            .verify_signature(root.signature_algorithm().into(), spki, &tampered, sig)
            .is_err(),
        "a signature over altered bytes must not verify"
    );
}
