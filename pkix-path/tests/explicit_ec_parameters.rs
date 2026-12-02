#![cfg(feature = "ecdsa-sha1")]
//! A certificate whose EC key carries explicit domain parameters must
//! verify when the curve is one this crate implements.
//!
//! # The gap this covers
//!
//! RFC 5480 §2.1.1 offers two forms for an EC key's `parameters` field:
//! a `namedCurve` OID, and `specifiedCurve`, an X9.62 `SpecifiedECDomain`
//! carrying the field, coefficients, generator and order inline. RFC 3279
//! §2.3.5 permitted both, and ICAO Doc 9303 Part 12 §4.1.6.3 *requires*
//! the second for the machine-readable travel document PKI:
//!
//! > Explicit EC domain parameters MUST be used.
//!
//! `verifiers::ec_named_curve` read the field with
//! `decode_as::<ObjectIdentifier>()`, so a `SpecifiedECDomain` SEQUENCE
//! failed to decode, the curve came back `None`, and the verifier
//! reported `UnsupportedKey` -- for keys on P-256, P-384 and P-521,
//! whose arithmetic it fully implements. The curve was supported and
//! unreachable.
//!
//! Measured over `third_party/trust-stores/icao-csca/`: of 176 EC
//! certificates, 172 carry explicit parameters, and 79 of those are on a
//! curve named below. Those 79 were unverifiable for want of a curve
//! lookup rather than for want of a curve.
//!
//! # Why these two certificates
//!
//! Both are national CSCA roots from the vendored ICAO corpus, chosen
//! because each is self-signed *and* its self-signature verifies under
//! OpenSSL, which makes the certificate its own complete test vector:
//! the key that must be read and the signature that must be checked are
//! in one file, with an independent oracle agreeing it is valid.
//!
//! They are located by subject DN rather than by position, so
//! regenerating the corpus cannot silently point this test at a
//! different certificate. If a DN stops resolving the test says so
//! rather than skipping.

use der::{Decode as _, Encode as _};
use pkix_path::{DefaultVerifier, SignatureVerifier as _};
use sha2::{Digest as _, Sha256};
use std::path::PathBuf;
use x509_cert::Certificate;

/// P-521 with explicit parameters, `ecdsa-with-SHA256`: Lithuania's CSCA,
/// `CN=CSCA,O=ADIC under MOI,C=LT`.
const LITHUANIA: (&str, &str) = (
    "06c6b8ac119c4fb2f25091ab5eef54c162ac6bd8ae1de4fea4abc89709baca7f",
    "Lithuania (ADIC under MOI) CSCA, P-521",
);
/// P-256 with explicit parameters, `ecdsa-with-SHA256`: Benin's CSCA,
/// `CN=CSCA-Benin,...,C=BJ`.
/// Benin publishes three certificates under this DN. This is the root;
/// `0d87d473...` is a link certificate, signed by the previous
/// generation's key rather than its own, and pinning that one by
/// mistake produced an `InvalidSignature` that was the verifier being
/// correct about a certificate this test had no business calling
/// self-signed.
const BENIN: (&str, &str) = (
    "176f184d3a25c4c5e4a766dd983cfa1b2797f87fbbb00e8e29dfcaad7ca26dab",
    "Benin (ANIP) CSCA, P-256",
);

fn corpus() -> Vec<Certificate> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../third_party/trust-stores/icao-csca/icao-csca-cas.pem");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("vendored ICAO corpus missing at {}: {e}", path.display()));
    // Block by block, the same way `vendored_paths.rs` reads this corpus:
    // a block that `x509-cert`'s profile refuses is skipped rather than
    // fatal, so one malformed certificate cannot hide the rest.
    let mut out = Vec::new();
    let mut rest = text.as_str();
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        rest = &rest[start..];
        let end = rest
            .find("-----END CERTIFICATE-----")
            .expect("a BEGIN boundary should be followed by an END boundary")
            + "-----END CERTIFICATE-----".len();
        let (_, doc) = der::Document::from_pem(&rest[..end])
            .unwrap_or_else(|e| panic!("corpus block {}: {e}", out.len()));
        if let Ok(cert) = Certificate::from_der(doc.as_bytes()) {
            out.push(cert);
        }
        rest = &rest[end..];
    }
    out
}

/// By SHA-256 over the DER, not by subject DN.
///
/// A DN does not identify a certificate in this corpus. Lithuania
/// publishes three under `CN=CSCA,O=ADIC under MOI,C=LT` -- the P-521
/// one this test wants plus two signed `ecdsa-with-SHA1` -- so a DN
/// lookup silently picked a SHA-1 sibling, which `DefaultVerifier`
/// correctly refuses for the digest rather than the curve. The test then
/// "failed" for a reason it was not measuring.
///
/// Same hazard as the German store, where BSI dropped a `serialNumber`
/// RDN in 2019 and three generations began sharing one DN. The
/// fingerprint is the only identifier that distinguishes them.
fn by_fingerprint(certs: &[Certificate], (print, what): (&str, &str)) -> Certificate {
    certs
        .iter()
        .find(|c| {
            let der = c.to_der().expect("a parsed certificate must re-encode");
            hex(&Sha256::digest(der)) == print
        })
        .unwrap_or_else(|| {
            panic!(
                "no certificate in the vendored ICAO corpus has SHA-256 {print} \
                 ({what}); if the corpus was regenerated, re-derive the \
                 fingerprint rather than relaxing this lookup to a DN"
            )
        })
        .clone()
}

fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Verify `cert`'s own signature with its own key, which is what being a
/// self-signed root means.
fn verify_self_signature(cert: &Certificate) -> Result<(), String> {
    let tbs = cert
        .tbs_certificate()
        .to_der()
        .map_err(|e| format!("re-encoding TBSCertificate: {e}"))?;
    let spki_der = cert
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|e| format!("re-encoding SPKI: {e}"))?;
    let spki = spki::SubjectPublicKeyInfoRef::from_der(&spki_der)
        .map_err(|e| format!("decoding SPKI: {e}"))?;
    let sig = cert
        .signature()
        .as_bytes()
        .ok_or_else(|| "signature BitString is not whole bytes".to_string())?;
    DefaultVerifier
        .verify_signature(cert.signature_algorithm().into(), spki, &tbs, sig)
        .map_err(|e| format!("{e}"))
}

/// P-521 carried as explicit parameters still verifies.
#[test]
fn explicit_p521_parameters_verify() {
    let certs = corpus();
    let cert = by_fingerprint(&certs, LITHUANIA);
    verify_self_signature(&cert).unwrap_or_else(|e| {
        panic!(
            "{} is a self-signed P-521 root whose signature OpenSSL \
             accepts; this crate implements P-521, so refusing it means the \
             curve could not be identified from explicit parameters: {e}",
            LITHUANIA.1,
        )
    });
}

/// P-256 carried as explicit parameters still verifies.
#[test]
fn explicit_p256_parameters_verify() {
    let certs = corpus();
    let cert = by_fingerprint(&certs, BENIN);
    verify_self_signature(&cert).unwrap_or_else(|e| {
        panic!(
            "{} is a self-signed P-256 root whose signature OpenSSL \
             accepts; this crate implements P-256, so refusing it means the \
             curve could not be identified from explicit parameters: {e}",
            BENIN.1,
        )
    });
}

/// How much of the ICAO corpus this recovers, measured rather than
/// asserted from the curve census.
///
/// Every certificate in the corpus that is self-signed under
/// `DefaultVerifier` is counted. The number is pinned so that losing
/// explicit-parameter support again shows up as a drop here rather than
/// as two named certificates failing.
///
/// This is a floor, not a census: a certificate is counted only when it
/// is self-signed *and* on a curve with a supported digest, so link
/// certificates, SHA-1 signatures, brainpool curves and the RSA
/// majority are all excluded by construction.
#[test]
fn the_corpus_self_signature_count_does_not_regress() {
    let certs = corpus();
    let verified = certs
        .iter()
        .filter(|c| verify_self_signature(c).is_ok())
        .count();

    // Measured 2026-11-30, in three steps:
    //
    //   281  namedCurve lookup only
    //   319  + explicit-parameter recognition (`specified_curve`)
    //   367  + `bp256` and `bp384`
    //   377  + `brainpool_p512r1`, written here for want of a crate
    //   380  + reading a NULL `parameters` on an ECDSA algorithm
    //   385  + a brainpool SHA-1 path (`EcdsaSha1Verifier`)
    //
    // 104 certificates recovered in all, from a corpus of 609.
    //
    // That is fewer than the 79 corpus certificates that carry explicit
    // parameters on a supported curve, and the gap is this test's own
    // construction rather than a shortfall. A link certificate is not
    // self-signed, a SHA-1 signature is refused for its digest, and a
    // document signer is signed by its CSCA -- none of the three can be
    // counted by a self-signature check, and all three now verify
    // against their actual issuers in a way this test cannot see. 38 is
    // the floor of the effect, not its size.
    //
    // The floor leaves room for the corpus to grow or shrink; it is set
    // to catch explicit-parameter recognition being lost, which drops
    // the count straight back to 281.
    assert!(
        verified >= 380,
        "only {verified} of {} corpus certificates verify their own \
         signature; 385 did once SHA-1 reached brainpool, 380 with a NULL \
         ECDSA `parameters` field read, 377 with brainpoolP512r1, 367 with \
         bp256/bp384, 319 with explicit parameters alone, 281 with none",
        certs.len(),
    );
    eprintln!(
        "self-verifying: {verified} of {} corpus certificates",
        certs.len()
    );
}

/// A brainpool national root verifies, on both curves this build has.
///
/// These are the payoff of the whole exercise. Hong Kong's Immigration
/// Department signs on brainpoolP384r1 and Bosnia and Herzegovina's
/// IDDEEA on brainpoolP256r1, both with explicit domain parameters, and
/// neither was verifiable here until `bp384`/`bp256` were added
/// alongside the parameter recognition. Brainpool is the plurality
/// choice among the EC-using CSCAs -- 76 of 176 certificates, against
/// 79 split across all three NIST curves.
///
/// Both are self-signed with a conformant `signatureAlgorithm`, so
/// OpenSSL accepts them and nothing but the curve is under test.
#[cfg(all(feature = "bp256", feature = "bp384"))]
#[test]
fn brainpool_national_roots_verify() {
    let certs = corpus();
    for (print, what) in [
        (
            "0240e914e5960efa73520f17d31586c15c83bfa8befe940a40b1953fc3378f63",
            "Hong Kong Immigration Department CSCA, brainpoolP384r1",
        ),
        (
            "078d639b8bd72e2729d3a4fe1a82edad0aed923d5d6b72ce102c4ad50b1445f4",
            "Bosnia and Herzegovina (IDDEEA) CSCA, brainpoolP256r1",
        ),
    ] {
        let cert = by_fingerprint(&certs, (print, what));
        verify_self_signature(&cert)
            .unwrap_or_else(|e| panic!("{what} must verify its own signature: {e}"));
    }
}

/// Germany's CSCA roots verify. All eight of them.
///
/// Before any of today's work, none did. The archive is brainpool
/// throughout but not one curve throughout -- BSI moved across
/// generations, and measuring the 23 certificates gives
/// brainpoolP256r1 x9 (2 roots, 1 link, 6 signers), brainpoolP384r1 x6
/// (3 roots, 3 links), brainpoolP512r1 x6 (3 roots, 3 links) and
/// brainpoolP224r1 x2 (2 signers).
///
/// Four separate things had to change, and the order is the argument:
///
/// 1. **Explicit parameters** read at all, since Doc 9303 mandates them
///    and `ec_named_curve` only looked for an OID.
/// 2. **`bp256` and `bp384`** added, and **brainpoolP512r1 written**
///    here because no crate provides it. Six roots.
/// 3. **A NULL `parameters` field on an ECDSA algorithm** read rather
///    than refused, which RFC 5758 §3.2 forbids but
///    `check_oid_consistency` already ignored. Seventh root:
///    `serialNumber=013`, `ecdsa-with-SHA256` on brainpoolP256r1, with
///    nothing wrong with it but two bytes.
/// 4. **A brainpool SHA-1 path.** The eighth root,
///    `serialNumber=001`, signs `ecdsa-with-SHA1` over brainpoolP256r1,
///    and the old `EcdsaP256Sha1Verifier` was secp256r1 only -- so it
///    reported an unsupported key for a curve this crate implements.
///    `EcdsaSha1Verifier` dispatches across every curve the build has.
///
/// Each of the four was a case of something other than cryptography
/// deciding a national root was unusable: a parameter encoding, a
/// missing curve, an IETF profile rule, and a scope assumption about
/// who still uses SHA-1.
///
/// Nothing remains. The two document signers on brainpoolP224r1 were
/// the last holdout, and `pkix_path::brainpool_p224r1` implements that
/// curve too, so every curve BSI used across all four generations now
/// verifies.
///
/// # On SHA-1 in a root
///
/// SHA-1 stays behind the `ecdsa-sha1` feature, but not because a
/// SHA-1 root is unusable -- it is not, and this crate has never
/// treated it as such.
///
/// A root's self-signature is decorative. RFC 5280 §6.1.1(d) takes a
/// name and a key from an anchor and never reads the signature on the
/// certificate carrying them, which is why `pkix-truststore`'s loaders
/// verify no signature at all and say so: "Trust in the loaded anchors
/// derives entirely from trust in the input bytes." A SHA-1 root out of
/// a signed bundle loads exactly like any other. Choosing SHA-1 there
/// is unwise of the publisher and costs them nothing we should charge
/// them for.
///
/// Where SHA-1 genuinely matters is *below* the anchor, on a
/// certificate inside the path, where a collision lets an attacker have
/// one thing signed and present another. That is a different question
/// with a different answer, and under this workspace's own rules
/// (AGENTS.md, framework not policy) it belongs to the caller's
/// `ValidationPolicy` rather than to a verifier.
///
/// So the feature flag is a build-time "do not compile what you will
/// not use", not a judgement that a SHA-1 certificate is bad input. An
/// earlier version of this comment called declining SHA-1 "the one
/// refusal in this file that is about the algorithm rather than about
/// us", which ran the two cases together and got the root case
/// backwards.
#[test]
fn the_german_csca_roots_verify() {
    let certs = de_csca();
    assert_eq!(
        certs.len(),
        23,
        "the German CSCA archive holds 23 certificates"
    );

    let mut verified = 0;
    let mut unsupported_key = 0;
    let mut unsupported_alg = 0;
    for cert in &certs {
        match verify_self_signature_kind(cert) {
            Ok(()) => verified += 1,
            Err(pkix_path::VerificationErrorKind::UnsupportedKey) => unsupported_key += 1,
            Err(pkix_path::VerificationErrorKind::UnsupportedAlgorithm) => unsupported_alg += 1,
            Err(pkix_path::VerificationErrorKind::MalformedKey) => panic!(
                "a brainpool key is not malformed; reporting it so blames BSI \
                 for arithmetic this build does or does not have",
            ),
            Err(_) => {}
        }
    }
    assert_eq!(
        verified, 8,
        "ALL EIGHT German CSCA roots should verify their own signature",
    );
    assert_eq!(
        unsupported_alg, 0,
        "nothing should be refused for its algorithm: the four certificates \
         carrying a NULL `parameters` field are read, and SHA-1 now has a \
         brainpool path",
    );
    assert_eq!(
        unsupported_key, 0,
        "NO German certificate should report an unsupported key: every curve \
         BSI used across all four generations -- brainpoolP224r1, P256r1, \
         P384r1 and P512r1 -- is implemented now",
    );
    eprintln!("de-csca: {verified}/8 roots verify, {unsupported_key} unsupported keys");
}

/// The German CSCA archive, parsed.
fn de_csca() -> Vec<Certificate> {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../third_party/trust-stores/de-csca/de-csca-cas.pem");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut out = Vec::new();
    let mut rest = text.as_str();
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        rest = &rest[start..];
        let end = rest
            .find("-----END CERTIFICATE-----")
            .expect("a BEGIN boundary should be followed by an END boundary")
            + "-----END CERTIFICATE-----".len();
        let (_, doc) = der::Document::from_pem(&rest[..end]).expect("the archive is valid PEM");
        if let Ok(c) = Certificate::from_der(doc.as_bytes()) {
            out.push(c);
        }
        rest = &rest[end..];
    }
    out
}

/// The SHA-1 verifier reads explicit parameters too.
///
/// `EcdsaSha1Verifier` is a separate code path from
/// `DefaultVerifier`, with its own curve check and its own key
/// construction, and it had the same defect. Worse, after
/// `ec_named_curve` learned to read explicit parameters the two halves
/// disagreed: the curve check passed and key construction then failed,
/// reporting a malformed key for a key that is not malformed.
///
/// This is Russia's CSCA: P-256, explicit parameters,
/// `ecdsa-with-SHA1`, self-signed, and with a conformant
/// `signatureAlgorithm` carrying no `parameters` field.
///
/// That last clause is why it is Russia rather than Lithuania. The
/// obvious candidate -- Lithuania's P-256 generation, `06db7bf3...` --
/// also deviates from RFC 5758 §3.2 by carrying a `parameters` field on
/// an ECDSA signature algorithm, which this crate refuses outright. A
/// test using it would have been measuring two deviations at once and
/// failing on the one it was not about. 17 certificates across the ICAO
/// and German corpora do this, 4 of Germany's 23 among them; whether
/// refusing them is right is a separate question from this one.
#[test]
fn explicit_parameters_verify_under_the_sha1_verifier() {
    let certs = corpus();
    let cert = by_fingerprint(
        &certs,
        (
            "2e5f4e964e199c0904e12dacc09f80f0ff51955f942cba9f85ddcdb3dd7e383e",
            "Russia (FSUE STC Atlas) CSCA, P-256, ecdsa-with-SHA1",
        ),
    );
    let tbs = cert.tbs_certificate().to_der().expect("re-encodes");
    let spki_der = cert
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .expect("re-encodes");
    let spki = spki::SubjectPublicKeyInfoRef::from_der(&spki_der).expect("decodes");
    let sig = cert.signature().as_bytes().expect("whole bytes");
    pkix_path::EcdsaSha1Verifier
        .verify_signature(cert.signature_algorithm().into(), spki, &tbs, sig)
        .expect(
            "a self-signed P-256 root signed ecdsa-with-SHA1 over explicit              parameters must verify under the opt-in SHA-1 verifier",
        );
}

/// As [`verify_self_signature`], but returning the error *kind*, so a
/// test can assert which of several different things we are saying
/// rather than matching on a message.
fn verify_self_signature_kind(cert: &Certificate) -> Result<(), pkix_path::VerificationErrorKind> {
    let tbs = cert.tbs_certificate().to_der().expect("re-encodes");
    let spki_der = cert
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .expect("re-encodes");
    let spki = spki::SubjectPublicKeyInfoRef::from_der(&spki_der).expect("decodes");
    let sig = cert
        .signature()
        .as_bytes()
        .expect("a signature BitString should be whole bytes");
    DefaultVerifier
        .verify_signature(cert.signature_algorithm().into(), spki, &tbs, sig)
        .map_err(|e| e.kind())
}

/// A tampered brainpoolP512r1 signature is rejected.
///
/// Without this, `the_german_csca_roots_verify` proves less than it
/// looks: an implementation whose `verify_prehash` returned `Ok`
/// unconditionally would satisfy it completely. This is the other half
/// -- the arithmetic has to distinguish a good signature from a bad
/// one, not just accept things.
///
/// Flips one bit in the signed `TBSCertificate` rather than in the
/// signature, so the message changes while the encoding stays valid and
/// the failure has to come from the curve arithmetic rather than from a
/// DER parse.
#[test]
fn a_tampered_brainpool_p512r1_signature_is_rejected() {
    let certs = de_csca();
    let mut checked = 0;
    for cert in &certs {
        if verify_self_signature(cert).is_err() {
            continue; // only the roots that do verify can be tampered with
        }
        let mut tbs = cert.tbs_certificate().to_der().expect("re-encodes");
        // The serial number sits early in the TBSCertificate; flipping a
        // bit deep in the middle changes the message without disturbing
        // the outer DER this test re-signs over.
        let mid = tbs.len() / 2;
        tbs[mid] ^= 0x01;

        let spki_der = cert
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .expect("re-encodes");
        let spki = spki::SubjectPublicKeyInfoRef::from_der(&spki_der).expect("decodes");
        let sig = cert.signature().as_bytes().expect("whole bytes");
        let err = DefaultVerifier
            .verify_signature(cert.signature_algorithm().into(), spki, &tbs, sig)
            .expect_err("a signature over altered bytes must not verify");
        assert_eq!(
            err.kind(),
            pkix_path::VerificationErrorKind::InvalidSignature,
            "altering the signed bytes must fail the signature check itself, \
             not the key or algorithm lookup",
        );
        checked += 1;
    }
    assert_eq!(
        checked, 8,
        "all 8 verifying German roots should also reject a tampered message",
    );
}

/// brainpoolP224r1 point arithmetic verifies a real ECDSA signature.
///
/// This test exists because nothing else validates it. The other three
/// brainpool curves are exercised by real certificates: eight German
/// CSCA roots cover P512r1 and P384r1 and P256r1, and Hong Kong and
/// Bosnia cover two of those again. brainpoolP224r1 has no such witness.
/// Germany's two document signers *hold* bp224 keys, but their
/// signatures were made by the P512r1 CSCA above them, so verifying
/// those certificates exercises P512r1 and not this curve. Nothing in
/// any vendored corpus is signed **by** a bp224 key -- what those
/// signers sign is passport data, not certificates.
///
/// So `primefield`'s conformance suite covers the field and scalar
/// arithmetic, and this covers the part it cannot reach: point
/// addition, doubling and scalar multiplication, which is where
/// `EQUATION_A`, `EQUATION_B` and `GENERATOR` are actually used. A wrong
/// constant in any of the three passes every other test in this
/// workspace and fails this one.
///
/// # Provenance
///
/// Generated with OpenSSL, which also verifies it:
///
/// ```text
/// openssl ecparam -name brainpoolP224r1 -genkey -param_enc explicit \
///   -noout -out k.pem
/// printf 'pkix brainpoolP224r1 arithmetic test vector' > msg.bin
/// openssl dgst -sha256 -sign k.pem -out sig.der msg.bin
/// openssl pkey -in k.pem -pubout -outform DER -out spki.der
/// openssl dgst -sha256 -verify <(openssl pkey -in k.pem -pubout) \
///   -signature sig.der msg.bin        # Verified OK
/// ```
///
/// The SPKI carries **explicit** domain parameters, so this also covers
/// `specified_curve` recognizing brainpoolP224r1 from them rather than
/// from an OID -- which is the form Doc 9303 mandates and the form
/// Germany's signers use.
#[cfg(feature = "bp224")]
#[test]
fn brainpool_p224r1_verifies_a_real_signature() {
    const SPKI_HEX: &str = concat!(
        "308201133081d406072a8648ce3d02013081c8020101302806072a8648ce3d01",
        "01021d00d7c134aa264366862a18302575d1d787b09f075797da89f57ec8c0ff",
        "303c041c68a5e62ca9ce6c1c299803a6c1530b514e182ad8b0042a59cad29f43",
        "041c2580f63ccfe44138870713b1a92369e33e2135d266dbb372386c400b0439",
        "040d9029ad2c7e5cf4340823b2a87dc68c9e4ce3174c1e6efdee12c07d58aa56",
        "f772c0726f24c6b89e4ecdac24354b9e99caa3f6d3761402cd021d00d7c134aa",
        "264366862a18302575d0fb98d116bc4b6ddebca3a5a7939f020101033a000404",
        "2d334d1018b0222b2d494bf379e6afc671bdff81affc77b2b1d40aad794bb13e",
        "2f4b21abe9e0135eb4354070fd92b18bc99d4e39a6dd3f",
    );
    const SIG_HEX: &str = concat!(
        "303c021c624e046d5ae591ddbdb8ce92d328d4c27a3a24af64a1e4a0d57ed148",
        "021c17e1d1dffc89f66da293257b86bf34bfaf548fba28672357c9623c7b",
    );
    const MSG: &[u8] = b"pkix brainpoolP224r1 arithmetic test vector";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
            .collect()
    }

    let spki_der = unhex(SPKI_HEX);
    let sig = unhex(SIG_HEX);
    // Decoded twice because `SubjectPublicKeyInfoRef` is not `Copy` and
    // this test verifies twice: once for the good message, once for the
    // tampered one.
    let spki = || spki::SubjectPublicKeyInfoRef::from_der(&spki_der).expect("SPKI decodes");

    // ecdsa-with-SHA256, 1.2.840.10045.4.3.2, parameters absent.
    let alg = spki::AlgorithmIdentifier {
        oid: der::asn1::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
        parameters: None::<der::asn1::AnyRef<'_>>,
    };

    DefaultVerifier
        .verify_signature(alg, spki(), MSG, &sig)
        .expect("a real brainpoolP224r1 signature OpenSSL accepts must verify here");

    // And the other direction, so this is not satisfied by a verifier
    // that returns Ok: one flipped message byte must fail.
    let mut tampered = MSG.to_vec();
    tampered[0] ^= 0x01;
    let err = DefaultVerifier
        .verify_signature(alg, spki(), &tampered, &sig)
        .expect_err("a signature over altered bytes must not verify");
    assert_eq!(
        err.kind(),
        pkix_path::VerificationErrorKind::InvalidSignature
    );
}
