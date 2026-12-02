//! Chains, drivers and crypto shims for measuring `pkix-path` beside
//! `rustls-webpki`.
//!
//! Items from `pkix-path` and `webpki` are named in backticks rather
//! than linked. Both are optional dependencies -- `_pkix` and `_webpki`
//! bring them in -- so with no features neither crate is in the graph
//! and an intra-doc link to either has no target. CI documents every
//! feature on its own (`cargo hack doc --each-feature`), and the empty
//! set is one of them.
//!
//! # What is being compared, and what is not
//!
//! `pkix_path::validate_path` performs RFC 5280 §6.1 path validation over
//! a chain the caller has already ordered. `webpki`'s
//! `EndEntityCert::verify_for_usage` performs path *building* over an
//! unordered intermediate set, then validation, then an Extended Key Usage
//! check. Those are not the same job, and no amount of harness design makes
//! them the same job.
//!
//! What the harness does instead is remove every difference it can and name
//! the ones it cannot:
//!
//! * **Removed.** Each chain is handed to webpki with exactly the
//!   intermediates its path needs and no others, so the search webpki
//!   performs has one candidate at every step. It still pays for the search
//!   machinery; it does not pay for exploring dead branches.
//! * **Removed.** Both sides are timed from the same starting material and
//!   to the same finishing line, twice over: once including certificate
//!   parsing and anchor preparation, once with as much of that hoisted out
//!   of the timed region as each API allows. The second number is not
//!   comparable across the two — see [`NOTE_HOISTING`] — and is reported as
//!   two separate facts rather than one ratio.
//! * **Named, not removed.** webpki also validates EKU. The benchmark
//!   measures that cost directly rather than arguing about it: one chain is
//!   run both with `KeyUsage::server_auth()` and with `wp::AnyEku`, which
//!   accepts anything, and the gap between them is the EKU bill.
//! * **Named, not removed.** The crypto is different and cannot be made the
//!   same. `pkix-path` verifies signatures with RustCrypto's portable Rust;
//!   webpki here uses `ring`, which is C and hand-written assembly. A
//!   benchmark of the two as users get them is therefore partly a benchmark
//!   of two signature implementations. [`nocrypto`] exists so that the path
//!   validation can also be measured with the signature work removed from
//!   both sides, which is the only configuration in which a difference can
//!   be attributed to the verifier rather than to the arithmetic.
//!
//! # The chains
//!
//! Real captured TLS chains from the `online::` suite of the vendored
//! x509-limbo corpus, re-derived into DER by
//! `scripts/extract-fixtures.py`. Every one is a corpus `SUCCESS` case, so
//! both verifiers are being timed on the path that reaches a verdict rather
//! than on an early rejection, and each carries the corpus's own
//! `validation_time` so no result depends on when the benchmark is run.

#![forbid(unsafe_code)]

/// One benchmark chain.
pub struct Chain {
    /// Fixture directory name, and the benchmark's id.
    pub name: &'static str,
    /// The corpus's `validation_time`, as seconds since the Unix epoch.
    pub now_unix: u64,
    /// End-entity certificate, DER.
    pub leaf: &'static [u8],
    /// Intermediates, DER, leaf-ward first.
    pub intermediates: &'static [&'static [u8]],
    /// The trust anchor, DER.
    pub anchor: &'static [u8],
    /// The algorithms this chain's verification path needs, as a label.
    pub algorithms: &'static str,
}

impl Chain {
    /// Total certificates in the path, anchor included.
    #[must_use]
    pub fn len(&self) -> usize {
        2 + self.intermediates.len()
    }

    /// Never empty: every chain has at least a leaf and an anchor.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        false
    }
}

macro_rules! chain {
    ($name:literal, $now:literal, $algorithms:literal, [$($inter:literal),* $(,)?]) => {
        Chain {
            name: $name,
            now_unix: $now,
            leaf: include_bytes!(concat!("../fixtures/", $name, "/00-leaf.der")),
            intermediates: &[
                $(include_bytes!(concat!("../fixtures/", $name, "/", $inter))),*
            ],
            anchor: include_bytes!(concat!("../fixtures/", $name, "/anchor.der")),
            algorithms: $algorithms,
        }
    };
}

/// Every chain, with the `validation_time` each fixture's `meta.json`
/// records.
///
/// The times are written out here rather than parsed at run time so the
/// benchmark needs no date library and no file I/O.
/// `tests/fixtures_agree.rs` checks each one against its `meta.json`, which
/// is what keeps this table from drifting away from the fixtures after a
/// re-extraction.
pub static CHAINS: &[Chain] = &[
    chain!(
        "rsa2048-d3",
        1_787_686_321,
        "RSA-2048, SHA-256",
        ["01-intermediate.der"]
    ),
    chain!(
        "rsa-mixed-d3",
        1_786_351_056,
        "RSA-2048 + RSA-4096, SHA-256/384",
        ["01-intermediate.der"]
    ),
    chain!(
        "rsa-d4",
        1_782_205_458,
        "RSA-4096 x2 + RSA-2048, SHA-256/384",
        ["01-intermediate.der", "02-intermediate.der"]
    ),
    chain!("p256-d2", 1_788_647_380, "ECDSA P-256, SHA-256", []),
    chain!(
        "p256-p384-d3",
        1_788_647_380,
        "ECDSA P-256 + P-384",
        ["01-intermediate.der"]
    ),
];

/// Why the pre-parsed numbers are two facts and not one ratio.
///
/// Both APIs let a caller do some work once and reuse it, and they do not
/// let a caller do the *same* work once.
///
/// `pkix_path::validate_path` takes `&[Certificate]` and `&[TrustAnchor]`,
/// so every certificate in the chain and the anchor's profile check can be
/// hoisted; the timed region is signature verification, name chaining,
/// validity, constraints and the policy tree.
///
/// webpki takes an `EndEntityCert` plus intermediates as raw
/// `CertificateDer`, and re-parses the intermediates inside
/// `verify_for_usage` on every call. Only the leaf parse and the anchor
/// decode can be hoisted. For a three-certificate chain that leaves one
/// intermediate parse inside the timed region that `pkix-path`'s number
/// does not contain.
///
/// So "pre-parsed" means "as much hoisted as the API permits", which is a
/// different amount on each side. Comparing the two pre-parsed figures
/// directly would credit `pkix-path` with webpki's intermediate parsing.
/// The end-to-end figures are the comparable pair; the pre-parsed ones say
/// how much of each verifier's own cost is parsing.
pub const NOTE_HOISTING: &str =
    "pre-parsed hoists a different amount on each side; see NOTE_HOISTING";

#[cfg(feature = "_pkix")]
pub mod pkix {
    //! Driving `pkix_path::validate_path`.

    use super::Chain;
    use der::Decode as _;
    use pkix_path::{CertificateWithDer, TrustAnchor, ValidationPolicy};
    use x509_cert::Certificate;

    /// The chain and anchor as `validate_path` wants them, with each
    /// certificate's own DER retained.
    ///
    /// `CertificateWithDer` rather than `Certificate`, because that is what
    /// a caller who has the bytes should hand over: path validation then
    /// takes the signed message as a subslice instead of rebuilding it with
    /// an encoder. Every one of these chains came from DER, as every real
    /// chain does.
    pub struct Prepared {
        /// Leaf first, then intermediates. The anchor is not in the chain.
        pub chain: Vec<CertificateWithDer<&'static [u8]>>,
        /// Exactly one anchor, from the fixture's `anchor.der`.
        pub anchors: Vec<TrustAnchor>,
        /// Fixed at the corpus's `validation_time`.
        pub policy: ValidationPolicy,
    }

    /// Parse a chain and build its anchor.
    ///
    /// # Panics
    ///
    /// Panics if a fixture does not parse or its anchor does not meet the
    /// CA profile. Both are properties of committed bytes, so either means
    /// the fixtures are broken rather than that an input was bad.
    #[must_use]
    pub fn prepare(c: &Chain) -> Prepared {
        let mut chain = Vec::with_capacity(c.len() - 1);
        chain.push(hold(c.leaf));
        for der in c.intermediates {
            chain.push(hold(der));
        }
        let anchor = TrustAnchor::from_cert(parse(c.anchor))
            .unwrap_or_else(|e| panic!("{}: anchor should meet the CA profile: {e:?}", c.name));
        Prepared {
            chain,
            anchors: vec![anchor],
            policy: ValidationPolicy::new(c.now_unix),
        }
    }

    fn parse(der: &[u8]) -> Certificate {
        Certificate::from_der(der).expect("fixture should be a valid certificate")
    }

    fn hold(der: &'static [u8]) -> CertificateWithDer<&'static [u8]> {
        CertificateWithDer::from_der(der).expect("fixture should be a valid certificate")
    }

    /// The same chain as bare `Certificate` values, for the comparison
    /// against retaining the DER.
    ///
    /// Not what a caller should do, and here only so the cost of not doing
    /// it can be measured: `validate_path` then has to rebuild each signed
    /// message with an encoder.
    #[must_use]
    pub fn prepare_parsed_only(c: &Chain) -> Vec<Certificate> {
        let mut chain = Vec::with_capacity(c.len() - 1);
        chain.push(parse(c.leaf));
        for der in c.intermediates {
            chain.push(parse(der));
        }
        chain
    }

    /// Everything, from DER to verdict.
    ///
    /// # Panics
    ///
    /// Panics if the chain does not validate. A benchmark of a failing
    /// validation measures the error path, so this is checked rather than
    /// ignored.
    pub fn end_to_end<V: pkix_path::SignatureVerifier>(c: &Chain, verifier: &V) {
        let p = prepare(c);
        pkix_path::validate_path(&p.chain, &p.anchors, &p.policy, verifier)
            .unwrap_or_else(|e| panic!("{} should validate: {e:?}", c.name));
    }

    /// Validation only, over an already-parsed chain and anchor.
    ///
    /// # Panics
    ///
    /// Panics if the chain does not validate, for the reason `end_to_end`
    /// does.
    pub fn validate_only<V: pkix_path::SignatureVerifier>(c: &Chain, p: &Prepared, verifier: &V) {
        pkix_path::validate_path(&p.chain, &p.anchors, &p.policy, verifier)
            .unwrap_or_else(|e| panic!("{} should validate: {e:?}", c.name));
    }

    /// Validation only, over a chain that did not keep its DER.
    ///
    /// # Panics
    ///
    /// Panics if the chain does not validate.
    pub fn validate_only_parsed<V: pkix_path::SignatureVerifier>(
        c: &Chain,
        chain: &[Certificate],
        p: &Prepared,
        verifier: &V,
    ) {
        pkix_path::validate_path(chain, &p.anchors, &p.policy, verifier)
            .unwrap_or_else(|e| panic!("{} should validate: {e:?}", c.name));
    }
}

#[cfg(feature = "_webpki")]
pub mod wp {
    //! Driving `webpki::EndEntityCert::verify_for_usage`.

    use super::Chain;
    use pki_types::{CertificateDer, UnixTime};
    use std::time::Duration;
    use webpki::{
        EndEntityCert, Error, ExtendedKeyUsageValidator, KeyPurposeIdIter, anchor_from_trusted_cert,
    };

    /// An Extended Key Usage policy that accepts every certificate.
    ///
    /// Not a realistic TLS configuration — it exists to price the EKU check
    /// that `pkix_path::validate_path` does not perform, by running one
    /// chain with it and once with `KeyUsage::server_auth` and
    /// subtracting.
    #[derive(Clone, Copy, Debug)]
    pub struct AnyEku;

    impl ExtendedKeyUsageValidator for AnyEku {
        fn validate(&self, _: KeyPurposeIdIter<'_, '_>) -> Result<(), Error> {
            Ok(())
        }
    }

    /// The chain as `verify_for_usage` wants it.
    pub struct Prepared<'a> {
        /// Owned DER for the leaf, so `EndEntityCert` can borrow it.
        pub leaf: CertificateDer<'a>,
        /// Intermediates, still DER: `verify_for_usage` re-parses these on
        /// every call and there is no API to hand it parsed ones.
        pub intermediates: Vec<CertificateDer<'a>>,
        /// The anchor's DER, kept alive for the `TrustAnchor` borrowed from it.
        pub anchor: CertificateDer<'a>,
        /// Fixed at the corpus's `validation_time`.
        pub time: UnixTime,
    }

    /// Wrap a chain's DER in webpki's input types.
    #[must_use]
    pub fn prepare(c: &Chain) -> Prepared<'static> {
        Prepared {
            leaf: CertificateDer::from(c.leaf),
            intermediates: c
                .intermediates
                .iter()
                .map(|d| CertificateDer::from(*d))
                .collect(),
            anchor: CertificateDer::from(c.anchor),
            time: UnixTime::since_unix_epoch(Duration::from_secs(c.now_unix)),
        }
    }

    /// Everything, from DER to verdict.
    ///
    /// # Panics
    ///
    /// Panics if the chain does not validate, so a benchmark cannot
    /// silently time the error path.
    pub fn end_to_end(
        c: &Chain,
        algs: &[&dyn pki_types::SignatureVerificationAlgorithm],
        eku: impl ExtendedKeyUsageValidator,
    ) {
        let p = prepare(c);
        let anchor = anchor_from_trusted_cert(&p.anchor).expect("fixture anchor should decode");
        let leaf = EndEntityCert::try_from(&p.leaf).expect("fixture leaf should parse");
        leaf.verify_for_usage(algs, &[anchor], &p.intermediates, p.time, eku, None, None)
            .unwrap_or_else(|e| panic!("{} should validate: {e}", c.name));
    }

    /// Validation with the leaf parse and anchor decode hoisted out.
    ///
    /// This is as much as webpki's API allows to be reused; the
    /// intermediates stay inside. See
    /// [`NOTE_HOISTING`][super::NOTE_HOISTING].
    ///
    /// # Panics
    ///
    /// Panics if the chain does not validate.
    pub fn validate_only(
        c: &Chain,
        leaf: &EndEntityCert<'_>,
        anchor: &pki_types::TrustAnchor<'_>,
        p: &Prepared<'_>,
        algs: &[&dyn pki_types::SignatureVerificationAlgorithm],
        eku: impl ExtendedKeyUsageValidator,
    ) {
        leaf.verify_for_usage(
            algs,
            core::slice::from_ref(anchor),
            &p.intermediates,
            p.time,
            eku,
            None,
            None,
        )
        .unwrap_or_else(|e| panic!("{} should validate: {e}", c.name));
    }

    /// RSA PKCS#1 and ECDSA P-256 only: the counterpart to
    /// `pkix-path`'s `rsa` + `p256`.
    pub static MIN_ALGS: &[&dyn pki_types::SignatureVerificationAlgorithm] = &[
        webpki::ring::RSA_PKCS1_2048_8192_SHA256,
        webpki::ring::RSA_PKCS1_2048_8192_SHA384,
        webpki::ring::ECDSA_P256_SHA256,
        webpki::ring::ECDSA_P256_SHA384,
    ];
}

pub mod nocrypto {
    //! Signature verification removed from both verifiers.
    //!
    //! `pkix-path` verifies with RustCrypto, which is portable Rust;
    //! `webpki` here verifies with `ring`, which is C and hand-written
    //! assembly for the same curves and moduli. Timing the two as a user
    //! gets them is a useful number, but it is not a measurement of path
    //! validation: most of it is two signature implementations, and no
    //! conclusion about the verifiers can be drawn from it.
    //!
    //! Both libraries take the signature primitive as a parameter --
    //! `pkix_path::SignatureVerifier` is a public trait, and webpki's
    //! algorithms are `&dyn pki_types::SignatureVerificationAlgorithm` --
    //! so both can be given one that does nothing and returns success.
    //! What is left running on each side is parsing, name chaining,
    //! validity, basic constraints, key usage, name constraints and the
    //! policy tree: the part that is actually the verifier.
    //!
    //! These accept every signature and must never be used for anything
    //! but measurement. They live in a crate that is `publish = false`,
    //! which is the only reason it is tolerable for them to exist.

    #[cfg(feature = "_pkix")]
    mod for_pkix {
        use pkix_path::{SignatureVerifier, VerificationError};
        use spki::{AlgorithmIdentifierRef, SubjectPublicKeyInfoRef};

        /// A [`SignatureVerifier`] that accepts everything.
        #[derive(Clone, Copy, Debug)]
        pub struct AcceptAny;

        impl SignatureVerifier for AcceptAny {
            fn verify_signature(
                &self,
                _algorithm: AlgorithmIdentifierRef<'_>,
                _issuer_spki: SubjectPublicKeyInfoRef<'_>,
                _message: &[u8],
                _signature: &[u8],
            ) -> Result<(), VerificationError> {
                Ok(())
            }
        }
    }

    #[cfg(feature = "_pkix")]
    pub use for_pkix::AcceptAny;

    #[cfg(feature = "_webpki")]
    mod for_webpki {
        use pki_types::{
            AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id,
        };

        /// A [`SignatureVerificationAlgorithm`] that accepts everything
        /// offered for one (public key, signature) algorithm pair.
        ///
        /// webpki selects an algorithm by matching both identifiers
        /// against the certificate, so a no-op cannot be a single
        /// wildcard: one of these is needed per pair the chains actually
        /// use, and a missing pair surfaces as
        /// `UnsupportedSignatureAlgorithm` rather than as a wrong
        /// measurement.
        #[derive(Debug)]
        pub struct AcceptAny {
            key: AlgorithmIdentifier,
            sig: AlgorithmIdentifier,
        }

        impl SignatureVerificationAlgorithm for AcceptAny {
            fn verify_signature(
                &self,
                _: &[u8],
                _: &[u8],
                _: &[u8],
            ) -> Result<(), InvalidSignature> {
                Ok(())
            }

            fn public_key_alg_id(&self) -> AlgorithmIdentifier {
                self.key
            }

            fn signature_alg_id(&self) -> AlgorithmIdentifier {
                self.sig
            }
        }

        static RSA_SHA256: AcceptAny = AcceptAny {
            key: alg_id::RSA_ENCRYPTION,
            sig: alg_id::RSA_PKCS1_SHA256,
        };
        static RSA_SHA384: AcceptAny = AcceptAny {
            key: alg_id::RSA_ENCRYPTION,
            sig: alg_id::RSA_PKCS1_SHA384,
        };
        static RSA_SHA512: AcceptAny = AcceptAny {
            key: alg_id::RSA_ENCRYPTION,
            sig: alg_id::RSA_PKCS1_SHA512,
        };
        static P256_SHA256: AcceptAny = AcceptAny {
            key: alg_id::ECDSA_P256,
            sig: alg_id::ECDSA_SHA256,
        };
        static P256_SHA384: AcceptAny = AcceptAny {
            key: alg_id::ECDSA_P256,
            sig: alg_id::ECDSA_SHA384,
        };
        static P384_SHA256: AcceptAny = AcceptAny {
            key: alg_id::ECDSA_P384,
            sig: alg_id::ECDSA_SHA256,
        };
        static P384_SHA384: AcceptAny = AcceptAny {
            key: alg_id::ECDSA_P384,
            sig: alg_id::ECDSA_SHA384,
        };

        /// Every (key, signature) pair the benchmark chains need, with the
        /// signature arithmetic removed.
        pub static ACCEPT_ANY_ALGS: &[&dyn SignatureVerificationAlgorithm] = &[
            &RSA_SHA256,
            &RSA_SHA384,
            &RSA_SHA512,
            &P256_SHA256,
            &P256_SHA384,
            &P384_SHA256,
            &P384_SHA384,
        ];
    }

    #[cfg(feature = "_webpki")]
    pub use for_webpki::ACCEPT_ANY_ALGS;
}
