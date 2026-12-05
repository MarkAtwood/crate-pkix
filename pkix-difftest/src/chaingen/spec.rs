//! What to generate: a declarative description of a certificate chain
//! (PKIX-mg8u).
//!
//! A spec is data, not a builder in the fluent sense: every field is
//! public and every constructor returns something a caller can then edit
//! field by field. That shape is deliberate. The generator exists to be
//! driven by a property-based strategy, and a strategy produces values —
//! so the thing it produces has to be an inspectable, comparable,
//! shrinkable value rather than a sequence of method calls. It also means
//! a failing case can be printed, pasted into a test, and read.
//!
//! # The dimensions
//!
//! The fields here are not a survey of X.509. They are the inputs that
//! change an RFC 5280 §6.1 verdict, which is a much shorter list:
//!
//! * **Chain shape** — length, self-issued links, and certificates in
//!   the bundle that are not links in the chain ([`CrossSignSpec`]).
//! * **Name constraints** — form, permitted against excluded, nesting
//!   down the chain, and the empty subtree set.
//! * **Basic constraints** — `cA`, and `pathLenConstraint` against the
//!   depth actually below it.
//! * **Validity** — windows that straddle the evaluation instant, and
//!   its inclusive bounds.
//! * **Policies** — policy OIDs, mappings, and the three counters
//!   (`requireExplicitPolicy`, `inhibitPolicyMapping`,
//!   `inhibitAnyPolicy`).
//! * **Encoding** — per-extension criticality, and the same extension
//!   emitted twice.
//!
//! Anything that cannot change a §6.1 verdict is not here, because a
//! generator dimension that cannot produce a disagreement only costs
//! oracle runs.

use der::asn1::ObjectIdentifier;

use crate::InitialPolicyInputs;

/// A fixed instant inside every default validity window, as Unix
/// seconds: 2026-06-09T12:00:00Z.
///
/// The generator pins validation time rather than reading the clock.
/// A chain whose verdict depends on when the suite runs is a chain that
/// will disagree with its own recorded result some morning, and the
/// disagreement will be read as a verifier bug.
pub const DEFAULT_VALIDATION_TIME: u64 = 1_781_006_400;

/// Default `notBefore`, well before [`DEFAULT_VALIDATION_TIME`]:
/// 2020-01-01T00:00:00Z.
pub const DEFAULT_NOT_BEFORE: u64 = 1_577_836_800;

/// Default `notAfter`, well after [`DEFAULT_VALIDATION_TIME`] and inside
/// the `UTCTime` range this workspace supports: 2035-01-01T00:00:00Z.
pub const DEFAULT_NOT_AFTER: u64 = 2_051_222_400;

/// The organization every generated DN sits under.
///
/// Every subject is `CN=<cn>,O=<DN_ORGANIZATION>`, which gives the
/// `directoryName` name-constraint dimension something to constrain: a
/// subtree of `O=pkix-difftest` either contains a subject or does not,
/// and both cases are reachable from a one-field change to a spec.
pub const DN_ORGANIZATION: &str = "pkix-difftest generated";

/// `id-kp-serverAuth` (RFC 5280 §4.2.1.12).
pub const EKU_SERVER_AUTH: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");
/// `id-kp-clientAuth`.
pub const EKU_CLIENT_AUTH: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2");

/// Three unrelated policy OIDs under the ISO example arc, for the policy
/// dimension. The arc is `1.3.6.1.4.1.99999`, which is in private
/// enterprise space and assigned to nobody, so a generated certificate
/// cannot be confused with one asserting a real policy.
pub const POLICY_A: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.99999.1");
/// See [`POLICY_A`].
pub const POLICY_B: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.99999.2");
/// See [`POLICY_A`].
pub const POLICY_C: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.99999.3");

/// `basicConstraints` as a spec states it.
///
/// `critical` is separate from the values because RFC 5280 §4.2.1.9 says
/// a CA certificate MUST mark it critical, and a generator that could
/// not emit the non-conforming case could not test what a verifier does
/// with one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BasicConstraintsSpec {
    /// The `cA` boolean.
    pub ca: bool,
    /// `pathLenConstraint`. Meaningful only when `ca` is true; a spec may
    /// state it anyway, because a non-CA certificate carrying one is
    /// itself a case worth generating.
    pub path_len: Option<u8>,
    /// Whether to mark the extension critical.
    pub critical: bool,
}

impl BasicConstraintsSpec {
    /// A conforming CA: `cA` true, no path length, critical.
    #[must_use]
    pub const fn ca() -> Self {
        Self {
            ca: true,
            path_len: None,
            critical: true,
        }
    }

    /// A conforming CA with `pathLenConstraint` set.
    #[must_use]
    pub const fn ca_with_path_len(path_len: u8) -> Self {
        Self {
            ca: true,
            path_len: Some(path_len),
            critical: true,
        }
    }

    /// A conforming end entity: `cA` false, critical.
    #[must_use]
    pub const fn end_entity() -> Self {
        Self {
            ca: false,
            path_len: None,
            critical: true,
        }
    }
}

/// One `GeneralSubtree` (RFC 5280 §4.2.1.10) as a spec states it.
///
/// `minimum` and `maximum` are not here. §4.2.1.10 says conforming CAs
/// MUST NOT use them and that applications SHOULD treat a present one as
/// an error, so a generator emitting them would be producing a chain
/// whose correct verdict is "reject, malformed" in every dimension at
/// once — which is a lint question rather than a path-validation one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubtreeSpec {
    /// A `dNSName` subtree, e.g. `"example.com"`.
    Dns(String),
    /// A `directoryName` subtree, as an RFC 4514 string, e.g.
    /// `"O=pkix-difftest generated"`.
    DirectoryName(String),
    /// An `rfc822Name` subtree, e.g. `"example.com"` for a whole domain.
    Rfc822(String),
    /// A `uniformResourceIdentifier` subtree, e.g. `".example.com"`.
    Uri(String),
    /// An `iPAddress` subtree as address-plus-mask bytes: 8 bytes for
    /// IPv4, 32 for IPv6 (§4.2.1.10).
    IpAddress(Vec<u8>),
}

/// `nameConstraints` as a spec states it.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct NameConstraintsSpec {
    /// `permittedSubtrees`. Absent when empty, unless
    /// [`empty_permitted`](Self::empty_permitted) is set.
    pub permitted: Vec<SubtreeSpec>,
    /// `excludedSubtrees`. Absent when empty, unless
    /// [`empty_excluded`](Self::empty_excluded) is set.
    pub excluded: Vec<SubtreeSpec>,
    /// Emit `permittedSubtrees` as a present but empty SEQUENCE.
    ///
    /// §4.2.1.10 gives `GeneralSubtrees ::= SEQUENCE SIZE (1..MAX)`, so
    /// this is non-conforming DER and a strict decoder refuses it. It is
    /// a dimension because the refusal is the interesting part: a
    /// verifier that accepts an empty permitted set has to decide
    /// whether it permits everything or nothing, and those are opposite
    /// answers.
    pub empty_permitted: bool,
    /// As [`empty_permitted`](Self::empty_permitted), for
    /// `excludedSubtrees`.
    pub empty_excluded: bool,
    /// Whether to mark the extension critical. §4.2.1.10 says a
    /// conforming CA MUST, and a verifier that ignores a non-critical
    /// one it does not understand would let the whole constraint lapse.
    pub critical: bool,
}

impl NameConstraintsSpec {
    /// Permitted subtrees only, critical, as a conforming CA emits them.
    #[must_use]
    pub fn permitting(subtrees: Vec<SubtreeSpec>) -> Self {
        Self {
            permitted: subtrees,
            critical: true,
            ..Self::default()
        }
    }

    /// Excluded subtrees only, critical.
    #[must_use]
    pub fn excluding(subtrees: Vec<SubtreeSpec>) -> Self {
        Self {
            excluded: subtrees,
            critical: true,
            ..Self::default()
        }
    }
}

/// `policyConstraints` (RFC 5280 §4.2.1.11) as a spec states it.
///
/// Both fields are `OPTIONAL` in the ASN.1 and the extension is
/// meaningless with neither, which is itself a case: a present extension
/// with an empty SEQUENCE is non-conforming and a verifier has to decide
/// what to do with it. A spec states that as `Some(..)` with both
/// counters `None`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct PolicyConstraintsSpec {
    /// `requireExplicitPolicy`: the number of additional certificates
    /// that may appear before an acceptable policy is required.
    pub require_explicit_policy: Option<u32>,
    /// `inhibitPolicyMapping`: the number before policy mapping is no
    /// longer permitted.
    pub inhibit_policy_mapping: Option<u32>,
}

/// An extension the spec supplies pre-encoded.
///
/// The escape hatch, for two things the typed fields above cannot say:
/// an extension this module has no spec type for, and an extension whose
/// value is deliberately not what its OID says it should be. Both are
/// real dimensions — an unrecognised critical extension must fail a
/// chain under §6.1, and a malformed known one must not be read as
/// absent — and neither needs a typed field of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawExtensionSpec {
    /// The extension's OID.
    pub oid: ObjectIdentifier,
    /// Whether to mark it critical.
    pub critical: bool,
    /// The DER to place in `extnValue`'s OCTET STRING, verbatim.
    pub value: Vec<u8>,
}

/// One certificate to generate.
///
/// Build one with [`root`](Self::root), [`ca`](Self::ca) or
/// [`leaf`](Self::leaf) — each returns a certificate that conforms to
/// RFC 5280 for its position — then edit the field the test is about.
/// That keeps a spec in a test down to the one thing it varies, which is
/// what makes a generated failure readable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertSpec {
    /// The `CN` of this certificate's subject. The full DN is
    /// `CN=<cn>,O=<DN_ORGANIZATION>`.
    pub cn: String,
    /// Index into the [`KeyPool`] for this certificate's own key.
    ///
    /// [`KeyPool`]: super::keys::KeyPool
    pub key: usize,
    /// `serialNumber`, as a positive integer.
    pub serial: u64,
    /// `notBefore`, Unix seconds.
    pub not_before: u64,
    /// `notAfter`, Unix seconds.
    pub not_after: u64,
    /// Take the issuer's subject DN as this certificate's own, making it
    /// self-issued in the RFC 5280 §3.2 sense.
    ///
    /// The key-rollover shape, and a dimension because §6.1.3 does not
    /// count a self-issued intermediate against `pathLenConstraint` and
    /// §6.1.4 does not apply name constraints to it. A verifier that
    /// treats one as an ordinary link rejects chains it should accept.
    ///
    /// Set it with a different [`key`](Self::key) from the issuer's; the
    /// same key and the same DN would make the certificate a duplicate
    /// of its issuer rather than a rollover of it.
    pub self_issued: bool,
    /// `basicConstraints`, or absent.
    pub basic_constraints: Option<BasicConstraintsSpec>,
    /// `keyUsage` bits to assert, as (bit position, ..) per §4.2.1.3 —
    /// `digitalSignature` is 0, `keyCertSign` 5, `cRLSign` 6.
    ///
    /// `None` omits the extension. The extension is always emitted
    /// critical when present, which §4.2.1.3 says a conforming CA SHOULD
    /// do; a non-critical `keyUsage` is a lint finding rather than a
    /// path-validation dimension, since §6.1 reads the bits either way.
    pub key_usage_bits: Option<Vec<u8>>,
    /// `nameConstraints`, or absent.
    pub name_constraints: Option<NameConstraintsSpec>,
    /// `certificatePolicies`. Empty omits the extension.
    pub policies: Vec<ObjectIdentifier>,
    /// `policyMappings`, as (issuerDomainPolicy, subjectDomainPolicy)
    /// pairs. Empty omits the extension.
    pub policy_mappings: Vec<(ObjectIdentifier, ObjectIdentifier)>,
    /// `policyConstraints`, or absent.
    pub policy_constraints: Option<PolicyConstraintsSpec>,
    /// `inhibitAnyPolicy`'s skip count, or absent.
    pub inhibit_any_policy: Option<u32>,
    /// `extKeyUsage` purposes. Empty omits the extension.
    pub eku: Vec<ObjectIdentifier>,
    /// `dNSName` entries for `subjectAltName`. Empty omits the
    /// extension, which for a leaf means a verifier asked for a peer
    /// name has nothing to match.
    pub dns_names: Vec<String>,
    /// OIDs of extensions to emit a second time.
    ///
    /// §4.2 says a certificate MUST NOT include more than one instance
    /// of a given extension. The second copy is byte-identical to the
    /// first, which is the harder case: a verifier that takes the first
    /// match and stops reaches the same verdict as one that rejects the
    /// duplicate, so agreement here does not mean both read the rule.
    /// An OID named here that this certificate does not emit is ignored.
    pub duplicate: Vec<ObjectIdentifier>,
    /// Extensions supplied pre-encoded. See [`RawExtensionSpec`].
    pub raw_extensions: Vec<RawExtensionSpec>,
}

impl CertSpec {
    /// The fields every constructor shares: a wide validity window, no
    /// extensions, and nothing non-conforming.
    fn bare(cn: &str, key: usize, serial: u64) -> Self {
        Self {
            cn: cn.to_owned(),
            key,
            serial,
            not_before: DEFAULT_NOT_BEFORE,
            not_after: DEFAULT_NOT_AFTER,
            self_issued: false,
            basic_constraints: None,
            key_usage_bits: None,
            name_constraints: None,
            policies: Vec::new(),
            policy_mappings: Vec::new(),
            policy_constraints: None,
            inhibit_any_policy: None,
            eku: Vec::new(),
            dns_names: Vec::new(),
            duplicate: Vec::new(),
            raw_extensions: Vec::new(),
        }
    }

    /// A self-signed trust anchor: `cA` true, critical, `keyCertSign`
    /// and `cRLSign`.
    #[must_use]
    pub fn root(cn: &str, key: usize) -> Self {
        Self {
            basic_constraints: Some(BasicConstraintsSpec::ca()),
            key_usage_bits: Some(vec![5, 6]),
            ..Self::bare(cn, key, 1)
        }
    }

    /// An intermediate CA, same extensions as [`root`](Self::root) but
    /// issued by the certificate above it in the spec.
    #[must_use]
    pub fn ca(cn: &str, key: usize) -> Self {
        Self {
            basic_constraints: Some(BasicConstraintsSpec::ca()),
            key_usage_bits: Some(vec![5, 6]),
            ..Self::bare(cn, key, 2)
        }
    }

    /// An end-entity certificate: `cA` false, `digitalSignature`,
    /// `serverAuth`, and one `dNSName`.
    ///
    /// The `dNSName` is `<cn>.example.com`, so a spec that wants a peer
    /// name to match has one without stating it twice.
    #[must_use]
    pub fn leaf(cn: &str, key: usize) -> Self {
        Self {
            basic_constraints: Some(BasicConstraintsSpec::end_entity()),
            key_usage_bits: Some(vec![0]),
            eku: vec![EKU_SERVER_AUTH],
            dns_names: vec![format!("{cn}.example.com")],
            ..Self::bare(cn, key, 3)
        }
    }

    /// This certificate's `dNSName`, for a caller that wants to ask a
    /// verifier for the name the leaf actually carries.
    #[must_use]
    pub fn first_dns_name(&self) -> Option<&str> {
        self.dns_names.first().map(String::as_str)
    }
}

/// A certificate in the bundle that is not a link in the chain.
///
/// Cross-signing is the case this exists for: the same subject and the
/// same key, certified by a second issuer, so a path builder has two
/// ways up and the two may not reach the same anchor. It lands in
/// [`Chain::aux_certs_der`] rather than in the chain proper, which is
/// where the existing corpus loaders put a bundle member that is not a
/// link.
///
/// [`Chain::aux_certs_der`]: crate::Chain::aux_certs_der
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossSignSpec {
    /// The certificate to generate. Its `cn` and `key` are usually
    /// copied from a chain member, which is what makes it a cross-sign
    /// rather than an unrelated certificate.
    pub cert: CertSpec,
    /// Index into [`ChainSpec::certs`] of the certificate whose subject
    /// and key issue this one.
    pub issuer: usize,
}

/// A whole chain to generate, plus the question to ask about it.
///
/// `certs` is **root first**: `certs[0]` is self-signed and becomes the
/// trust anchor, each subsequent entry is issued by the one before it,
/// and the last is the leaf. That is the order a generator builds in,
/// because a certificate cannot be signed before its issuer's key is
/// known. [`Chain`] holds certificates leaf-first, and the builder
/// reverses them.
///
/// [`Chain`]: crate::Chain
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainSpec {
    /// Root first, leaf last. At least one entry.
    pub certs: Vec<CertSpec>,
    /// Bundle members that are not links in the chain.
    pub cross_signed: Vec<CrossSignSpec>,
    /// The instant to validate at, Unix seconds.
    pub validation_time: u64,
    /// Peer identities the leaf is required to present, as
    /// [`Chain::expected_peer_names`].
    ///
    /// [`Chain::expected_peer_names`]: crate::Chain::expected_peer_names
    pub peer_names: Vec<String>,
    /// Purposes the leaf is required to assert, as
    /// [`Chain::required_leaf_ekus`].
    ///
    /// [`Chain::required_leaf_ekus`]: crate::Chain::required_leaf_ekus
    pub required_leaf_ekus: Vec<String>,
    /// The RFC 5280 §6.1.1 initial inputs.
    pub policy_inputs: InitialPolicyInputs,
    /// A label for reports. The builder prefixes it with `generated::`.
    pub label: String,
}

impl ChainSpec {
    /// A conforming chain of `depth` CA certificates above one leaf,
    /// using keys `0..=depth` from the pool.
    ///
    /// `depth` 1 is the two-certificate case — a root and a leaf. This is
    /// the control every other spec is a departure from: if it does not
    /// pass every oracle, nothing built on top of it means anything.
    ///
    /// # Panics
    ///
    /// If `depth` is 0, or if the chain would need more keys than the
    /// pool holds, since each certificate takes its own key -- a chain of
    /// `depth` CAs plus one leaf needs `depth + 1`.
    #[must_use]
    pub fn conforming(depth: usize) -> Self {
        assert!(depth > 0, "a chain needs at least a root and a leaf");
        assert!(
            depth < super::keys::POOL_SIZE,
            "depth {depth} needs {} keys, pool holds {}",
            depth + 1,
            super::keys::POOL_SIZE
        );
        let mut certs = vec![CertSpec::root("root", 0)];
        for level in 1..depth {
            certs.push(CertSpec {
                serial: u64::try_from(level).unwrap_or(u64::MAX) + 1,
                ..CertSpec::ca(&format!("ca{level}"), level)
            });
        }
        // `CertSpec::leaf` hard-codes serial 3, which collides with the
        // last intermediate's `level + 1` at depth 3 exactly. RFC 5280
        // §4.1.2.2 requires a serial to be unique per issuer, and two
        // certificates in one chain sharing one is normally harmless
        // here only because their issuer DNs differ -- so a perturbation
        // that makes a DN coincide turns the collision into a rejection
        // that reads as a verifier defect. It did: `SelfIssued { index: 2 }`
        // on `conforming(3)` made the last intermediate take its own
        // issuer's DN, which gave it and the leaf the same issuer and
        // the same serial, and pkix-path rightly refused the chain while
        // the property expected a conforming key rollover to pass.
        //
        // Serial = position + 1 for every certificate, so the control
        // chain has no collision to find at any depth.
        let leaf = CertSpec {
            serial: u64::try_from(depth).unwrap_or(u64::MAX - 1) + 1,
            ..CertSpec::leaf("leaf", depth)
        };
        let peer_names = leaf.first_dns_name().map(|n| vec![n.to_owned()]);
        certs.push(leaf);
        Self {
            certs,
            cross_signed: Vec::new(),
            validation_time: DEFAULT_VALIDATION_TIME,
            peer_names: peer_names.unwrap_or_default(),
            required_leaf_ekus: vec!["serverAuth".to_owned()],
            policy_inputs: InitialPolicyInputs::default(),
            label: format!("conforming-depth-{depth}"),
        }
    }

    /// The leaf, which is the last entry.
    ///
    /// # Panics
    ///
    /// If `certs` is empty, which no constructor here produces and which
    /// [`build`] rejects.
    ///
    /// [`build`]: super::build()
    #[must_use]
    pub fn leaf(&self) -> &CertSpec {
        self.certs
            .last()
            .expect("a chain spec has at least one certificate")
    }

    /// Mutable access to the leaf, for a test that varies it.
    ///
    /// # Panics
    ///
    /// As [`leaf`](Self::leaf).
    pub fn leaf_mut(&mut self) -> &mut CertSpec {
        self.certs
            .last_mut()
            .expect("a chain spec has at least one certificate")
    }
}
