//! Turning a [`ChainSpec`] into signed DER (PKIX-mg8u).
//!
//! # Why this does not use `x509_cert::builder`
//!
//! x509-cert ships a `CertificateBuilder` driven by a `BuilderProfile`,
//! and for issuing a certificate that is the right tool. It is the wrong
//! tool here. A profile's job is to decide which extensions a certificate
//! of some kind ought to carry, and this generator's job is to emit
//! exactly what a spec says — including an extension twice, a critical
//! flag the RFC forbids, and a `pathLenConstraint` that contradicts the
//! chain below it. Every one of those is a thing a profile exists to
//! prevent.
//!
//! So the TBS is assembled directly, through a public-field mirror of
//! `TBSCertificate`. x509-cert 0.3 made the real type's fields private
//! and offers no constructor, and three test suites in this workspace
//! already carry the same mirror for the same reason
//! (`pkix-path/tests/support/raw_cert.rs` and its siblings). The ASN.1
//! layout is the RFC's, so the mirror encodes to the same bytes the real
//! type would.

use std::time::Duration;

use der::asn1::{BitString, Ia5String, ObjectIdentifier, OctetString};
use der::oid::AssociatedOid;
use der::{Any, Decode as _, Encode, Sequence};
use sha1::{Digest as _, Sha1};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::certificate::Version;
use x509_cert::ext::pkix::constraints::name::{GeneralSubtree, GeneralSubtrees};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, CertificatePolicies, ExtendedKeyUsage,
    InhibitAnyPolicy, NameConstraints, PolicyConstraints, PolicyMapping, PolicyMappings,
    SubjectAltName, SubjectKeyIdentifier,
};
use x509_cert::ext::{Extension, Extensions};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::{Time, Validity};

use super::keys::KeyPool;
use super::spec::{CertSpec, ChainSpec, DN_ORGANIZATION, NameConstraintsSpec, SubtreeSpec};
use crate::Chain;

/// `ecdsa-with-SHA256` (RFC 5758 §3.2).
///
/// `parameters` is absent rather than NULL: RFC 5758 §3.2 says the
/// parameters field MUST be absent for these OIDs, and an encoder that
/// writes NULL produces certificates some verifiers refuse.
const ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");

/// What went wrong turning a spec into certificates.
///
/// Every variant is a spec that cannot be encoded, not an I/O or crypto
/// failure: signing cannot fail for these keys, and nothing here touches
/// the filesystem. The spec is usually machine-generated, so the message
/// names the certificate as well as the problem.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GenError {
    /// A spec with no certificates in it.
    EmptyChain,
    /// A `CrossSignSpec` naming an issuer index that does not exist.
    NoSuchIssuer {
        /// The index the spec named.
        index: usize,
        /// How many certificates the chain holds.
        chain_len: usize,
    },
    /// A field could not be encoded as DER: a DN that is not valid
    /// RFC 4514, a `dNSName` that is not IA5, an `iPAddress` subtree of
    /// the wrong length.
    Encoding {
        /// The `cn` of the certificate being built.
        cert: String,
        /// What was being encoded.
        field: &'static str,
        /// The underlying error, which carries the position as well as
        /// the kind -- worth keeping structured, since a spec that fails
        /// to encode is usually machine-generated and the byte offset is
        /// the fastest way back to the field that did it.
        source: der::Error,
    },
    /// A validity bound outside what RFC 5280 can express.
    Validity {
        /// The `cn` of the certificate being built.
        cert: String,
        /// The offending instant, Unix seconds.
        unix: u64,
    },
}

impl std::fmt::Display for GenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyChain => f.write_str("a chain spec must hold at least one certificate"),
            Self::NoSuchIssuer { index, chain_len } => write!(
                f,
                "cross-signed certificate names issuer index {index}, but the chain holds {chain_len}"
            ),
            Self::Encoding {
                cert,
                field,
                source,
            } => write!(f, "{cert}: encoding {field}: {source}"),
            Self::Validity { cert, unix } => write!(
                f,
                "{cert}: {unix} is not a validity bound RFC 5280 can encode"
            ),
        }
    }
}

impl std::error::Error for GenError {}

type Result<T> = core::result::Result<T, GenError>;

// ---------------------------------------------------------------------------
// TBSCertificate mirror
// ---------------------------------------------------------------------------

/// Mirror of RFC 5280 `TBSCertificate` with public fields.
///
/// See the module docs for why this exists rather than
/// `x509_cert::TbsCertificate`.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct RawTbs {
    #[asn1(context_specific = "0", default = "Default::default")]
    version: Version,
    serial_number: SerialNumber,
    signature: AlgorithmIdentifierOwned,
    issuer: Name,
    validity: Validity,
    subject: Name,
    subject_public_key_info: SubjectPublicKeyInfoOwned,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    issuer_unique_id: Option<BitString>,
    #[asn1(context_specific = "2", tag_mode = "IMPLICIT", optional = "true")]
    subject_unique_id: Option<BitString>,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
    extensions: Option<Extensions>,
}

/// Mirror of RFC 5280 `Certificate` with public fields.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct RawCert {
    tbs_certificate: RawTbs,
    signature_algorithm: AlgorithmIdentifierOwned,
    signature: BitString,
}

// ---------------------------------------------------------------------------
// Encoding helpers
// ---------------------------------------------------------------------------

fn encoding_error(cert: &str, field: &'static str, source: der::Error) -> GenError {
    GenError::Encoding {
        cert: cert.to_owned(),
        field,
        source,
    }
}

/// `CN=<cn>,O=<DN_ORGANIZATION>`.
fn distinguished_name(cn: &str) -> Result<Name> {
    format!("CN={},O={DN_ORGANIZATION}", escape_rfc4514(cn))
        .parse()
        .map_err(|e: der::Error| encoding_error(cn, "subject DN", e))
}

/// Escapes `value` for use as an RFC 4514 attribute value.
///
/// A `cn` comes from a spec, and a spec may be machine-generated, so this
/// has to hold for any string rather than for the well-behaved ones. The
/// failure it prevents is quiet: a `cn` of `"leaf,O=somewhere else"`
/// pasted into the DN unescaped parses as *two* RDNs, so the certificate
/// would carry a subject the spec never described and a test built on it
/// would be asking a different question than it says.
///
/// RFC 4514 §2.4 lists three groups, and only the first is
/// position-independent:
///
/// * `"`, `+`, `,`, `;`, `<`, `>` and `\` anywhere in the value;
/// * a space or `#` as the **first** character;
/// * a space as the **last** character.
///
/// `=` is not on that list -- it is legal unescaped inside a value -- but
/// it is escaped here anyway, because an unescaped one is the other way a
/// value can read as structure to a human skimming a DN, and escaping it
/// is always accepted.
///
/// NUL is also on the RFC's list. It is escaped as `\00` rather than
/// `\\\0`: §3's grammar gives the hex form for it, and a bare backslash
/// followed by NUL is not a valid `pair`.
fn escape_rfc4514(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    let last = value.chars().count().saturating_sub(1);
    for (index, c) in value.chars().enumerate() {
        match c {
            '\0' => out.push_str("\\00"),
            '"' | '+' | ',' | ';' | '<' | '>' | '\\' | '=' => {
                out.push('\\');
                out.push(c);
            }
            // Leading space or `#`, and trailing space. A single-space
            // value is both first and last; escaping it once is enough,
            // and this arm is reached on the leading test.
            ' ' if index == 0 || index == last => {
                out.push('\\');
                out.push(c);
            }
            '#' if index == 0 => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

/// RFC 5280 §4.1.2.5: `UTCTime` through 2049, `GeneralizedTime` from 2050.
///
/// `Validity`'s own encoder applies the same rule, so the variant chosen
/// here only has to be in range for its type; choosing it explicitly
/// keeps the error attributable to a bound rather than to the pair.
fn time_from_unix(cert: &str, unix: u64) -> Result<Time> {
    /// 2050-01-01T00:00:00Z, the first instant RFC 5280 encodes as
    /// `GeneralizedTime`.
    const GENERALIZED_FROM: u64 = 2_524_608_000;
    let duration = Duration::from_secs(unix);
    if unix < GENERALIZED_FROM {
        der::asn1::UtcTime::from_unix_duration(duration)
            .map(Time::UtcTime)
            .map_err(|_| GenError::Validity {
                cert: cert.to_owned(),
                unix,
            })
    } else {
        der::asn1::GeneralizedTime::from_unix_duration(duration)
            .map(Time::GeneralTime)
            .map_err(|_| GenError::Validity {
                cert: cert.to_owned(),
                unix,
            })
    }
}

/// An `Extension` from an OID, a criticality and pre-encoded contents.
fn extension(
    cert: &str,
    field: &'static str,
    oid: ObjectIdentifier,
    critical: bool,
    value: &[u8],
) -> Result<Extension> {
    Ok(Extension {
        extn_id: oid,
        critical,
        extn_value: OctetString::new(value).map_err(|e| encoding_error(cert, field, e))?,
    })
}

/// An `Extension` whose contents are a DER-encodable value.
fn encoded_extension<T: Encode + AssociatedOid>(
    cert: &str,
    field: &'static str,
    value: &T,
    critical: bool,
) -> Result<Extension> {
    let der = value.to_der().map_err(|e| encoding_error(cert, field, e))?;
    extension(cert, field, T::OID, critical, &der)
}

/// A DER `BIT STRING` asserting the given bit positions, numbered from
/// the most significant bit of the first octet (RFC 5280 §4.2.1.3's
/// `KeyUsage` numbering).
///
/// DER requires the trailing zero bits to be dropped, so the unused-bit
/// count comes from the highest asserted position rather than from the
/// buffer length. An empty set gives an empty BIT STRING, which is what
/// a spec asking for no bits should produce and which is itself
/// non-conforming -- §4.2.1.3 says at least one bit MUST be set.
fn key_usage_bits(cert: &str, bits: &[u8]) -> Result<BitString> {
    let Some(&highest) = bits.iter().max() else {
        return BitString::new(0, Vec::new()).map_err(|e| encoding_error(cert, "keyUsage", e));
    };
    let byte_len = usize::from(highest) / 8 + 1;
    let mut bytes = vec![0u8; byte_len];
    for &bit in bits {
        bytes[usize::from(bit) / 8] |= 0x80u8 >> (bit % 8);
    }
    let unused = 7 - (highest % 8);
    BitString::new(unused, bytes).map_err(|e| encoding_error(cert, "keyUsage", e))
}

/// RFC 5280 §4.2.1.2 method 1: the SHA-1 of the subject public key's
/// BIT STRING contents, excluding the tag, length and unused-bit octet.
fn subject_key_identifier(cert: &str, spki_der: &[u8]) -> Result<SubjectKeyIdentifier> {
    let spki = SubjectPublicKeyInfoOwned::from_der(spki_der)
        .map_err(|e| encoding_error(cert, "subjectPublicKeyInfo", e))?;
    let key_bytes = spki.subject_public_key.raw_bytes();
    let digest = Sha1::digest(key_bytes);
    Ok(SubjectKeyIdentifier(
        OctetString::new(digest.as_slice())
            .map_err(|e| encoding_error(cert, "subjectKeyIdentifier", e))?,
    ))
}

fn general_name(cert: &str, subtree: &SubtreeSpec) -> Result<GeneralName> {
    match subtree {
        SubtreeSpec::Dns(name) => Ia5String::new(name.as_str())
            .map(GeneralName::DnsName)
            .map_err(|e| encoding_error(cert, "dNSName subtree", e)),
        SubtreeSpec::Rfc822(name) => Ia5String::new(name.as_str())
            .map(GeneralName::Rfc822Name)
            .map_err(|e| encoding_error(cert, "rfc822Name subtree", e)),
        SubtreeSpec::Uri(name) => Ia5String::new(name.as_str())
            .map(GeneralName::UniformResourceIdentifier)
            .map_err(|e| encoding_error(cert, "URI subtree", e)),
        SubtreeSpec::DirectoryName(dn) => dn
            .parse::<Name>()
            .map(GeneralName::DirectoryName)
            .map_err(|e| encoding_error(cert, "directoryName subtree", e)),
        SubtreeSpec::IpAddress(bytes) => OctetString::new(bytes.as_slice())
            .map(GeneralName::IpAddress)
            .map_err(|e| encoding_error(cert, "iPAddress subtree", e)),
    }
}

fn general_subtrees(cert: &str, specs: &[SubtreeSpec]) -> Result<GeneralSubtrees> {
    specs
        .iter()
        .map(|s| {
            Ok(GeneralSubtree {
                base: general_name(cert, s)?,
                minimum: 0,
                maximum: None,
            })
        })
        .collect()
}

/// `nameConstraints`, including the two non-conforming empty-SEQUENCE
/// cases the spec can ask for.
///
/// `GeneralSubtrees ::= SEQUENCE SIZE (1..MAX)`, so an empty one cannot
/// be produced through the typed path -- `Vec::new()` encodes as absent
/// after the `Option`, not as an empty SEQUENCE. The bytes are therefore
/// assembled here: tag `A0`/`A1`, length 0.
fn name_constraints_extension(cert: &str, spec: &NameConstraintsSpec) -> Result<Extension> {
    if spec.empty_permitted || spec.empty_excluded {
        let mut inner = Vec::new();
        if spec.empty_permitted {
            inner.extend_from_slice(&[0xA0, 0x00]);
        } else if !spec.permitted.is_empty() {
            push_tagged(
                cert,
                &mut inner,
                0xA0,
                &general_subtrees(cert, &spec.permitted)?,
            )?;
        }
        if spec.empty_excluded {
            inner.extend_from_slice(&[0xA1, 0x00]);
        } else if !spec.excluded.is_empty() {
            push_tagged(
                cert,
                &mut inner,
                0xA1,
                &general_subtrees(cert, &spec.excluded)?,
            )?;
        }
        let mut der = vec![0x30];
        push_der_length(&mut der, inner.len());
        der.extend_from_slice(&inner);
        return extension(
            cert,
            "nameConstraints",
            NameConstraints::OID,
            spec.critical,
            &der,
        );
    }
    let constraints = NameConstraints {
        permitted_subtrees: if spec.permitted.is_empty() {
            None
        } else {
            Some(general_subtrees(cert, &spec.permitted)?)
        },
        excluded_subtrees: if spec.excluded.is_empty() {
            None
        } else {
            Some(general_subtrees(cert, &spec.excluded)?)
        },
    };
    encoded_extension(cert, "nameConstraints", &constraints, spec.critical)
}

/// Appends `subtrees` as an IMPLICIT context-specific constructed field.
///
/// `GeneralSubtrees` is a `Vec`, which encodes as `SEQUENCE OF`; the
/// IMPLICIT tagging in `NameConstraints` replaces that `30` with `A0` or
/// `A1`. Re-tagging the encoded bytes is enough because the length and
/// contents do not change.
fn push_tagged(cert: &str, out: &mut Vec<u8>, tag: u8, subtrees: &GeneralSubtrees) -> Result<()> {
    let der = subtrees
        .to_der()
        .map_err(|e| encoding_error(cert, "nameConstraints subtrees", e))?;
    let (first, rest) = der.split_first().ok_or_else(|| {
        encoding_error(
            cert,
            "nameConstraints subtrees",
            der::Error::from(der::ErrorKind::Failed),
        )
    })?;
    debug_assert_eq!(*first, 0x30, "GeneralSubtrees encodes as a SEQUENCE");
    out.push(tag);
    out.extend_from_slice(rest);
    Ok(())
}

/// DER definite-length encoding of `len`.
fn push_der_length(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap_or(0x7F));
        return;
    }
    let bytes = len.to_be_bytes();
    let first = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len() - 1);
    let significant = &bytes[first..];
    out.push(0x80 | u8::try_from(significant.len()).unwrap_or(1));
    out.extend_from_slice(significant);
}

// ---------------------------------------------------------------------------
// Extensions for one certificate
// ---------------------------------------------------------------------------

/// `subjectKeyIdentifier`, and `authorityKeyIdentifier` on anything not
/// self-signed.
///
/// RFC 5280 §4.2.1.2 makes the first a MUST for a conforming CA and
/// §4.2.1.1 the second. Unconditional rather than spec-driven, because
/// the control chain has to be conforming or every departure from it is
/// confounded by a second one nobody asked for. They also let a path
/// builder tell two cross-signed certificates apart without trial
/// signature verification, which is what the cross-signing dimension
/// needs.
fn push_key_identifiers(
    cert: &str,
    own_spki_der: &[u8],
    issuer_spki_der: &[u8],
    exts: &mut Extensions,
) -> Result<()> {
    exts.push(encoded_extension(
        cert,
        "subjectKeyIdentifier",
        &subject_key_identifier(cert, own_spki_der)?,
        false,
    )?);
    if issuer_spki_der != own_spki_der {
        let issuer_ski = subject_key_identifier(cert, issuer_spki_der)?;
        let akid = AuthorityKeyIdentifier {
            key_identifier: Some(issuer_ski.0),
            authority_cert_issuer: None,
            authority_cert_serial_number: None,
        };
        exts.push(encoded_extension(
            cert,
            "authorityKeyIdentifier",
            &akid,
            false,
        )?);
    }
    Ok(())
}

/// The four policy-processing extensions: `certificatePolicies`,
/// `policyMappings`, `policyConstraints` and `inhibitAnyPolicy`.
///
/// Together rather than one function each, because RFC 5280 §6.1.3(d)
/// through §6.1.4(b) reads them as one mechanism and a spec that sets
/// one usually sets another.
///
/// Criticality follows the RFC rather than the spec: §4.2.1.4 leaves
/// `certificatePolicies` to the issuer, while §4.2.1.5, §4.2.1.11 and
/// §4.2.1.14 each say MUST be critical. Varying those is a lint-domain
/// question, not a path-validation one, so there is no field for it.
fn push_policy_extensions(spec: &CertSpec, exts: &mut Extensions) -> Result<()> {
    let cert = spec.cn.as_str();

    if !spec.policies.is_empty() {
        let value = CertificatePolicies(
            spec.policies
                .iter()
                .map(|oid| x509_cert::ext::pkix::certpolicy::PolicyInformation {
                    policy_identifier: *oid,
                    policy_qualifiers: None,
                })
                .collect(),
        );
        exts.push(encoded_extension(
            cert,
            "certificatePolicies",
            &value,
            false,
        )?);
    }

    if !spec.policy_mappings.is_empty() {
        let value = PolicyMappings(
            spec.policy_mappings
                .iter()
                .map(|(issuer, subject)| PolicyMapping {
                    issuer_domain_policy: *issuer,
                    subject_domain_policy: *subject,
                })
                .collect(),
        );
        exts.push(encoded_extension(cert, "policyMappings", &value, true)?);
    }

    if let Some(pc) = &spec.policy_constraints {
        let value = PolicyConstraints {
            require_explicit_policy: pc.require_explicit_policy,
            inhibit_policy_mapping: pc.inhibit_policy_mapping,
        };
        exts.push(encoded_extension(cert, "policyConstraints", &value, true)?);
    }

    if let Some(skip) = spec.inhibit_any_policy {
        exts.push(encoded_extension(
            cert,
            "inhibitAnyPolicy",
            &InhibitAnyPolicy(skip),
            true,
        )?);
    }

    Ok(())
}

fn build_extensions(
    spec: &CertSpec,
    own_spki_der: &[u8],
    issuer_spki_der: &[u8],
) -> Result<Extensions> {
    let cert = spec.cn.as_str();
    let mut exts: Extensions = Vec::new();

    if let Some(bc) = &spec.basic_constraints {
        let value = BasicConstraints {
            ca: bc.ca,
            path_len_constraint: bc.path_len,
        };
        exts.push(encoded_extension(
            cert,
            "basicConstraints",
            &value,
            bc.critical,
        )?);
    }

    if let Some(bits) = &spec.key_usage_bits {
        let bitstring = key_usage_bits(cert, bits)?;
        let der = bitstring
            .to_der()
            .map_err(|e| encoding_error(cert, "keyUsage", e))?;
        exts.push(extension(
            cert,
            "keyUsage",
            x509_cert::ext::pkix::KeyUsage::OID,
            true,
            &der,
        )?);
    }

    push_key_identifiers(cert, own_spki_der, issuer_spki_der, &mut exts)?;

    if let Some(nc) = &spec.name_constraints {
        exts.push(name_constraints_extension(cert, nc)?);
    }

    push_policy_extensions(spec, &mut exts)?;

    if !spec.eku.is_empty() {
        exts.push(encoded_extension(
            cert,
            "extKeyUsage",
            &ExtendedKeyUsage(spec.eku.clone()),
            false,
        )?);
    }

    if !spec.dns_names.is_empty() {
        let names = spec
            .dns_names
            .iter()
            .map(|n| {
                Ia5String::new(n.as_str())
                    .map(GeneralName::DnsName)
                    .map_err(|e| encoding_error(cert, "subjectAltName", e))
            })
            .collect::<Result<Vec<_>>>()?;
        exts.push(encoded_extension(
            cert,
            "subjectAltName",
            &SubjectAltName(names),
            false,
        )?);
    }

    for raw in &spec.raw_extensions {
        exts.push(extension(
            cert,
            "raw extension",
            raw.oid,
            raw.critical,
            &raw.value,
        )?);
    }

    // Duplication, last, so a duplicate lands after everything a
    // verifier might read first. A copy is byte-identical to the
    // original, which makes it the harder case -- see
    // `CertSpec::duplicate`.
    let duplicates: Vec<Extension> = spec
        .duplicate
        .iter()
        .filter_map(|oid| exts.iter().find(|e| e.extn_id == *oid).cloned())
        .collect();
    exts.extend(duplicates);

    Ok(exts)
}

// ---------------------------------------------------------------------------
// One certificate
// ---------------------------------------------------------------------------

/// Builds and signs one certificate.
///
/// `issuer_dn` and `issuer_key` describe the signer; for a self-signed
/// root they are this certificate's own.
fn build_cert(
    spec: &CertSpec,
    subject_dn: &Name,
    issuer_dn: &Name,
    issuer_key: usize,
    keys: &KeyPool,
) -> Result<Vec<u8>> {
    let cert = spec.cn.as_str();
    let own_spki_der = keys.spki_der(spec.key);
    let issuer_spki_der = keys.spki_der(issuer_key);

    let signature_alg = AlgorithmIdentifierOwned {
        oid: ECDSA_WITH_SHA256,
        parameters: None::<Any>,
    };

    let serial = SerialNumber::new(&spec.serial.to_be_bytes())
        .map_err(|e| encoding_error(cert, "serialNumber", e))?;

    let tbs = RawTbs {
        version: Version::V3,
        serial_number: serial,
        signature: signature_alg.clone(),
        issuer: issuer_dn.clone(),
        validity: Validity::new(
            time_from_unix(cert, spec.not_before)?,
            time_from_unix(cert, spec.not_after)?,
        ),
        subject: subject_dn.clone(),
        subject_public_key_info: SubjectPublicKeyInfoOwned::from_der(&own_spki_der)
            .map_err(|e| encoding_error(cert, "subjectPublicKeyInfo", e))?,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(build_extensions(spec, &own_spki_der, &issuer_spki_der)?),
    };

    let tbs_der = tbs
        .to_der()
        .map_err(|e| encoding_error(cert, "TBSCertificate", e))?;
    let signature = keys.sign(issuer_key, &tbs_der);

    let raw = RawCert {
        tbs_certificate: tbs,
        signature_algorithm: signature_alg,
        signature: BitString::new(0, signature)
            .map_err(|e| encoding_error(cert, "signatureValue", e))?,
    };
    raw.to_der()
        .map_err(|e| encoding_error(cert, "Certificate", e))
}

// ---------------------------------------------------------------------------
// The chain
// ---------------------------------------------------------------------------

/// Builds a signed chain from a spec.
///
/// The returned [`Chain`] is what every oracle in this harness already
/// takes, so a generated chain and a corpus chain go through the same
/// code from here on. Certificates come out leaf-first, which is
/// [`Chain`]'s order and the reverse of the spec's.
///
/// # Errors
///
/// [`GenError`] when the spec cannot be encoded: an empty chain, a
/// cross-sign naming a nonexistent issuer, a DN or name that is not
/// valid for its ASN.1 type, or a validity bound RFC 5280 cannot
/// express. Signing itself cannot fail.
pub fn build(spec: &ChainSpec, keys: &KeyPool) -> Result<Chain> {
    if spec.certs.is_empty() {
        return Err(GenError::EmptyChain);
    }

    // Subject DNs first, because a self-issued certificate takes its
    // issuer's and so has to be resolved in order.
    let mut subject_dns: Vec<Name> = Vec::with_capacity(spec.certs.len());
    for (index, cert) in spec.certs.iter().enumerate() {
        let dn = if cert.self_issued && index > 0 {
            subject_dns[index - 1].clone()
        } else {
            distinguished_name(&cert.cn)?
        };
        subject_dns.push(dn);
    }

    let mut certs: Vec<Vec<u8>> = Vec::with_capacity(spec.certs.len());
    for (index, cert) in spec.certs.iter().enumerate() {
        let (issuer_dn, issuer_key) = if index == 0 {
            (subject_dns[0].clone(), cert.key)
        } else {
            (subject_dns[index - 1].clone(), spec.certs[index - 1].key)
        };
        certs.push(build_cert(
            cert,
            &subject_dns[index],
            &issuer_dn,
            issuer_key,
            keys,
        )?);
    }

    let mut aux: Vec<Vec<u8>> = Vec::with_capacity(spec.cross_signed.len());
    for cross in &spec.cross_signed {
        let issuer_index = cross.issuer;
        if issuer_index >= spec.certs.len() {
            return Err(GenError::NoSuchIssuer {
                index: issuer_index,
                chain_len: spec.certs.len(),
            });
        }
        let subject_dn = distinguished_name(&cross.cert.cn)?;
        aux.push(build_cert(
            &cross.cert,
            &subject_dn,
            &subject_dns[issuer_index],
            spec.certs[issuer_index].key,
            keys,
        )?);
    }

    // Built root-first, because a certificate cannot be signed before
    // its issuer's key is known. Chain holds them leaf-first.
    certs.reverse();

    Ok(Chain {
        certs_der: certs,
        crls: Vec::new(),
        aux_certs_der: aux,
        root_in_chain: true,
        label: format!("generated::{}", spec.label),
        validation_time_unix: Some(spec.validation_time),
        initial_policy_inputs: spec.policy_inputs.clone(),
        expected_peer_names: spec.peer_names.clone(),
        required_leaf_ekus: spec.required_leaf_ekus.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::{escape_rfc4514, key_usage_bits, push_der_length};
    use der::Encode as _;

    /// Every group in RFC 4514 §2.4, and the position rules that make two
    /// of them conditional.
    #[test]
    fn rfc4514_escaping_covers_every_reserved_position() {
        // Group 1: anywhere in the value.
        assert_eq!(escape_rfc4514("a,b"), r"a\,b");
        assert_eq!(escape_rfc4514("a+b"), r"a\+b");
        assert_eq!(escape_rfc4514(r"a\b"), r"a\\b");
        assert_eq!(escape_rfc4514("a\"b"), r#"a\"b"#);
        assert_eq!(escape_rfc4514("a;b"), r"a\;b");
        assert_eq!(escape_rfc4514("a<b>c"), r"a\<b\>c");

        // Group 2: leading space or `#` only.
        assert_eq!(escape_rfc4514(" lead"), r"\ lead");
        assert_eq!(escape_rfc4514("#lead"), r"\#lead");
        assert_eq!(
            escape_rfc4514("mid#dle"),
            "mid#dle",
            "a `#` that is not first needs no escape"
        );

        // Group 3: trailing space only.
        assert_eq!(escape_rfc4514("trail "), r"trail\ ");
        assert_eq!(
            escape_rfc4514("mid dle"),
            "mid dle",
            "an interior space needs no escape"
        );

        // Both ends at once, and the single character that is both.
        assert_eq!(escape_rfc4514(" both "), r"\ both\ ");
        assert_eq!(
            escape_rfc4514(" "),
            r"\ ",
            "a one-space value is first and last; one escape, not two"
        );

        // NUL takes the hex form, per §3's grammar.
        assert_eq!(escape_rfc4514("a\0b"), r"a\00b");

        // The common case is untouched.
        assert_eq!(escape_rfc4514("leaf"), "leaf");
        assert_eq!(escape_rfc4514(""), "");
    }

    /// The failure the escaping exists to prevent, stated directly: a cn
    /// that looks like structure must not become structure.
    #[test]
    fn a_cn_that_looks_like_a_dn_is_escaped_into_one_value() {
        let escaped = escape_rfc4514("leaf,O=somewhere else");
        assert!(
            !escaped.contains(",O="),
            "an unescaped `,O=` would parse as a second RDN: {escaped}"
        );
    }

    /// RFC 5280 §4.2.1.3 numbers `keyUsage` bits from the most
    /// significant bit of the first octet, and DER requires the trailing
    /// zero bits dropped -- so the unused-bit count comes from the
    /// highest asserted position, not from the buffer length.
    #[test]
    fn key_usage_bit_strings_are_minimally_encoded() {
        for (bits, expected) in [
            // digitalSignature alone: one bit used, seven unused.
            (vec![0u8], vec![0x03, 0x02, 0x07, 0x80]),
            // keyCertSign alone: six bits used, two unused.
            (vec![5], vec![0x03, 0x02, 0x02, 0x04]),
            // keyCertSign + cRLSign: seven bits used, one unused.
            (vec![5, 6], vec![0x03, 0x02, 0x01, 0x06]),
            // decipherOnly is bit 8, so a second octet appears.
            (vec![8], vec![0x03, 0x03, 0x07, 0x00, 0x80]),
        ] {
            let der = key_usage_bits("test", &bits)
                .expect("a bit list within one or two octets encodes")
                .to_der()
                .expect("BIT STRING encodes");
            assert_eq!(der, expected, "keyUsage bits {bits:?}");
        }
    }

    /// An empty bit list gives an empty BIT STRING. §4.2.1.3 says at
    /// least one bit MUST be set, so this is a non-conforming encoding
    /// the generator is able to emit on purpose.
    #[test]
    fn an_empty_key_usage_is_an_empty_bit_string() {
        let der = key_usage_bits("test", &[])
            .expect("an empty bit list encodes")
            .to_der()
            .expect("BIT STRING encodes");
        assert_eq!(der, vec![0x03, 0x01, 0x00]);
    }

    /// The hand-rolled length encoder, which only the empty-subtrees
    /// path uses -- and only for lengths a typed encoder would have
    /// handled, which is why it is worth pinning separately.
    #[test]
    fn der_lengths_use_the_short_form_below_128() {
        let mut out = Vec::new();
        push_der_length(&mut out, 0);
        push_der_length(&mut out, 2);
        push_der_length(&mut out, 127);
        assert_eq!(out, vec![0x00, 0x02, 0x7F]);

        let mut long = Vec::new();
        push_der_length(&mut long, 128);
        push_der_length(&mut long, 255);
        push_der_length(&mut long, 256);
        assert_eq!(long, vec![0x81, 0x80, 0x81, 0xFF, 0x82, 0x01, 0x00]);
    }
}
