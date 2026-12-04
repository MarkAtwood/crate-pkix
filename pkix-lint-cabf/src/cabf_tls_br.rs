//! CA/Browser Forum TLS Baseline Requirements reference lints.
//!
//! This module provides lint implementations for the requirements in the CA/B Forum
//! Baseline Requirements for TLS Server Certificates.  Each lint has a stable ID
//! of the form `cabf.br.tls.<section>.<noun>`.
//!
//! # Lints provided
//!
//! Canonical CA/B Forum TLS BR:
//! <https://github.com/cabforum/servercert/blob/main/docs/BR.md>
//!
//! | ID | Citation | Severity | Applies to |
//! |----|----------|----------|-----------|
//! | [`cabf.br.tls.validity.max`](ValidityMaxLint) | [TLS BR §6.3.2](https://github.com/cabforum/servercert/blob/main/docs/BR.md#632-certificate-operational-periods-and-key-pair-usage-periods) (SC-081) | Error | Leaf |
//! | [`cabf.br.tls.signature.sha1_prohibited`](Sha1ProhibitedLint) | [TLS BR §7.1.3](https://github.com/cabforum/servercert/blob/main/docs/BR.md#713-algorithm-object-identifiers) | Error | Any |
//! | [`cabf.br.tls.spki.rsa_key_size`](RsaKeySizeLint) | [TLS BR §6.1.5](https://github.com/cabforum/servercert/blob/main/docs/BR.md#615-key-sizes) | Error | Any |
//! | [`cabf.br.tls.spki.ec_named_curve`](EcNamedCurveLint) | [TLS BR §7.1.3.1.2](https://github.com/cabforum/servercert/blob/main/docs/BR.md#71312-ecdsa) | Error | Any |
//! | [`cabf.br.tls.san.required`](SanRequiredLint) | [TLS BR §7.1.2.7.12](https://github.com/cabforum/servercert/blob/main/docs/BR.md#712712-subscriber-certificate-subject-alternative-name) | Error | Leaf |
//! | [`cabf.br.tls.san.criticality`](SanCriticalityLint) | [TLS BR §7.1.2.7.12](https://github.com/cabforum/servercert/blob/main/docs/BR.md#712712-subscriber-certificate-subject-alternative-name) | Error | Leaf |
//! | [`cabf.br.tls.eku.server_auth`](EkuServerAuthLint) | [TLS BR §7.1.2.7.10](https://github.com/cabforum/servercert/blob/main/docs/BR.md#712710-subscriber-certificate-extended-key-usage) | Error | Leaf |
//! | [`cabf.br.tls.bc.ca_flag`](BcCaFlagLint) | [TLS BR §7.1.2.10.4](https://github.com/cabforum/servercert/blob/main/docs/BR.md#712104-ca-certificate-basic-constraints) | Error | `IntermediateCa` |
//! | [`cabf.br.tls.cn.matches_san`](CnMatchesSanLint) | [TLS BR §7.1.4.3](https://github.com/cabforum/servercert/blob/main/docs/BR.md#7143-subscriber-certificate-common-name-attribute) | Error | Leaf |
//! | [`cabf.br.tls.aki.root_profile`](AkiRootProfileLint) | [TLS BR §7.1.2.1.3](https://github.com/cabforum/servercert/blob/main/docs/BR.md#71213-root-ca-authority-key-identifier) | Error | `IntermediateCa` |
//!
//! # Bundling these lints into a profile
//!
//! These lint types are bundled by `pkix_profiles_cabf::WebPkiProfile` via its
//! [`pkix_lint::LintProfile`] impl. Most callers should reach for the profile
//! rather than wiring the individual lints by hand:
//!
//! ```rust,no_run
//! // `cert` and `now_unix` are obtained from the calling context.
//! use pkix_profiles_cabf::WebPkiProfile;
//! use pkix_lint::{LintProfile, SubjectKind};
//! use x509_cert::Certificate;
//!
//! let cert: Certificate = unimplemented!("load from DER");
//! let now_unix: u64 = unimplemented!("current Unix epoch seconds");
//! let profile = WebPkiProfile;
//! let runner = profile.lint_runner();
//! let findings = runner.run_cert(&cert, SubjectKind::Leaf, 0, now_unix);
//! ```
//!
//! The canonical lint-list constructor is [`all_lints`]; the profile's
//! `LintProfile` impl simply returns those nine lints.
//!
//! # Position matters, so pass the real one
//!
//! Four of the nine are not `SubjectKind::Any`, and two of those four
//! ([`AkiRootProfileLint`] and [`BcCaFlagLint`]) ask questions only a CA
//! certificate owes an answer to. Running a whole chain through
//! [`pkix_lint::LintRunner::run_cert`] with `SubjectKind::Leaf` for every
//! position therefore does not merely miss findings, it manufactures
//! them: [`EkuServerAuthLint`] reports an `Error` on every intermediate
//! that correctly declines to assert `id-kp-serverAuth`. Use
//! [`pkix_lint::LintRunner::run_chain`], which takes a position per
//! certificate.

use core::fmt::Write as _;

use der::{Decode as _, asn1::ObjectIdentifier};
use x509_cert::{
    Certificate,
    ext::pkix::{AuthorityKeyIdentifier, SubjectAltName, SubjectKeyIdentifier, name::GeneralName},
};

use pkix_lint::{
    Lint, LintResult, Scope, Severity, SubjectKind,
    cert::{asserts_ca, find_extension, is_self_issued},
    truncate_for_detail,
};

// ---------------------------------------------------------------------------
// OID constants
//
// Each constant carries a normative citation in its doc comment.
// ---------------------------------------------------------------------------

/// SHA-1 with RSA encryption — RFC 3279 §2.2.1, PKCS #1.
/// Prohibited in TLS BR §7.1.3.
const SHA1_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.5");

/// ECDSA with SHA-1 — RFC 3279 §2.2.3.
/// Prohibited in TLS BR §7.1.3.
const ECDSA_WITH_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.1");

/// RSA encryption SPKI algorithm OID — RFC 3279 §2.3.1.
/// Used to detect RSA keys in `SubjectPublicKeyInfo`.
const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");

/// `id-ecPublicKey` (RFC 5480 §2.1.1), the algorithm identifier TLS BR
/// §7.1.3.1.2 requires an ECDSA key to use.
const ID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");

/// `SubjectAltName` extension OID — RFC 5280 §4.2.1.6.
const OID_SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");

/// `ExtendedKeyUsage` extension OID — RFC 5280 §4.2.1.12.
const OID_EXTENDED_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");

/// `BasicConstraints` extension OID — RFC 5280 §4.2.1.9.
const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");

/// id-kp-serverAuth — RFC 5280 §4.2.1.12, TLS BR §7.1.2.7.10.
const ID_KP_SERVER_AUTH: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");

/// `AuthorityKeyIdentifier` extension OID — RFC 5280 §4.2.1.1.
const OID_AUTHORITY_KEY_IDENTIFIER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.35");

/// `SubjectKeyIdentifier` extension OID — RFC 5280 §4.2.1.2.
const OID_SUBJECT_KEY_IDENTIFIER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");

/// `id-at-commonName` — RFC 4519 §2.3.
const OID_COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");

/// Seconds in one day (60 × 60 × 24).
const SECS_PER_DAY: u64 = 86_400;

/// Return the maximum permitted certificate validity period in seconds for a
/// leaf TLS certificate with the given `notBefore` issuance time, per CA/B
/// Forum Ballot SC-081.
///
/// SC-081 phases (UTC midnight on the effective date, seconds since Unix epoch):
/// - Before 2026-03-15T00:00:00Z (`1_773_532_800`): 398 days
/// - On/after 2026-03-15, before 2027-03-15: 200 days
/// - On/after 2027-03-15, before 2029-03-15: 100 days
/// - On/after 2029-03-15: 47 days
///
/// The cap phase is evaluated at the certificate's `notBefore` (issuance time),
/// not at the relying party's current time. This matches the SC-081 requirement:
/// the validity period cap in force at issuance governs the cert for its lifetime.
///
/// # Why this is duplicated
///
/// `pkix_profiles_cabf::sc081_validity_cap` is the public-facing copy of this
/// math. This file carries a `pub(crate)` duplicate to keep
/// `pkix-lint-cabf` from depending on `pkix-profiles-cabf` (the profile crate
/// depends on the lint crate, not the other way around — see AGENTS.md /
/// PKIX-9vnx.9.2.2 architectural invariant). Drift between the two copies
/// is pinned by a cross-validation test in `pkix-profiles-cabf/tests/`.
///
/// Epoch boundaries verified via:
/// `python3 -c "import calendar; print(calendar.timegm((YYYY,3,15,0,0,0,0,0,0)))"`
#[must_use]
pub(crate) const fn sc081_validity_cap(not_before_unix: u64) -> u64 {
    // Exact UTC midnight boundaries.
    const SC081_200D_EPOCH: u64 = 1_773_532_800; // 2026-03-15T00:00:00Z
    const SC081_100D_EPOCH: u64 = 1_805_068_800; // 2027-03-15T00:00:00Z
    const SC081_47D_EPOCH: u64 = 1_868_227_200; // 2029-03-15T00:00:00Z

    if not_before_unix >= SC081_47D_EPOCH {
        47 * SECS_PER_DAY
    } else if not_before_unix >= SC081_100D_EPOCH {
        100 * SECS_PER_DAY
    } else if not_before_unix >= SC081_200D_EPOCH {
        200 * SECS_PER_DAY
    } else {
        398 * SECS_PER_DAY
    }
}

// ---------------------------------------------------------------------------
// Lint 1 — cabf.br.tls.validity.max
// ---------------------------------------------------------------------------

/// Leaf certificate validity must not exceed the SC-081 phased cap.
///
/// CA/B Forum Ballot SC-081 introduces a phased reduction:
/// - Before 2026-03-15: 398 days
/// - 2026-03-15 to 2027-03-15: 200 days
/// - 2027-03-15 to 2029-03-15: 100 days
/// - 2029-03-15 onwards: 47 days
///
/// The cap phase is evaluated at the certificate's `notBefore` (issuance time),
/// not at the relying party's current time. This matches the SC-081 requirement:
/// the validity period cap that applied when the cert was issued governs that
/// cert for its lifetime.
///
/// # Canonical source
///
/// [TLS BR §6.3.2 Certificate operational periods and key pair usage periods](https://github.com/cabforum/servercert/blob/main/docs/BR.md#632-certificate-operational-periods-and-key-pair-usage-periods)
/// (SC-081 phased validity caps).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidityMaxLint;

impl Lint for ValidityMaxLint {
    fn id(&self) -> &'static str {
        "cabf.br.tls.validity.max"
    }

    fn citation(&self) -> &'static str {
        "CA/B Forum TLS BR §6.3.2 (SC-081)"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Leaf
    }

    fn title(&self) -> &str {
        "Leaf certificate validity must not exceed SC-081 cap"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("cabf-tls-br-6.3.2")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        // SC-081: cap is determined by issuance time (notBefore), not validation time.
        // `_now_unix` is intentionally ignored — it is the relying-party's current time,
        // which must not affect whether a certificate's validity period was compliant at
        // issuance.  A cert issued before 2026-03-15 under the 398-day cap remains valid
        // even when a relying party validates it after 2026-03-15 (the 200-day epoch).
        let tbs = cert.tbs_certificate();
        let not_before = tbs.validity().not_before.to_unix_duration().as_secs();
        let not_after = tbs.validity().not_after.to_unix_duration().as_secs();

        // Structurally invalid cert: notAfter precedes notBefore.
        // No separate validity-range lint exists that catches this case, so we
        // return Error here rather than silently passing (duration = 0 via
        // saturating_sub would always pass the cap check, masking the defect).
        if not_after < not_before {
            return LintResult::error(
                "leaf certificate notAfter precedes notBefore (inverted validity period)",
            );
        }

        let duration_secs = not_after - not_before;
        let cap = sc081_validity_cap(not_before);

        if duration_secs > cap {
            // Dynamic detail (Cow::Owned): report the actual non-conforming
            // duration vs the cap in effect for this issuance date. The cap
            // varies with issuance time (SC-081 has multiple effective dates),
            // so a static "exceeds cap" message would lose audit context.
            // Demonstrates Cow::Owned usage post-PKIX-ua6q migration.
            let duration_days = duration_secs / 86_400;
            let cap_days = cap / 86_400;
            LintResult::error(format!(
                "leaf certificate validity period {duration_days} days exceeds SC-081 cap of {cap_days} days at issuance"
            ))
        } else {
            LintResult::Pass
        }
    }
}

// ---------------------------------------------------------------------------
// Lint 2 — cabf.br.tls.signature.sha1_prohibited
// ---------------------------------------------------------------------------

/// No certificate in the chain may use SHA-1 as its signature algorithm.
///
/// Checks the outer `signatureAlgorithm` OID on the certificate structure.
/// Both `sha1WithRSAEncryption` (1.2.840.113549.1.1.5) and `ecdsa-with-SHA1`
/// (1.2.840.10045.4.1) are checked.
///
/// # Canonical source
///
/// [TLS BR §7.1.3 Algorithm object identifiers](https://github.com/cabforum/servercert/blob/main/docs/BR.md#713-algorithm-object-identifiers)
/// (umbrella; SHA-1 prohibition is in §7.1.3.2 Signature AlgorithmIdentifier).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Sha1ProhibitedLint;

impl Lint for Sha1ProhibitedLint {
    fn id(&self) -> &'static str {
        "cabf.br.tls.signature.sha1_prohibited"
    }

    fn citation(&self) -> &'static str {
        "CA/B Forum TLS BR §7.1.3"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Any
    }

    fn title(&self) -> &str {
        "SHA-1 signature algorithm prohibited"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("cabf-tls-br-7.1.3")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        let sig_alg = cert.signature_algorithm().oid;
        if matches!(sig_alg, SHA1_WITH_RSA | ECDSA_WITH_SHA1) {
            LintResult::error(
                "certificate uses SHA-1 signature algorithm, prohibited by TLS BR §7.1.3",
            )
        } else {
            LintResult::Pass
        }
    }
}

// ---------------------------------------------------------------------------
// Lint 3 — cabf.br.tls.spki.rsa_key_size
// ---------------------------------------------------------------------------

/// RSA certificates (leaf and intermediate CA) must have a modulus of at least
/// 2048 bits whose bit length is a multiple of 8.
///
/// TLS BR §6.1.5, in full:
///
/// > For RSA key pairs the CA SHALL:
/// >
/// > - Ensure that the modulus size, when encoded, is at least 2048 bits,
/// >   and;
/// > - Ensure that the modulus size, in bits, is evenly divisible by 8.
///
/// Non-RSA keys (ECDSA, Ed25519, etc.) return `NotApplicable`.
///
/// The RSA modulus bit length is computed from the DER-encoded `RSAPublicKey`
/// structure inside the `SubjectPublicKeyInfo` bit string and checked against
/// both bullets.
///
/// # Why the second bullet is part of this lint and not a second one
///
/// It is the second half of one sentence about one property of one field,
/// and both halves fail the same way — a key the CA was not permitted to
/// certify. An RSA-2052 modulus clears the 2048-bit floor and is still
/// forbidden; the BR wants both answers before it will accept the key, so
/// the lint gives both. Splitting them would hand an operator a second id
/// to deviate from and would invite deviating from the odd-looking one.
///
/// The divisibility rule is not arbitrary: a modulus whose bit length is
/// not a multiple of 8 is a key no standard generator produces, so it is
/// evidence about how the key was made rather than about its strength.
/// The BR declines to reason about such a key at all, and so does this
/// lint.
///
/// # Why bit-length, not byte-length
///
/// DER INTEGER encoding of unsigned values prepends a leading 0x00 byte when
/// the high bit of the first content byte would be 1 (to distinguish a
/// non-negative integer from a negative one). For a true 2048-bit modulus,
/// bit 2047 (0-indexed) is set — that is bit 7 of the first byte — so DER
/// prepends a 0x00, yielding 257 bytes in the INTEGER value field. A 2047-bit
/// modulus has its highest bit at position 2046 (bit 6 of the first byte,
/// bit 7 = 0), so no leading 0x00 is added and the value is 256 bytes.
///
/// A naive `n_bytes >= 256` check therefore accepts 2047-bit keys, which
/// violates the BR floor. This lint computes the actual bit length:
///
/// 1. Strip any leading 0x00 padding byte from the modulus INTEGER.
/// 2. Compute `(remaining_byte_len - 1) * 8 + (8 - leading_zero_bits)`,
///    i.e. the position (1-indexed) of the most-significant set bit.
/// 3. Reject if the result is less than 2048.
///
/// # Canonical source
///
/// [TLS BR §6.1.5 Key sizes](https://github.com/cabforum/servercert/blob/main/docs/BR.md#615-key-sizes).
///
/// # Provenance
///
/// The divisibility clause arrived under PKIX-9kag. Until then the lint
/// enforced only the 2048-bit floor, so it fired on the RSA-1024 root of
/// the x509-limbo `webpki::forbidden-weak-rsa-key-in-root` testcase and
/// not on the RSA-2052 root of `webpki::forbidden-rsa-not-divisible-by-8-in-root`
/// — a lint that existed, was named as the owner of a ground-truth
/// disagreement, and did not catch it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RsaKeySizeLint;

impl Lint for RsaKeySizeLint {
    fn id(&self) -> &'static str {
        "cabf.br.tls.spki.rsa_key_size"
    }

    fn citation(&self) -> &'static str {
        "CA/B Forum TLS BR §6.1.5"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Any
    }

    fn title(&self) -> &str {
        "RSA modulus must be at least 2048 bits and a multiple of 8 bits"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("cabf-tls-br-6.1.5")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        let spki = cert.tbs_certificate().subject_public_key_info();

        // Only check RSA keys.
        if spki.algorithm.oid != RSA_ENCRYPTION {
            return LintResult::NotApplicable;
        }

        // The SubjectPublicKeyInfo.subjectPublicKey bit string contains the
        // DER encoding of RSAPublicKey ::= SEQUENCE { modulus INTEGER,
        //                                              publicExponent INTEGER }
        let key_bytes = spki.subject_public_key.raw_bytes();

        rsa_modulus_bit_len(key_bytes).map_or(
            LintResult::error("RSA public key structure is unparseable"),
            |n_bits| {
                if n_bits < 2048 {
                    LintResult::error(format!(
                        "RSA key modulus is {n_bits} bits; TLS BR §6.1.5 \
                         requires at least 2048"
                    ))
                } else if n_bits % 8 != 0 {
                    LintResult::error(format!(
                        "RSA key modulus is {n_bits} bits, which is not evenly \
                         divisible by 8; TLS BR §6.1.5 requires both at least \
                         2048 bits and a bit length that is a multiple of 8"
                    ))
                } else {
                    LintResult::Pass
                }
            },
        )
    }
}

/// Parse DER-encoded `RSAPublicKey ::= SEQUENCE { modulus INTEGER, ... }` and
/// return the bit length of the modulus (i.e. the position of its
/// most-significant set bit, counted from 1).
///
/// The DER encoding of a non-negative INTEGER prepends a 0x00 padding byte
/// when the high bit of the first content byte would be set. This function
/// strips the optional padding before measuring, then counts leading zero
/// bits in the remaining first byte, so a 2047-bit modulus reports 2047
/// and a 2048-bit modulus reports 2048.
///
/// Returns `None` if the structure is malformed or the modulus is zero.
fn rsa_modulus_bit_len(der: &[u8]) -> Option<usize> {
    // Expect SEQUENCE tag 0x30.
    let (seq_content, _rest) = der_peel_tlv(der, 0x30)?;
    // First element inside SEQUENCE must be the modulus INTEGER (tag 0x02).
    let (mut int_value, _rest) = der_peel_tlv(seq_content, 0x02)?;

    // Strip a single leading 0x00 padding byte if it is purely a sign byte
    // (i.e. the next byte has its high bit set). DER forbids extra padding
    // bytes beyond this single sign byte.
    if int_value.len() >= 2 && int_value[0] == 0x00 && int_value[1] & 0x80 != 0 {
        int_value = &int_value[1..];
    }

    // Skip any all-zero leading bytes (they would indicate an over-encoded
    // value; under strict DER this should not occur, but we guard against it
    // rather than over-counting bits).
    while let Some((&first, rest)) = int_value.split_first() {
        if first == 0 {
            int_value = rest;
        } else {
            break;
        }
    }

    let (&high, _) = int_value.split_first()?;
    if high == 0 {
        return None; // modulus is zero — malformed
    }
    let leading_zeros = high.leading_zeros() as usize;
    Some((int_value.len() - 1) * 8 + (8 - leading_zeros))
}

/// Strip a DER TLV wrapper with the given `expected_tag` and return
/// `(value_bytes, remaining_bytes)`.  Returns `None` on mismatch or truncation.
fn der_peel_tlv(input: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8])> {
    let (tag, rest) = input.split_first()?;
    if *tag != expected_tag {
        return None;
    }
    let (len, rest) = parse_der_length(rest)?;
    if rest.len() < len {
        return None;
    }
    let (value, remaining) = rest.split_at(len);
    Some((value, remaining))
}

/// Parse a DER length field, returning `(length_value, remaining_bytes)`.
///
/// Handles short-form (1 byte) and long-form (2–4 byte) lengths.
/// Indefinite-length encoding is not supported (not valid in DER).
fn parse_der_length(input: &[u8]) -> Option<(usize, &[u8])> {
    let (first, rest) = input.split_first()?;
    if *first < 0x80 {
        // Short form: length is directly in this byte.
        return Some((*first as usize, rest));
    }
    // Long form: low 7 bits encode how many subsequent bytes hold the length.
    let n_bytes = (*first & 0x7f) as usize;
    if n_bytes == 0 || n_bytes > 4 || rest.len() < n_bytes {
        return None; // indefinite, > 4-byte length, or truncated
    }
    let (len_bytes, rest) = rest.split_at(n_bytes);
    let mut length: usize = 0;
    for &b in len_bytes {
        length = length.checked_shl(8)?.checked_add(b as usize)?;
    }
    Some((length, rest))
}

// ---------------------------------------------------------------------------
// Lint 4 — cabf.br.tls.san.required
// ---------------------------------------------------------------------------

/// Leaf certificates must have a non-empty `SubjectAltName` extension.
///
/// If the extension is absent the lint returns Error.
/// If the extension is present but contains no general names, the lint returns Error.
///
/// # Canonical source
///
/// [TLS BR §7.1.2.7.12 Subscriber Certificate Subject Alternative Name](https://github.com/cabforum/servercert/blob/main/docs/BR.md#712712-subscriber-certificate-subject-alternative-name).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SanRequiredLint;

impl Lint for SanRequiredLint {
    fn id(&self) -> &'static str {
        "cabf.br.tls.san.required"
    }

    fn citation(&self) -> &'static str {
        "CA/B Forum TLS BR §7.1.2.7.12"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Leaf
    }

    fn title(&self) -> &str {
        "Leaf certificate must include subjectAltName"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("cabf-tls-br-7.1.2.7.12")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        let Some(extensions) = cert.tbs_certificate().extensions() else {
            return LintResult::error("leaf certificate has no extensions; SubjectAltName absent");
        };

        let Some(san_ext) = extensions
            .iter()
            .find(|e| e.extn_id == OID_SUBJECT_ALT_NAME)
        else {
            return LintResult::error("SubjectAltName extension absent from leaf certificate");
        };

        // Decode SubjectAltName ::= GeneralNames ::= SEQUENCE OF GeneralName
        match x509_cert::ext::pkix::SubjectAltName::from_der(san_ext.extn_value.as_bytes()) {
            Ok(san) if san.0.is_empty() => {
                LintResult::error("SubjectAltName extension is present but contains no names")
            }
            Ok(_) => LintResult::Pass,
            // `pkix_lint::x509_profile::Rfc5280ExtensionSyntaxLint` reports the
            // decode (PKIX-64rb): a lint about an extension's contents has
            // nothing to say about contents it cannot read.
            Err(_) => LintResult::NotApplicable,
        }
    }
}

// ---------------------------------------------------------------------------
// Lint 5 — cabf.br.tls.eku.server_auth
// ---------------------------------------------------------------------------

/// Leaf certificates must assert id-kp-serverAuth in `ExtendedKeyUsage`.
///
/// If the EKU extension is absent the lint returns Error.
/// If the extension is present but does not include `id-kp-serverAuth`
/// (1.3.6.1.5.5.7.3.1) the lint returns Error.
///
/// # Canonical source
///
/// [TLS BR §7.1.2.7.10 Subscriber Certificate Extended Key Usage](https://github.com/cabforum/servercert/blob/main/docs/BR.md#712710-subscriber-certificate-extended-key-usage).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EkuServerAuthLint;

impl Lint for EkuServerAuthLint {
    fn id(&self) -> &'static str {
        "cabf.br.tls.eku.server_auth"
    }

    fn citation(&self) -> &'static str {
        "CA/B Forum TLS BR §7.1.2.7.10"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Leaf
    }

    fn title(&self) -> &str {
        "Leaf certificate must include id-kp-serverAuth EKU"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("cabf-tls-br-7.1.2.7.10")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        let Some(extensions) = cert.tbs_certificate().extensions() else {
            return LintResult::error(
                "leaf certificate has no extensions; ExtendedKeyUsage absent",
            );
        };

        let Some(eku_ext) = extensions
            .iter()
            .find(|e| e.extn_id == OID_EXTENDED_KEY_USAGE)
        else {
            return LintResult::error("ExtendedKeyUsage extension absent from leaf certificate");
        };

        match x509_cert::ext::pkix::ExtendedKeyUsage::from_der(eku_ext.extn_value.as_bytes()) {
            Ok(eku) => {
                if eku.0.contains(&ID_KP_SERVER_AUTH) {
                    LintResult::Pass
                } else {
                    LintResult::error(
                        "ExtendedKeyUsage does not include id-kp-serverAuth (1.3.6.1.5.5.7.3.1)",
                    )
                }
            }
            // `Rfc5280ExtensionSyntaxLint` reports the decode (PKIX-64rb).
            Err(_) => LintResult::NotApplicable,
        }
    }
}

// ---------------------------------------------------------------------------
// Lint 6 — cabf.br.tls.bc.ca_flag
// ---------------------------------------------------------------------------

/// Intermediate CA certificates must have `BasicConstraints` with cA=TRUE.
///
/// Checks the `BasicConstraints` extension (OID 2.5.29.19).
/// If the extension is absent the lint returns Error.
/// If the extension is present but `cA` is not `true` the lint returns Error.
///
/// # Canonical source
///
/// [TLS BR §7.1.2.10.4 CA Certificate Basic Constraints](https://github.com/cabforum/servercert/blob/main/docs/BR.md#712104-ca-certificate-basic-constraints).
/// This is the umbrella section cross-referenced by every per-CA-type
/// Sub CA profile (§7.1.2.2 Cross-Cert, §7.1.2.3 Technically-Constrained
/// Non-TLS, §7.1.2.5 Technically-Constrained TLS, §7.1.2.6 TLS); the
/// `IntermediateCa` applies_to scope covers them all.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BcCaFlagLint;

impl Lint for BcCaFlagLint {
    fn id(&self) -> &'static str {
        "cabf.br.tls.bc.ca_flag"
    }

    fn citation(&self) -> &'static str {
        "CA/B Forum TLS BR §7.1.2.10.4"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::IntermediateCa
    }

    fn title(&self) -> &str {
        "CA certificates must set BasicConstraints.cA=TRUE"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("cabf-tls-br-7.1.2.10.4")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        let Some(extensions) = cert.tbs_certificate().extensions() else {
            return LintResult::error(
                "intermediate CA certificate has no extensions; BasicConstraints absent",
            );
        };

        let Some(bc_ext) = extensions
            .iter()
            .find(|e| e.extn_id == OID_BASIC_CONSTRAINTS)
        else {
            return LintResult::error(
                "BasicConstraints extension absent from intermediate CA certificate",
            );
        };

        // `Rfc5280ExtensionSyntaxLint` reports the decode (PKIX-64rb).
        x509_cert::ext::pkix::BasicConstraints::from_der(bc_ext.extn_value.as_bytes()).map_or(
            LintResult::NotApplicable,
            |bc| {
                if bc.ca {
                    LintResult::Pass
                } else {
                    LintResult::error("BasicConstraints present but cA flag is not TRUE")
                }
            },
        )
    }
}

// ---------------------------------------------------------------------------
// Lint 7 — cabf.br.tls.cn.matches_san
// ---------------------------------------------------------------------------

/// A Subscriber certificate's `commonName`, if present, must be one of
/// the values in its `subjectAltName`, spelled the one way the BR
/// permits.
///
/// TLS BR §7.1.4.3, in full:
///
/// > If present, this attribute MUST contain exactly one entry that is
/// > one of the values contained in the Certificate's `subjectAltName`
/// > extension. The value of the field MUST be encoded as follows:
/// >
/// > - If the value is an IPv4 address, then the value MUST be encoded
/// >   as an IPv4Address as specified in RFC 3986, Section 3.2.2.
/// > - If the value is an IPv6 address, then the value MUST be encoded
/// >   in the text representation specified in RFC 5952, Section 4.
/// > - If the value is a Fully-Qualified Domain Name or Wildcard Domain
/// >   Name, then the value MUST be encoded as a character-for-character
/// >   copy of the `dNSName` entry value from the `subjectAltName`
/// >   extension. Specifically, all Domain Labels of the
/// >   Fully-Qualified Domain Name or FQDN portion of the Wildcard
/// >   Domain Name must be encoded as LDH Labels, and P-Labels MUST NOT
/// >   be converted to their Unicode representation.
///
/// # Why this is one lint and not nine
///
/// The requirement has one subject — the CN names something the SAN
/// also names, in a spelling fixed by the BR — and the interesting
/// cases are all the ways a spelling can drift from a canonical one
/// while still naming the same thing. `Example.COM` against
/// `example.com`, `test-測試.com` against `xn--test--wg5h0h.com`,
/// `0xC0A80101` and `192.168.001.001` against the four octets of
/// `192.168.1.1`, `2001:DB8::8A2E:370:7334` and
/// `2001:0db8:0000:0000:0000:0000:0000:0001` against sixteen octets:
/// nine findings, one rule. Splitting them into nine lints would give
/// an operator nine ids to deviate from and would still miss the tenth
/// spelling nobody thought of.
///
/// # The three comparisons
///
/// A CN passes if **any** of these holds:
///
/// 1. It is byte-identical to some `dNSName` entry in the SAN. This is
///    "character-for-character copy" read literally, which is what
///    makes case and Unicode-versus-punycode differences findings: the
///    BR deliberately did not say "equivalent domain name".
/// 2. It parses as an IPv4 address under the RFC 3986 §3.2.2
///    `IPv4address` grammar — four `dec-octet`s, no leading zeros, no
///    hex, no shorthand — and those four octets equal some four-octet
///    `iPAddress` entry.
/// 3. It parses as an IPv6 address, renders back to itself under RFC
///    5952 §4, and its sixteen octets equal some sixteen-octet
///    `iPAddress` entry. Rendering back to itself is how §4 is checked
///    as a whole rather than clause by clause: lowercase hex,
///    suppressed leading zeros, and `::` used to its maximum capability
///    at the first longest run are each a way the round-trip can fail.
///
/// An `iPAddress` entry is raw octets with no text form of its own, so
/// comparisons 2 and 3 compare octets for identity and the text for
/// canonicity. They are separate questions: `192.168.001.001` names
/// the right address and spells it wrongly.
///
/// # Behavior
///
/// - Subject carries no `commonName` → `Pass`. The attribute is NOT
///   RECOMMENDED by the BR but not forbidden, and "if present" is the
///   rule's own precondition.
/// - More than one `commonName` → `Error`: "exactly one entry".
/// - `commonName` present whose value is not a decodable directory
///   string → `Error`.
/// - `subjectAltName` absent → `NotApplicable`. The rule compares
///   against SAN entries, and with no SAN there is nothing to compare
///   against; `cabf.br.tls.san.required` owns the missing extension, and
///   reporting it twice under two ids would double-count one defect.
/// - `subjectAltName` present and not decodable → `NotApplicable`;
///   `pkix_lint::x509_profile::Rfc5280ExtensionSyntaxLint` reports the
///   decode.
/// - Any of the three comparisons succeeds → `Pass`.
/// - None does → `Error` naming the CN.
///
/// # Canonical source
///
/// [TLS BR §7.1.4.3 Subscriber Certificate Common Name Attribute](https://github.com/cabforum/servercert/blob/main/docs/BR.md#7143-subscriber-certificate-common-name-attribute).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CnMatchesSanLint;

impl Lint for CnMatchesSanLint {
    fn id(&self) -> &'static str {
        "cabf.br.tls.cn.matches_san"
    }

    fn citation(&self) -> &'static str {
        "CA/B Forum TLS BR §7.1.4.3"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Leaf
    }

    fn title(&self) -> &str {
        "Subscriber certificate commonName must be a SAN value, spelled canonically"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("cabf-tls-br-7.1.4.3")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        // `Name::iter` flattens across RelativeDistinguishedNames. A
        // multi-valued RDN carrying a commonName is unusual but legal,
        // and "exactly one entry" counts attributes, not RDNs.
        let mut common_names = Vec::new();
        for ava in cert.tbs_certificate().subject().iter() {
            if ava.oid != OID_COMMON_NAME {
                continue;
            }
            match directory_string_as_str(&ava.value) {
                Some(cn) => common_names.push(cn),
                None => {
                    return LintResult::error(
                        "subject carries a commonName whose value is not a \
                         PrintableString, UTF8String or IA5String, so it \
                         cannot be compared with a subjectAltName entry",
                    );
                }
            }
        }

        let common_name = match common_names.as_slice() {
            [] => return LintResult::Pass,
            [one] => *one,
            many => {
                return LintResult::error(format!(
                    "subject carries {} commonName attributes; TLS BR §7.1.4.3 \
                     permits exactly one entry",
                    many.len()
                ));
            }
        };

        let Some(ext) = find_extension(cert, OID_SUBJECT_ALT_NAME) else {
            return LintResult::NotApplicable;
        };
        // `Rfc5280ExtensionSyntaxLint` reports the decode (PKIX-64rb).
        let Ok(san) = SubjectAltName::from_der(ext.extn_value.as_bytes()) else {
            return LintResult::NotApplicable;
        };

        if cn_is_a_san_value(common_name, &san) {
            LintResult::Pass
        } else {
            LintResult::error(format!(
                "subject commonName \"{}\" is not a character-for-character \
                 copy of any dNSName in the subjectAltName, and is not the \
                 RFC 3986 §3.2.2 or RFC 5952 §4 spelling of any iPAddress in \
                 it; TLS BR §7.1.4.3 requires one of those",
                truncate_for_detail(common_name)
            ))
        }
    }
}

/// Whether `cn` satisfies TLS BR §7.1.4.3 against the entries of `san`.
///
/// The three comparisons of [`CnMatchesSanLint`], in the order the BR
/// lists them, short-circuiting on the first success.
fn cn_is_a_san_value(cn: &str, san: &SubjectAltName) -> bool {
    for entry in &san.0 {
        match entry {
            GeneralName::DnsName(dns) if dns.as_str() == cn => return true,
            GeneralName::IpAddress(octets) if cn_spells_ip_address(cn, octets.as_bytes()) => {
                return true;
            }
            _ => {}
        }
    }
    false
}

/// Whether `cn` is the BR-mandated text spelling of the address held in
/// `octets`.
///
/// Four octets are compared against the RFC 3986 §3.2.2 `IPv4address`
/// reading of `cn`; sixteen against the RFC 5952 §4 reading. Any other
/// length is not an address RFC 5280 §4.2.1.6 permits in an `iPAddress`
/// ("the octet string MUST contain exactly four octets" / "exactly
/// sixteen octets") and matches nothing.
fn cn_spells_ip_address(cn: &str, octets: &[u8]) -> bool {
    match octets.len() {
        4 => parse_rfc3986_ipv4(cn).is_some_and(|parsed| parsed == octets),
        16 => parse_rfc5952_ipv6(cn).is_some_and(|parsed| parsed == octets),
        _ => false,
    }
}

/// Parse `s` under the RFC 3986 §3.2.2 `IPv4address` grammar, returning
/// the four octets.
///
/// > IPv4address = dec-octet "." dec-octet "." dec-octet "." dec-octet
/// >
/// > dec-octet   = DIGIT                 ; 0-9
/// >             / %x31-39 DIGIT         ; 10-99
/// >             / "1" 2DIGIT            ; 100-199
/// >             / "2" %x30-34 DIGIT     ; 200-249
/// >             / "25" %x30-35          ; 250-255
///
/// The grammar is stricter than most `inet_aton`-descended parsers and
/// than some language runtimes, in two ways that matter here: a
/// multi-digit octet may not begin with `0` (so `001` is not a
/// `dec-octet`, which is what makes `192.168.001.001` a finding), and
/// there is no hex, octal or three-part shorthand (which is what makes
/// `0xC0A80101` one). Writing the grammar out rather than deferring to
/// `core::net::Ipv4Addr` pins that: the exact leniency of a `FromStr`
/// impl is not something a lint's verdict should depend on.
fn parse_rfc3986_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut parts = s.split('.');
    for slot in &mut octets {
        *slot = parse_dec_octet(parts.next()?)?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(octets)
}

/// Parse one RFC 3986 §3.2.2 `dec-octet`: one to three ASCII digits, no
/// leading zero unless the whole octet is `0`, value at most 255.
fn parse_dec_octet(s: &str) -> Option<u8> {
    if s.is_empty() || s.len() > 3 {
        return None;
    }
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse::<u8>().ok()
}

/// Parse `s` as an IPv6 address and return its sixteen octets only if
/// `s` is already the RFC 5952 §4 text representation of them.
///
/// Parsing is deliberately lenient — `core::net::Ipv6Addr`'s `FromStr`
/// accepts uppercase hex, unsuppressed leading zeros, uncompressed
/// runs of zeros and an embedded dotted-quad — and canonicity is then
/// decided by re-rendering: `s` is canonical exactly when it equals the
/// rendering of the address it parsed to. That turns the several
/// clauses of §4 into one comparison, and it cannot drift from them
/// the way a clause-by-clause check could.
///
/// # The IPv4-mapped spelling
///
/// RFC 5952 §4 defines the all-hex form, and [`render_rfc5952`]
/// produces it. §5 separately recommends the mixed `::ffff:192.0.2.1`
/// notation for IPv4-mapped addresses, which is the form
/// `Ipv6Addr::to_string` emits and the form such an address is
/// invariably written in. The BR cites §4, so the hex form is what it
/// asks for, but an issuer following §5 has not spelled the address
/// wrongly; both are accepted.
fn parse_rfc5952_ipv6(s: &str) -> Option<[u8; 16]> {
    let addr: core::net::Ipv6Addr = s.parse().ok()?;
    if s == render_rfc5952(addr.segments()) || s == addr.to_string() {
        Some(addr.octets())
    } else {
        None
    }
}

/// Render eight 16-bit groups in the RFC 5952 §4 text representation.
///
/// The three rules of §4 that constrain the output:
///
/// > 4.1.  Handling Leading Zeros in a 16-Bit Field
/// >
/// > Leading zeros MUST be suppressed.
///
/// > 4.2.2.  Handling One 16-Bit 0 Field
/// >
/// > The symbol "::" MUST NOT be used to shorten just one 16-bit 0
/// > field.
/// >
/// > 4.2.3.  Choice in Placement of "::"
/// >
/// > When there is an alternative choice in the placement of a "::",
/// > the longest run of consecutive 16-bit 0 fields MUST be shortened
/// > [...] when the length of the consecutive 16-bit 0 fields are
/// > equal, the first sequence of zero bits MUST be shortened.
///
/// > 4.3.  Lowercase
/// >
/// > The characters "a", "b", "c", "d", "e", and "f" in an IPv6
/// > address MUST be represented in lowercase.
fn render_rfc5952(groups: [u16; 8]) -> String {
    // The longest run of zero groups, earliest on a tie (§4.2.3), and
    // only if it is longer than one group (§4.2.2).
    let mut best_start = 0usize;
    let mut best_len = 0usize;
    let mut i = 0usize;
    while i < groups.len() {
        if groups[i] != 0 {
            i += 1;
            continue;
        }
        let start = i;
        while i < groups.len() && groups[i] == 0 {
            i += 1;
        }
        if i - start > best_len {
            best_len = i - start;
            best_start = start;
        }
    }
    if best_len < 2 {
        best_len = 0;
    }

    let mut out = String::new();
    let mut group = 0usize;
    while group < groups.len() {
        if best_len > 0 && group == best_start {
            out.push_str("::");
            group += best_len;
            continue;
        }
        if !out.is_empty() && !out.ends_with(':') {
            out.push(':');
        }
        // `{:x}` is lowercase (§4.3) and emits no leading zeros (§4.1).
        let _ = write!(out, "{:x}", groups[group]);
        group += 1;
    }
    out
}

/// Read an X.501 `DirectoryString` as a `&str`.
///
/// The three string types the web PKI actually uses in a subject
/// attribute. `TeletexString`, `UniversalString` and `BMPString` are
/// not decoded: a `commonName` in one of them is not a
/// character-for-character copy of an IA5String `dNSName` under any
/// reading, so [`CnMatchesSanLint`] reports the undecodable value
/// rather than guessing at a transcoding.
fn directory_string_as_str(value: &der::Any) -> Option<&str> {
    if let Ok(s) = value.decode_as::<der::asn1::PrintableStringRef<'_>>() {
        return Some(s.as_str());
    }
    if let Ok(s) = value.decode_as::<der::asn1::Utf8StringRef<'_>>() {
        return Some(s.as_str());
    }
    if let Ok(s) = value.decode_as::<der::asn1::Ia5StringRef<'_>>() {
        return Some(s.as_str());
    }
    None
}

// ---------------------------------------------------------------------------
// Lint 8 — cabf.br.tls.aki.root_profile
// ---------------------------------------------------------------------------

/// A Root CA certificate's `authorityKeyIdentifier`, if present, carries
/// a `keyIdentifier` equal to its own `subjectKeyIdentifier` and nothing
/// else.
///
/// TLS BR §7.1.2.1.3, the whole table:
///
/// > | Field                       | Description |
/// > | `keyIdentifier`             | MUST be present. MUST be identical to the `subjectKeyIdentifier` field. |
/// > | `authorityCertIssuer`       | MUST NOT be present |
/// > | `authorityCertSerialNumber` | MUST NOT be present |
///
/// # Why a root is the case a lone certificate can decide
///
/// "Identical to the `subjectKeyIdentifier` field" names the issuing
/// CA's SKI. For a subordinate CA or a subscriber certificate that is
/// another certificate, so TLS BR §7.1.2.11.1 — the same table for
/// everything that is not a root — is out of reach at
/// [`Scope::Certificate`] and this lint says nothing about it.
///
/// A Root CA certificate is its own issuer, so the `subjectKeyIdentifier`
/// the BR is pointing at is in the certificate in front of us, and the
/// comparison becomes an ordinary single-certificate check. That is why
/// §7.1.2.1.3 gets a lint and §7.1.2.11.1 does not.
///
/// # Applicability
///
/// The lint runs on a certificate that is self-issued and asserts
/// `cA=TRUE`, which is what the BR means by a Root CA Certificate (and
/// what §7.1.2.1 requires of one: "`issuer` — Encoded value MUST be
/// byte-for-byte identical to the encoded `subject`"). Position in the
/// chain is not consulted: a root is a root whether a verifier is
/// treating it as a trust anchor or walked past it as an intermediate.
///
/// # Behavior
///
/// - Not self-issued, or does not assert `cA=TRUE` → `NotApplicable`.
/// - `authorityKeyIdentifier` absent → `Pass`. §7.1.2.1.2 lists the
///   extension as RECOMMENDED, not MUST; §7.1.2.1.3 constrains it only
///   if it is there.
/// - Present and not decodable → `NotApplicable`;
///   `pkix_lint::x509_profile::Rfc5280ExtensionSyntaxLint` reports the
///   decode.
/// - `keyIdentifier` absent → `Error`.
/// - `authorityCertIssuer` or `authorityCertSerialNumber` present →
///   `Error` naming which.
/// - `subjectKeyIdentifier` absent, or present and not decodable → the
///   required identity cannot hold, so `Error`.
/// - `keyIdentifier` differs from `subjectKeyIdentifier` → `Error`.
/// - All of the above satisfied → `Pass`.
///
/// Every violation found is reported in one finding rather than only
/// the first, because the table is one requirement on one field and an
/// operator fixing it wants the whole list.
///
/// # Canonical source
///
/// [TLS BR §7.1.2.1.3 Root CA Authority Key Identifier](https://github.com/cabforum/servercert/blob/main/docs/BR.md#71213-root-ca-authority-key-identifier).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AkiRootProfileLint;

impl Lint for AkiRootProfileLint {
    fn id(&self) -> &'static str {
        "cabf.br.tls.aki.root_profile"
    }

    fn citation(&self) -> &'static str {
        "CA/B Forum TLS BR §7.1.2.1.3"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::IntermediateCa
    }

    fn title(&self) -> &str {
        "Root CA authorityKeyIdentifier must carry only a keyIdentifier equal to its own SKI"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("cabf-tls-br-7.1.2.1.3")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        if !is_self_issued(cert) || !asserts_ca(cert) {
            return LintResult::NotApplicable;
        }

        let Some(aki_ext) = find_extension(cert, OID_AUTHORITY_KEY_IDENTIFIER) else {
            return LintResult::Pass;
        };
        // `Rfc5280ExtensionSyntaxLint` reports the decode (PKIX-64rb).
        let Ok(aki) = AuthorityKeyIdentifier::from_der(aki_ext.extn_value.as_bytes()) else {
            return LintResult::NotApplicable;
        };

        let mut faults: Vec<&str> = Vec::new();
        if aki.authority_cert_issuer.is_some() {
            faults.push("authorityCertIssuer is present, and MUST NOT be");
        }
        if aki.authority_cert_serial_number.is_some() {
            faults.push("authorityCertSerialNumber is present, and MUST NOT be");
        }
        match &aki.key_identifier {
            None => faults.push("keyIdentifier is absent, and MUST be present"),
            Some(key_identifier) => match subject_key_identifier(cert) {
                None => faults.push(
                    "keyIdentifier MUST be identical to the subjectKeyIdentifier \
                     field, and this certificate has no usable \
                     subjectKeyIdentifier to be identical to",
                ),
                Some(ski) => {
                    if key_identifier.as_bytes() != ski.as_slice() {
                        faults.push(
                            "keyIdentifier is not identical to the \
                             subjectKeyIdentifier field",
                        );
                    }
                }
            },
        }

        if faults.is_empty() {
            LintResult::Pass
        } else {
            LintResult::error(format!(
                "Root CA certificate violates TLS BR §7.1.2.1.3: {}",
                faults.join("; ")
            ))
        }
    }
}

/// The certificate's own `subjectKeyIdentifier` octets.
///
/// `None` when the extension is absent or its value is not a decodable
/// `SubjectKeyIdentifier`; the caller treats both as "there is nothing
/// here for the AKI to be identical to".
fn subject_key_identifier(cert: &Certificate) -> Option<Vec<u8>> {
    let ext = find_extension(cert, OID_SUBJECT_KEY_IDENTIFIER)?;
    let ski = SubjectKeyIdentifier::from_der(ext.extn_value.as_bytes()).ok()?;
    Some(ski.0.as_bytes().to_vec())
}

// ---------------------------------------------------------------------------
// Lint 9 — cabf.br.tls.san.criticality
// ---------------------------------------------------------------------------

/// `subjectAltName` is critical exactly when the subject is empty.
///
/// TLS BR §7.1.2.7.12:
///
/// > If the `subject` field of the certificate is an empty SEQUENCE,
/// > this extension MUST be marked critical, as specified in RFC 5280,
/// > Section 4.2.1.6. Otherwise, this extension MUST NOT be marked
/// > critical.
///
/// # Why this is a CA/B Forum lint and not an RFC 5280 one
///
/// RFC 5280 §4.2.1.6 states only half of it as a MUST:
///
/// > If the subject field contains an empty sequence, then the issuing
/// > CA MUST include a subjectAltName extension that is marked as
/// > critical.  When including the subjectAltName extension in a
/// > certificate that has a non-empty subject distinguished name,
/// > conforming CAs SHOULD mark the subjectAltName extension as
/// > non-critical.
///
/// The empty-subject half is `rfc5280.cert.san.required_when_subject_empty`
/// in `pkix-lint`, at `Error`. The other half is a SHOULD in the RFC
/// and a MUST NOT in the BR, so it belongs here, at `Error`, where the
/// requirement level the severity claims is the one the cited document
/// actually states. An RFC 5280 lint reporting `Error` on it would be
/// asserting a MUST the RFC does not contain.
///
/// # Behavior
///
/// - `subjectAltName` absent → `NotApplicable`. `cabf.br.tls.san.required`
///   owns the missing extension.
/// - Subject empty and `subjectAltName` critical → `Pass`.
/// - Subject empty and `subjectAltName` non-critical → `Error`.
/// - Subject non-empty and `subjectAltName` non-critical → `Pass`.
/// - Subject non-empty and `subjectAltName` critical → `Error`.
///
/// The extension's value is never decoded; this rule is entirely about
/// the critical flag.
///
/// # Canonical source
///
/// [TLS BR §7.1.2.7.12 Subscriber Certificate Subject Alternative Name](https://github.com/cabforum/servercert/blob/main/docs/BR.md#712712-subscriber-certificate-subject-alternative-name).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SanCriticalityLint;

impl Lint for SanCriticalityLint {
    fn id(&self) -> &'static str {
        "cabf.br.tls.san.criticality"
    }

    fn citation(&self) -> &'static str {
        "CA/B Forum TLS BR §7.1.2.7.12"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Leaf
    }

    fn title(&self) -> &str {
        "subjectAltName must be critical if and only if the subject is empty"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("cabf-tls-br-7.1.2.7.12")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        let Some(ext) = find_extension(cert, OID_SUBJECT_ALT_NAME) else {
            return LintResult::NotApplicable;
        };

        // An empty subject is a SEQUENCE with no RDNs. A SEQUENCE of
        // empty RDNs is not what the BR means by "an empty SEQUENCE",
        // but it names nothing either, so it is treated the same way:
        // a certificate whose only identity is in the SAN.
        let subject_is_empty = cert
            .tbs_certificate()
            .subject()
            .iter_rdn()
            .all(|rdn| rdn.is_empty());

        match (subject_is_empty, ext.critical) {
            (true, true) | (false, false) => LintResult::Pass,
            (true, false) => LintResult::error(
                "subject is an empty SEQUENCE but subjectAltName is not marked \
                 critical; TLS BR §7.1.2.7.12 and RFC 5280 §4.2.1.6 both \
                 require it to be",
            ),
            (false, true) => LintResult::error(
                "subjectAltName is marked critical although the subject is not \
                 an empty SEQUENCE; TLS BR §7.1.2.7.12 requires that it MUST \
                 NOT be",
            ),
        }
    }
}

// ---------------------------------------------------------------------------
// Lint 10 — cabf.br.tls.bc.subscriber_ca_flag
// ---------------------------------------------------------------------------

/// A Subscriber certificate must not assert `BasicConstraints.cA=TRUE`.
///
/// TLS BR §7.1.2.7.8, *Subscriber Certificate Basic Constraints*, is a
/// two-row table:
///
/// > | `cA`                | MUST be FALSE |
/// > | `pathLenConstraint` | MUST NOT be present |
///
/// This lint checks the first row. The `pathLenConstraint` row is a
/// separate requirement and would be a separate id; `PKIX-u2py` has it.
///
/// # Why this is a forum lint and not an RFC 5280 one
///
/// It was `rfc5280.cert.bc.leaf_not_ca` until the citation audit, and
/// the citation was wrong. RFC 5280 §4.2.1.9 says what `cA` *means* and
/// what follows when it is **not** asserted — `keyCertSign` must then
/// not be asserted, and the key must not be used to verify certificate
/// signatures — but it nowhere forbids an end-entity certificate from
/// asserting `cA`. The old lint quoted that section directly beneath a
/// headline claiming the prohibition, so the quote refuted the claim.
///
/// RFC 5280's actual rule in that section already has a lint, and a
/// correct one: `rfc5280.cert.ku.keycertsign_ca_only`. The prohibition
/// on a leaf asserting `cA` is the forum's, so the lint belongs here.
///
/// # Behavior
///
/// - No extensions, or `BasicConstraints` absent → `Pass`. An absent
///   extension means `cA=FALSE` by the ASN.1 default, which is what the
///   BR requires. (`cabf.br.tls.bc.ca_flag` errors on the absent case
///   because a *CA* certificate owes the extension; a Subscriber
///   certificate does not.)
/// - `BasicConstraints` present with `cA=FALSE` → `Pass`.
/// - `BasicConstraints` present with `cA=TRUE` → `Error`.
/// - `BasicConstraints` value does not decode → `NotApplicable`;
///   `rfc5280.cert.extensions.syntax` reports the decode (PKIX-64rb).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BcSubscriberCaFlagLint;

impl Lint for BcSubscriberCaFlagLint {
    fn id(&self) -> &'static str {
        "cabf.br.tls.bc.subscriber_ca_flag"
    }

    fn citation(&self) -> &'static str {
        "CA/B Forum TLS BR §7.1.2.7.8"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Leaf
    }

    fn title(&self) -> &str {
        "Subscriber certificate must not assert BasicConstraints.cA=TRUE"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("cabf-tls-br-7.1.2.7.8")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        // No extensions at all is fine: BasicConstraints is implicitly
        // absent and defaults to cA=FALSE.
        let Some(extensions) = cert.tbs_certificate().extensions() else {
            return LintResult::Pass;
        };

        let Some(bc_ext) = extensions
            .iter()
            .find(|e| e.extn_id == OID_BASIC_CONSTRAINTS)
        else {
            return LintResult::Pass;
        };

        x509_cert::ext::pkix::BasicConstraints::from_der(bc_ext.extn_value.as_bytes()).map_or(
            LintResult::NotApplicable,
            |bc| {
                if bc.ca {
                    LintResult::error(
                        "Subscriber certificate asserts BasicConstraints.cA=TRUE; \
                         TLS BR §7.1.2.7.8 requires it to be FALSE",
                    )
                } else {
                    LintResult::Pass
                }
            },
        )
    }
}

// ---------------------------------------------------------------------------
// cabf.br.tls.bc.subscriber_path_len
// ---------------------------------------------------------------------------

/// A Subscriber certificate must not carry `BasicConstraints.pathLenConstraint`.
///
/// TLS BR §7.1.2.7.8, *Subscriber Certificate Basic Constraints*, is a
/// two-row table and this is the second row:
///
/// > | `cA`                | MUST be FALSE       |
/// > | `pathLenConstraint` | MUST NOT be present |
///
/// A separate id because it is a separate requirement — AGENTS.md #8's
/// rule segment names one rule — and because the two fail independently:
/// a Subscriber certificate can assert `cA=FALSE` and still carry a path
/// length, which is the shape no corpus fixture had before this lint
/// (`PKIX-u2py`). The first row is
/// [`BcSubscriberCaFlagLint`].
///
/// # Why a path length on a leaf is meaningless rather than merely odd
///
/// RFC 5280 §4.2.1.9 gives `pathLenConstraint` a meaning only where `cA`
/// is asserted: it bounds the non-self-issued intermediates that may
/// follow in a path. On a certificate that cannot issue, there is no
/// subtree to bound, and §4.2.1.9 says the field "MUST NOT appear" unless
/// `cA` is TRUE. So this row of the forum's table restates a constraint
/// RFC 5280 already carries — but the forum states it for Subscriber
/// certificates specifically and unconditionally, which is why the
/// citation here is the BR's and not §4.2.1.9's.
///
/// # Behavior
///
/// - No extensions, or `BasicConstraints` absent → `Pass`. Nothing is
///   present, so nothing is forbidden.
/// - `BasicConstraints` present without `pathLenConstraint` → `Pass`.
/// - `BasicConstraints` present with `pathLenConstraint` → `Error`,
///   whatever `cA` says and whatever the value is. A leaf asserting
///   `cA=TRUE` *and* a path length violates both rows and gets one
///   finding from each lint, which is the point of them being separate.
/// - `BasicConstraints` value does not decode → `NotApplicable`;
///   `rfc5280.cert.extensions.syntax` reports the decode (PKIX-64rb).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BcSubscriberPathLenLint;

impl Lint for BcSubscriberPathLenLint {
    fn id(&self) -> &'static str {
        "cabf.br.tls.bc.subscriber_path_len"
    }

    fn citation(&self) -> &'static str {
        "CA/B Forum TLS BR §7.1.2.7.8"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Leaf
    }

    fn title(&self) -> &str {
        "Subscriber certificate must not carry BasicConstraints.pathLenConstraint"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("cabf-tls-br-7.1.2.7.8")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        let Some(extensions) = cert.tbs_certificate().extensions() else {
            return LintResult::Pass;
        };

        let Some(bc_ext) = extensions
            .iter()
            .find(|e| e.extn_id == OID_BASIC_CONSTRAINTS)
        else {
            return LintResult::Pass;
        };

        x509_cert::ext::pkix::BasicConstraints::from_der(bc_ext.extn_value.as_bytes()).map_or(
            LintResult::NotApplicable,
            |bc| match bc.path_len_constraint {
                Some(len) => LintResult::error(format!(
                    "Subscriber certificate carries \
                     BasicConstraints.pathLenConstraint={len}; TLS BR \
                     §7.1.2.7.8 requires it to be absent"
                )),
                None => LintResult::Pass,
            },
        )
    }
}

// ---------------------------------------------------------------------------
// Canonical lint list — consumed by pkix_profiles_cabf::WebPkiProfile's
// LintProfile impl
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Lint 11 — cabf.br.tls.spki.ec_named_curve
// ---------------------------------------------------------------------------

/// An ECDSA key must convey its curve as a `namedCurve` OID, not as
/// inline domain parameters.
///
/// TLS BR §7.1.3.1.2, in full:
///
/// > The CA SHALL indicate an ECDSA key using the id-ecPublicKey
/// > (OID: 1.2.840.10045.2.1) algorithm identifier. The parameters MUST
/// > use the namedCurve encoding.
///
/// Non-EC keys return `NotApplicable`.
///
/// # What the encoding choice is
///
/// RFC 5480 §2.1.1 gives the `parameters` field of an `id-ecPublicKey`
/// `AlgorithmIdentifier` as
///
/// ```text
/// ECParameters ::= CHOICE {
///   namedCurve         OBJECT IDENTIFIER,
///   implicitCurve      NULL,
///   specifiedCurve     SpecifiedECDomain }
/// ```
///
/// so the three arms are distinguishable by tag alone: `OBJECT
/// IDENTIFIER` is the permitted one, `SEQUENCE` is `specifiedCurve`
/// carrying the field, coefficients, generator and order inline, and
/// `NULL` is `implicitCurve`, which says the parameters are to be found
/// somewhere else entirely. The last two are the same key as the first
/// when spelled the long way, and the forum forbids both.
///
/// Absent parameters are also a violation: a key that states no curve
/// has not used the `namedCurve` encoding either, and nothing downstream
/// can tell which curve was meant.
///
/// # Why this is a forum lint and not an RFC 5280 one
///
/// RFC 5480 §2.1.1 *permits* all three encodings, and `pkix-path` reads
/// `specifiedCurve` deliberately -- it recovers the curve from the
/// parameters and validates the chain, because the key is the same key.
/// Refusing it is the CA/B Forum's rule about how a certificate must be
/// issued, not a question about whether a path is valid, which is the
/// framework-not-policy line this workspace draws everywhere.
///
/// # Provenance
///
/// That line was drawn and then nothing picked the rule up. x509-limbo's
/// `webpki::explicit-curve` expects failure and cites this section;
/// `pkix-path` passes it, which is correct and was classified as
/// belonging to the lint layer -- while no lint here implemented the
/// requirement, so for this one rule "out of scope" meant unchecked.
/// `PKIX-mxj4` is that gap, and this lint is its close. The gap was
/// itself only visible because a committed baseline finally got
/// regenerated; see `pkix-difftest/disagreements.toml`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EcNamedCurveLint;

impl Lint for EcNamedCurveLint {
    fn id(&self) -> &'static str {
        "cabf.br.tls.spki.ec_named_curve"
    }

    fn citation(&self) -> &'static str {
        "CA/B Forum TLS BR §7.1.3.1.2"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        // Every certificate in the chain: §7.1.3.1.2 is addressed to the
        // CA about the keys it certifies, and a root conveying its own
        // key the long way is the shape x509-limbo's testcase uses.
        SubjectKind::Any
    }

    fn title(&self) -> &str {
        "ECDSA keys must use the namedCurve parameter encoding"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("cabf-tls-br-7.1.3.1.2")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        let spki = cert.tbs_certificate().subject_public_key_info();

        if spki.algorithm.oid != ID_EC_PUBLIC_KEY {
            return LintResult::NotApplicable;
        }

        let Some(parameters) = spki.algorithm.parameters.as_ref() else {
            return LintResult::error(
                "ECDSA key states no curve parameters; TLS BR §7.1.3.1.2 \
                 requires the namedCurve encoding",
            );
        };

        // The CHOICE arms are distinguishable by tag; see the type docs.
        use der::Tagged as _;
        match parameters.tag() {
            der::Tag::ObjectIdentifier => LintResult::Pass,
            der::Tag::Sequence => LintResult::error(
                "ECDSA key conveys its curve as specifiedCurve (inline domain \
                 parameters); TLS BR §7.1.3.1.2 requires the namedCurve encoding",
            ),
            der::Tag::Null => LintResult::error(
                "ECDSA key conveys its curve as implicitCurve; TLS BR §7.1.3.1.2 \
                 requires the namedCurve encoding",
            ),
            other => LintResult::error(format!(
                "ECDSA key parameters are neither a namedCurve OID nor a \
                 recognised ECParameters alternative (ASN.1 tag {other}); \
                 TLS BR §7.1.3.1.2 requires the namedCurve encoding"
            )),
        }
    }
}

/// Build the canonical list of CABF TLS BR lints.
///
/// Returns a fresh `Vec<Box<dyn Lint>>` on each call — the caller owns the lints.
///
/// This is the constructor that `pkix_profiles_cabf::WebPkiProfile`'s
/// [`pkix_lint::LintProfile`] impl returns; consumers who want a ready-to-use
/// [`pkix_lint::LintRunner`] should call `WebPkiProfile.lint_runner()` rather
/// than wrapping this function themselves.
///
/// # The list spans scopes
///
/// Since `PKIX-74lu` it holds [`Scope::Crl`] lints for the BR §7.2 CRL
/// profile alongside the certificate ones. One runner therefore serves
/// all of [`run_cert`][pkix_lint::LintRunner::run_cert],
/// [`run_path`][pkix_lint::LintRunner::run_path] and
/// [`run_crl`][pkix_lint::LintRunner::run_crl], each reaching only its own
/// scope — a caller holding a `WebPkiProfile` runner can lint a CRL
/// without assembling a second one.
#[must_use]
pub fn all_lints() -> Vec<Box<dyn Lint>> {
    vec![
        Box::new(ValidityMaxLint),
        Box::new(Sha1ProhibitedLint),
        Box::new(RsaKeySizeLint),
        Box::new(SanRequiredLint),
        Box::new(EkuServerAuthLint),
        Box::new(BcCaFlagLint),
        Box::new(CnMatchesSanLint),
        Box::new(AkiRootProfileLint),
        Box::new(SanCriticalityLint),
        Box::new(BcSubscriberCaFlagLint),
        Box::new(BcSubscriberPathLenLint),
        Box::new(EcNamedCurveLint),
        // BR §7.2, Scope::Crl.
        Box::new(CabfCrlVersionLint),
        Box::new(CabfCrlExtensionCriticalityLint),
        Box::new(CabfCrlReasonCodeLint),
        Box::new(CabfCrlNextUpdateLint),
        Box::new(CabfCrlIndirectProhibitedLint),
    ]
}

// ---------------------------------------------------------------------------
// CRL profile — CA/B Forum TLS BR §7.2
//
// `Scope::Crl` lints. The layer these run on arrived with PKIX-rhmc; these
// are the forum half of it, and PKIX-74lu is the bead.
//
// WHAT IS NOT HERE, and why, because it is the reason this bead was filed:
// x509-limbo's crl::structure::crl-duplicate-revoked-serial expects a CRL
// listing one serial twice to be rejected and cites cabforum/servercert
// issue #589. THAT ISSUE IS STILL OPEN. Its own first sentence reads
// "Neither RFC 5280 nor the TLS Baseline Requirements (BRs) clearly
// specify whether a serial number can be listed multiple times on a
// Certificate Revocation List", and it closes by proposing that the BRs
// be updated. "more than once" and "duplicate" appear nowhere in the
// current BR text. So the rule this bead was named for does not exist in
// any ratified document and no lint here asserts it. See
// pkix-lint-cabf/divergences.md.
// ---------------------------------------------------------------------------

/// `cRLNumber` — RFC 5280 §5.2.3, required non-critical by BR §7.2.2.
const OID_CRL_NUMBER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.20");
/// `issuingDistributionPoint` — RFC 5280 §5.2.5, required critical by BR §7.2.2.
const OID_ISSUING_DISTRIBUTION_POINT: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.28");
/// `reasonCode` CRL entry extension — RFC 5280 §5.3.1, required
/// non-critical by BR §7.2.2.
const OID_CRL_REASONS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.21");

/// Seconds in a day, for the §7.2 `nextUpdate` bounds.
const SECS_PER_DAY_CRL: u64 = 86_400;

/// CA/B Forum TLS BR §7.2.1: a CRL is X.509 v2.
///
/// > Certificate Revocation Lists MUST be of type X.509 v2.
///
/// RFC 5280 §5.1.2.1 says a conforming CRL issuer MUST set the version to
/// v2 when extensions are used, which leaves a v1 CRL with no extensions
/// conforming to RFC 5280. The forum closes that: under these
/// Requirements every CRL is v2, extensions or not. The §7.2.2 table
/// requires `authorityKeyIdentifier` and `CRLNumber` in any case, so a
/// conforming CRL has extensions and could not have been v1.
///
/// # Behavior
///
/// - `version` is v2 → `Pass`.
/// - Anything else → `Error`, naming the version found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CabfCrlVersionLint;

impl Lint for CabfCrlVersionLint {
    fn id(&self) -> &'static str {
        "cabf.br.tls.crl.version.v2"
    }

    fn citation(&self) -> &'static str {
        "CA/B Forum TLS BR §7.2.1"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Crl
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Any
    }

    fn title(&self) -> &str {
        "CRLs must be X.509 v2"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("cabf-br-tls-7.2.1")
    }

    fn check_crl(&self, crl: &x509_cert::crl::CertificateList, _now_unix: u64) -> LintResult {
        if crl.tbs_cert_list.version == x509_cert::Version::V2 {
            LintResult::Pass
        } else {
            LintResult::error(format!(
                "CRL version is {:?}; CA/B Forum TLS BR §7.2.1 requires X.509 v2",
                crl.tbs_cert_list.version
            ))
        }
    }
}

/// CA/B Forum TLS BR §7.2.2: the criticality column of the CRL and CRL
/// entry extension tables.
///
/// Three rules, read straight off the tables:
///
/// | extension | critical |
/// |---|---|
/// | `authorityKeyIdentifier` | N |
/// | `CRLNumber` | N |
/// | `issuingDistributionPoint` | Y |
///
/// and from the `crlEntryExtensions` table, `reasonCode` "MUST NOT be
/// marked critical".
///
/// # This settles two things RFC 5280 only stated declaratively
///
/// `rfc5280.crl.extensions.criticality` deliberately leaves out
/// `issuingDistributionPoint` and `reasonCode`, because RFC 5280 §5.2.5
/// and §5.3.1 describe their criticality in the form "is a critical CRL
/// extension" without a sentence addressed to an issuer, and that lint
/// reports `Error` only for an explicit MUST.
///
/// The forum states both as requirements, so they are checkable here
/// without reinterpreting RFC 5280 — which is exactly the resolution
/// `pkix-lint/divergences.md` anticipated. The cost is that the rule now
/// applies only to a CA asserting BR compliance, which is the honest
/// scope for it.
///
/// `authorityKeyIdentifier` and `CRLNumber` overlap
/// `rfc5280.crl.extensions.criticality` (§5.2.3 states `cRLNumber`
/// non-critical explicitly; §5.2.1 points at §4.2.1.1, which does). Both
/// fire, and that is the same deliberate overlap the RFC and forum cert
/// lints already have.
///
/// # Behavior
///
/// - No extensions and no entries → `Pass`.
/// - Every covered extension marked as the table requires → `Pass`.
/// - One marked against the table → `Error`, naming it and the direction.
/// - A `reasonCode` entry extension marked critical → `Error`, naming the
///   entry's serial.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CabfCrlExtensionCriticalityLint;

impl Lint for CabfCrlExtensionCriticalityLint {
    fn id(&self) -> &'static str {
        "cabf.br.tls.crl.extensions.criticality"
    }

    fn citation(&self) -> &'static str {
        "CA/B Forum TLS BR §7.2.2"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Crl
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Any
    }

    fn title(&self) -> &str {
        "CRL extensions must be marked critical as the BR §7.2.2 tables require"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("cabf-br-tls-7.2.2")
    }

    fn check_crl(&self, crl: &x509_cert::crl::CertificateList, _now_unix: u64) -> LintResult {
        // (oid, name, must_be_critical) from the BR §7.2.2 CRL Extensions
        // table's Critical column.
        const RULES: &[(ObjectIdentifier, &str, bool)] = &[
            (
                OID_AUTHORITY_KEY_IDENTIFIER,
                "authorityKeyIdentifier",
                false,
            ),
            (OID_CRL_NUMBER, "CRLNumber", false),
            (
                OID_ISSUING_DISTRIBUTION_POINT,
                "issuingDistributionPoint",
                true,
            ),
        ];

        let tbs = &crl.tbs_cert_list;
        for ext in tbs.crl_extensions.as_deref().unwrap_or(&[]) {
            let Some((_, name, must_be_critical)) =
                RULES.iter().find(|(oid, _, _)| *oid == ext.extn_id)
            else {
                continue;
            };
            if ext.critical == *must_be_critical {
                continue;
            }
            return LintResult::error(format!(
                "the {name} CRL extension is marked {}; CA/B Forum TLS BR §7.2.2 \
                 requires it {}",
                if ext.critical {
                    "critical"
                } else {
                    "non-critical"
                },
                if *must_be_critical {
                    "critical"
                } else {
                    "non-critical"
                }
            ));
        }

        for entry in tbs.revoked_certificates.as_deref().unwrap_or(&[]) {
            for ext in entry.crl_entry_extensions.as_deref().unwrap_or(&[]) {
                if ext.extn_id == OID_CRL_REASONS && ext.critical {
                    return LintResult::error(format!(
                        "the reasonCode CRL entry extension on the entry for serial {} \
                         is marked critical; CA/B Forum TLS BR §7.2.2 says it MUST NOT be",
                        entry.serial_number
                    ));
                }
            }
        }

        LintResult::Pass
    }
}

/// CA/B Forum TLS BR §7.2.2: which `reasonCode` values a CRL entry may
/// carry.
///
/// Two prohibitions from the CRLReasons table, both checkable from a CRL
/// alone:
///
/// > **unspecified (0)** — Represented by the omission of a reasonCode.
///
/// So an encoded `reasonCode` of `unspecified(0)` is prohibited: the value
/// exists in RFC 5280's enumeration but the forum's way of expressing it
/// is to leave the extension out. A CA that encodes it is saying nothing
/// in a way that a relying party must parse.
///
/// > **certificateHold (6)** — MUST NOT be included if the CRL entry is
/// > for 1) a Certificate subject to these Requirements, or 2) [...]
///
/// Clause 1 is unconditional for a CA asserting BR compliance, which is
/// the premise of every lint in this module, so `certificateHold` is
/// reported wherever it appears. Clause 2 adds cases that depend on the
/// certificate's `notBefore` and cannot be evaluated from a CRL; nothing
/// is lost, because clause 1 already covers every entry a
/// BR-compliant CA puts on a CRL within scope of these Requirements.
///
/// # What is not checked, and why
///
/// The table also says `reasonCode` "MUST be present unless the CRL entry
/// is for a Certificate not technically capable of causing issuance and
/// either 1) [...] revoked prior to 2023-07-15 or 2) the reason [...] is
/// unspecified (0)". Every branch of that needs facts a CRL does not
/// carry — whether the revoked certificate was technically capable of
/// causing issuance, and when it was revoked relative to a date the entry
/// itself does not state in those terms. A presence check here would
/// report conforming CRLs, so there is none. Recorded in
/// `pkix-lint-cabf/divergences.md`.
///
/// # Behavior
///
/// - No entries, or no `reasonCode` on any entry → `Pass`.
/// - Every `reasonCode` is a permitted value → `Pass`.
/// - A `reasonCode` of `unspecified(0)` or `certificateHold(6)` →
///   `Error`, naming the entry's serial.
/// - A `reasonCode` that does not decode → `Error`; a value a relying
///   party cannot read is not a reason.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CabfCrlReasonCodeLint;

impl Lint for CabfCrlReasonCodeLint {
    fn id(&self) -> &'static str {
        "cabf.br.tls.crl.entry.reason_code"
    }

    fn citation(&self) -> &'static str {
        "CA/B Forum TLS BR §7.2.2"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Crl
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Any
    }

    fn title(&self) -> &str {
        "CRL entry reasonCode must not be unspecified or certificateHold"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("cabf-br-tls-7.2.2")
    }

    fn check_crl(&self, crl: &x509_cert::crl::CertificateList, _now_unix: u64) -> LintResult {
        use x509_cert::ext::pkix::CrlReason;

        for entry in crl
            .tbs_cert_list
            .revoked_certificates
            .as_deref()
            .unwrap_or(&[])
        {
            for ext in entry.crl_entry_extensions.as_deref().unwrap_or(&[]) {
                if ext.extn_id != OID_CRL_REASONS {
                    continue;
                }
                let Ok(reason) = CrlReason::from_der(ext.extn_value.as_bytes()) else {
                    return LintResult::error(format!(
                        "the reasonCode on the entry for serial {} does not decode as a \
                         CRLReason",
                        entry.serial_number
                    ));
                };
                match reason {
                    CrlReason::Unspecified => {
                        return LintResult::error(format!(
                            "the entry for serial {} encodes reasonCode unspecified(0); \
                             CA/B Forum TLS BR §7.2.2 represents that by omitting the \
                             extension",
                            entry.serial_number
                        ));
                    }
                    CrlReason::CertificateHold => {
                        return LintResult::error(format!(
                            "the entry for serial {} carries reasonCode \
                             certificateHold(6); CA/B Forum TLS BR §7.2.2 says it MUST \
                             NOT be included for a Certificate subject to these \
                             Requirements",
                            entry.serial_number
                        ));
                    }
                    _ => {}
                }
            }
        }

        LintResult::Pass
    }
}

/// `certificateIssuer` CRL entry extension — RFC 5280 §5.3.3.
const OID_CERTIFICATE_ISSUER_CRL: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.29");

/// CA/B Forum TLS BR §7.2: a CA does not issue indirect CRLs.
///
/// > CAs MUST NOT issue indirect CRLs (i.e., the issuer of the CRL is not
/// > the issuer of all Certificates that are included in the scope of the
/// > CRL).
///
/// This is a forum rule and not an RFC 5280 one. RFC 5280 supports
/// indirect CRLs deliberately — §5.2.5's `issuingDistributionPoint`
/// carries an `indirectCRL` boolean for the purpose and §5.3.3 defines
/// the `certificateIssuer` entry extension to attribute entries — and
/// `pkix-revocation` implements them. The forum forbids them in the web
/// PKI, so this lint is the only place that says so.
///
/// # Two signals, and the second is the one worth having
///
/// A CRL declares itself indirect by setting `indirectCRL` in its
/// `issuingDistributionPoint`. Reading that flag is the obvious check and
/// also the less useful one: a CA violating the prohibition is not
/// especially likely to have helpfully declared it.
///
/// The substantive signal is a `certificateIssuer` CRL entry extension.
/// RFC 5280 §5.3.3 defines it as identifying "the certificate issuer
/// associated with an entry in an indirect CRL", so an entry carrying one
/// is attributing a revocation to an issuer other than the CRL's own —
/// which is what "indirect" means, declared or not. A CRL carrying one
/// without setting `indirectCRL` is both indirect and lying about it, and
/// that is the shape this lint exists to catch.
///
/// # Behavior
///
/// - `issuingDistributionPoint` asserts `indirectCRL` → `Error`.
/// - Any entry carries a `certificateIssuer` extension → `Error`, naming
///   the entry's serial.
/// - Neither → `Pass`. A CRL with no `issuingDistributionPoint` at all is
///   a full and complete CRL in BR §7.2's terms and cannot be indirect.
/// - An `issuingDistributionPoint` that does not decode → `Pass`;
///   `rfc5280.cert.extensions.syntax` is the lint that reports a
///   malformed extension (PKIX-64rb), and this one has nothing to say
///   about contents it cannot read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CabfCrlIndirectProhibitedLint;

impl Lint for CabfCrlIndirectProhibitedLint {
    fn id(&self) -> &'static str {
        "cabf.br.tls.crl.scope.indirect"
    }

    fn citation(&self) -> &'static str {
        "CA/B Forum TLS BR §7.2"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Crl
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Any
    }

    fn title(&self) -> &str {
        "CAs must not issue indirect CRLs"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("cabf-br-tls-7.2")
    }

    fn check_crl(&self, crl: &x509_cert::crl::CertificateList, _now_unix: u64) -> LintResult {
        let tbs = &crl.tbs_cert_list;

        let declares_indirect = tbs
            .crl_extensions
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .find(|e| e.extn_id == OID_ISSUING_DISTRIBUTION_POINT)
            .and_then(|e| {
                x509_cert::ext::pkix::crl::IssuingDistributionPoint::from_der(
                    e.extn_value.as_bytes(),
                )
                .ok()
            })
            .is_some_and(|idp| idp.indirect_crl);

        if declares_indirect {
            return LintResult::error(
                "the issuingDistributionPoint asserts indirectCRL; CA/B Forum TLS BR \
                 §7.2 says CAs MUST NOT issue indirect CRLs",
            );
        }

        for entry in tbs.revoked_certificates.as_deref().unwrap_or(&[]) {
            if entry
                .crl_entry_extensions
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .any(|e| e.extn_id == OID_CERTIFICATE_ISSUER_CRL)
            {
                return LintResult::error(format!(
                    "the entry for serial {} carries a certificateIssuer extension, \
                     which RFC 5280 §5.3.3 defines only for an indirect CRL; CA/B \
                     Forum TLS BR §7.2 says CAs MUST NOT issue indirect CRLs",
                    entry.serial_number
                ));
            }
        }

        LintResult::Pass
    }
}

/// CA/B Forum TLS BR §7.2: `nextUpdate` is present, and not too far after
/// `thisUpdate`.
///
/// From the CRL Fields table:
///
/// > `nextUpdate` — MUST — Indicates the date by which the next CRL will
/// > be issued. For CRLs covering Subscriber Certificates, at most 10 days
/// > after the `thisUpdate`. For other CRLs, at most 12 months after the
/// > `thisUpdate`.
///
/// RFC 5280 §5.1.2.5 makes `nextUpdate` optional; the forum requires it.
/// `pkix-revocation` separately refuses a CRL without one, because an
/// indefinitely valid CRL would let a stale list suppress a revocation —
/// that is a usability decision, and this is the profile rule.
///
/// # Two bounds, and how the right one is chosen
///
/// The 10-day bound applies "for CRLs covering Subscriber Certificates",
/// which a CRL does not state in general. It does state it in one case:
/// an `issuingDistributionPoint` asserting `onlyContainsUserCerts` is a
/// CRL whose scope is end-entity certificates by its own declaration, and
/// then the 10-day bound is the applicable one. Otherwise only the
/// 12-month bound can be applied, because assuming a CRL covers
/// Subscriber certificates would report a conforming CA-certificate CRL.
///
/// # "12 months" is read as 366 days
///
/// Neither the BRs nor RFC 5280 define a month, and the span of twelve
/// real months varies. 366 days is the longest twelve-month span, so
/// using it means this lint reports only a CRL that exceeds the bound on
/// any reading. It under-reports a CRL that exceeds twelve calendar
/// months by less than a day, which is the right direction to miss in:
/// the alternative is an `Error` on a conforming CRL. Recorded in
/// `pkix-lint-cabf/divergences.md`.
///
/// # Behavior
///
/// - `nextUpdate` absent → `Error`.
/// - `nextUpdate` at or before `thisUpdate` → `Error`; a CRL cannot be
///   superseded before it is issued.
/// - IDP asserts `onlyContainsUserCerts` and the span exceeds 10 days →
///   `Error`.
/// - Span exceeds 366 days → `Error`.
/// - Otherwise → `Pass`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CabfCrlNextUpdateLint;

impl Lint for CabfCrlNextUpdateLint {
    fn id(&self) -> &'static str {
        "cabf.br.tls.crl.validity.next_update"
    }

    fn citation(&self) -> &'static str {
        "CA/B Forum TLS BR §7.2"
    }

    fn severity(&self) -> Severity {
        Severity::Error
    }

    fn scope(&self) -> Scope {
        Scope::Crl
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Any
    }

    fn title(&self) -> &str {
        "CRL nextUpdate must be present and within the BR §7.2 bound"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("cabf-br-tls-7.2")
    }

    fn check_crl(&self, crl: &x509_cert::crl::CertificateList, _now_unix: u64) -> LintResult {
        let tbs = &crl.tbs_cert_list;
        let this_update = tbs.this_update.to_unix_duration().as_secs();
        let Some(next_update) = tbs.next_update.as_ref() else {
            return LintResult::error(
                "the CRL carries no nextUpdate; CA/B Forum TLS BR §7.2 requires one, \
                 though RFC 5280 §5.1.2.5 leaves it optional",
            );
        };
        let next_update = next_update.to_unix_duration().as_secs();

        if next_update <= this_update {
            return LintResult::error(
                "nextUpdate is at or before thisUpdate; a CRL cannot be superseded \
                 before it is issued",
            );
        }
        let span = next_update - this_update;

        // An IDP asserting onlyContainsUserCerts declares the CRL's scope
        // to be end-entity certificates, which is what selects the 10-day
        // bound. Any other shape leaves the scope unstated, and assuming
        // Subscriber scope would report a conforming CA-certificate CRL.
        let only_user_certs = tbs
            .crl_extensions
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .find(|e| e.extn_id == OID_ISSUING_DISTRIBUTION_POINT)
            .and_then(|e| {
                x509_cert::ext::pkix::crl::IssuingDistributionPoint::from_der(
                    e.extn_value.as_bytes(),
                )
                .ok()
            })
            .is_some_and(|idp| idp.only_contains_user_certs);

        if only_user_certs && span > 10 * SECS_PER_DAY_CRL {
            return LintResult::error(format!(
                "nextUpdate is {} days after thisUpdate on a CRL whose \
                 issuingDistributionPoint asserts onlyContainsUserCerts; CA/B Forum \
                 TLS BR §7.2 allows at most 10 days for a CRL covering Subscriber \
                 Certificates",
                span / SECS_PER_DAY_CRL
            ));
        }

        // 366 days is the longest twelve-month span; see the rustdoc.
        if span > 366 * SECS_PER_DAY_CRL {
            return LintResult::error(format!(
                "nextUpdate is {} days after thisUpdate; CA/B Forum TLS BR §7.2 allows \
                 at most 12 months",
                span / SECS_PER_DAY_CRL
            ));
        }

        LintResult::Pass
    }
}

#[cfg(test)]
mod tests {
    //! Unit tests for the address-spelling helpers behind
    //! `cabf.br.tls.cn.matches_san`.
    //!
    //! These are pure functions over strings and octets, so they are
    //! tested here rather than in `tests/cabf_tls_br_tests.rs`, which
    //! needs a certificate for everything it does. The lints themselves,
    //! including every entry of the x509-limbo corpus they were written
    //! for, are tested there.
    //!
    //! Oracles, none of them this code:
    //!
    //! - RFC 3986 §3.2.2's `dec-octet` production, quoted on
    //!   [`parse_rfc3986_ipv4`].
    //! - RFC 5952 §4's three rules, quoted on [`render_rfc5952`].
    //! - The CN and SAN values x509-limbo's nine `webpki::cn::*`
    //!   testcases state in their own descriptions, which is where the
    //!   expected canonical spellings come from.

    use super::*;

    // --- RFC 3986 §3.2.2 ---------------------------------------------

    /// The grammar's five `dec-octet` alternatives, at their boundaries.
    #[test]
    fn dec_octet_accepts_the_grammar() {
        for (text, want) in [
            ("0", 0u8),
            ("9", 9),
            ("10", 10),
            ("99", 99),
            ("100", 100),
            ("199", 199),
            ("200", 200),
            ("249", 249),
            ("250", 250),
            ("255", 255),
        ] {
            assert_eq!(parse_dec_octet(text), Some(want), "{text}");
        }
    }

    /// Everything the grammar excludes, including the two forms the
    /// x509-limbo CN testcases are built from: a leading zero
    /// (`192.168.001.001`) and hex (`0xC0A80101`).
    #[test]
    fn dec_octet_rejects_everything_else() {
        for text in [
            "", "00", "01", "001", "0255", "256", "300", "999", "1234", "0x1", "a", "1a", " 1",
            "1 ", "+1", "-1", "１",
        ] {
            assert_eq!(parse_dec_octet(text), None, "{text:?} must not parse");
        }
    }

    #[test]
    fn ipv4_accepts_dotted_decimal() {
        assert_eq!(parse_rfc3986_ipv4("192.168.1.1"), Some([192, 168, 1, 1]));
        assert_eq!(parse_rfc3986_ipv4("0.0.0.0"), Some([0, 0, 0, 0]));
        assert_eq!(
            parse_rfc3986_ipv4("255.255.255.255"),
            Some([255, 255, 255, 255])
        );
    }

    /// The grammar is four `dec-octet`s and nothing else: no shorthand,
    /// no hex, no leading zeros, no trailing junk.
    #[test]
    fn ipv4_rejects_every_other_spelling_of_the_same_address() {
        for text in [
            "192.168.001.001",
            "0xC0A80101",
            "0300.0250.01.01",
            "3232235777",
            "192.168.257",
            "192.168.1.1.1",
            "192.168.1.",
            ".192.168.1.1",
            "192.168..1",
            "192.168.1.1 ",
        ] {
            assert_eq!(parse_rfc3986_ipv4(text), None, "{text:?} must not parse");
        }
    }

    // --- RFC 5952 §4 -------------------------------------------------

    /// §4.1 suppresses leading zeros, §4.2 compresses the longest run of
    /// zero groups but never a single one, §4.2.3 breaks a tie toward
    /// the first run, §4.3 is lowercase.
    #[test]
    fn rfc5952_rendering_follows_section_4() {
        for (groups, want) in [
            ([0x2001, 0x0db8, 0, 0, 0, 0, 0, 1], "2001:db8::1"),
            (
                [0x2001, 0x0db8, 0, 0, 0x8a2e, 0x0370, 0x7334, 0],
                "2001:db8::8a2e:370:7334:0",
            ),
            ([0, 0, 0, 0, 0, 0, 0, 0], "::"),
            ([0, 0, 0, 0, 0, 0, 0, 1], "::1"),
            ([1, 0, 0, 0, 0, 0, 0, 0], "1::"),
            // §4.2.2: a lone zero group is written out, not compressed.
            ([1, 0, 2, 3, 4, 5, 6, 7], "1:0:2:3:4:5:6:7"),
            // §4.2.3: equal runs, so the first is the one shortened.
            ([0x2001, 0x0db8, 0, 0, 1, 0, 0, 1], "2001:db8::1:0:0:1"),
            // §4.2.3: the longest run wins wherever it is.
            ([1, 0, 0, 2, 0, 0, 0, 3], "1:0:0:2::3"),
            // §4.3: hex digits in lowercase.
            (
                [0xfe80, 0, 0, 0, 0xabcd, 0xef01, 0x2345, 0x6789],
                "fe80::abcd:ef01:2345:6789",
            ),
        ] {
            assert_eq!(render_rfc5952(groups), want, "{groups:04x?}");
        }
    }

    /// A canonical spelling round-trips; each of the three
    /// non-canonical spellings x509-limbo tests does not, even though
    /// all four name the same address.
    #[test]
    fn ipv6_accepts_only_the_canonical_spelling() {
        let canonical = parse_rfc5952_ipv6("2001:db8::1");
        assert!(canonical.is_some());
        for text in [
            "2001:0db8:0000:0000:0000:0000:0000:0001",
            "2001:DB8::1",
            "2001:db8:0:0:0:0:0:1",
            "2001:db8::0001",
        ] {
            assert_eq!(
                parse_rfc5952_ipv6(text),
                None,
                "{text:?} names the same address and is not its §4 spelling"
            );
        }
        assert_eq!(parse_rfc5952_ipv6("2001:DB8::8A2E:370:7334"), None);
        assert_eq!(parse_rfc5952_ipv6("2001:db8:0:0:1:0:0:1"), None);
        assert!(parse_rfc5952_ipv6("2001:db8::8a2e:370:7334").is_some());
        assert!(parse_rfc5952_ipv6("2001:db8::1:0:0:1").is_some());
    }

    /// RFC 5952 §5 recommends the mixed notation for an IPv4-mapped
    /// address, and §4 defines the all-hex one. The BR cites §4, so an
    /// issuer following it has not erred, and neither has one following
    /// §5; both are accepted. See [`parse_rfc5952_ipv6`].
    #[test]
    fn ipv6_accepts_both_spellings_of_an_ipv4_mapped_address() {
        let hex = parse_rfc5952_ipv6("::ffff:c000:201");
        let mixed = parse_rfc5952_ipv6("::ffff:192.0.2.1");
        assert!(hex.is_some(), "the §4 all-hex form");
        assert!(mixed.is_some(), "the §5 mixed form");
        assert_eq!(hex, mixed, "both must name the same sixteen octets");
    }

    #[test]
    fn ipv6_rejects_text_that_is_not_an_address() {
        for text in ["", "example.com", "192.168.1.1", "2001:db8::1::2", "::g"] {
            assert_eq!(parse_rfc5952_ipv6(text), None, "{text:?}");
        }
    }

    // --- octet-length gate -------------------------------------------

    /// RFC 5280 §4.2.1.6 admits four octets and sixteen in an
    /// `iPAddress` and nothing else, so a CN is never compared against
    /// any other length. The eight-octet case is a name-constraint
    /// `iPAddress` (address plus mask) that has strayed into a SAN.
    #[test]
    fn ip_comparison_is_gated_on_the_octet_length() {
        assert!(cn_spells_ip_address("192.168.1.1", &[192, 168, 1, 1]));
        assert!(!cn_spells_ip_address("192.168.1.1", &[192, 168, 1]));
        assert!(!cn_spells_ip_address(
            "192.168.1.1",
            &[192, 168, 1, 1, 255, 255, 255, 0]
        ));
        assert!(!cn_spells_ip_address("192.168.1.1", &[0u8; 16]));
        assert!(!cn_spells_ip_address("::", &[0u8; 4]));
        assert!(cn_spells_ip_address("::", &[0u8; 16]));
    }

    /// A CN naming the right address and spelling it wrongly, and a CN
    /// spelling an address canonically that the SAN does not hold, are
    /// two different failures and both are failures.
    #[test]
    fn ip_comparison_separates_identity_from_canonicity() {
        // Right address, wrong spelling.
        assert!(!cn_spells_ip_address("192.168.001.001", &[192, 168, 1, 1]));
        // Canonical spelling, wrong address.
        assert!(!cn_spells_ip_address("192.168.1.2", &[192, 168, 1, 1]));
        // Both right.
        assert!(cn_spells_ip_address("192.168.1.1", &[192, 168, 1, 1]));
    }
}
