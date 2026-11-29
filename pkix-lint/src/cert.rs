//! Spec-neutral certificate predicates shared by [`Lint`] implementations.
//!
//! [`Lint`]: crate::Lint
//!
//! Every lint that reaches into a certificate's extensions needs the same
//! three answers: where is extension X, is this certificate self-issued,
//! and does it assert `cA`. They are here, and public, for the same
//! reason [`crate::truncate_for_detail`] is: the lints that need them are
//! not all in this crate. `pkix-lint-cabf` implements CA/B Forum
//! Baseline Requirements lints against the same certificates, and a
//! downstream crate implementing its own `Lint` is a documented use of
//! this crate. A private copy per crate would be three copies of
//! [`is_self_issued`] free to disagree about what self-issued means.
//!
//! These are predicates, not lints: none of them decides whether a
//! certificate conforms to anything. They answer questions about its
//! contents, and the lints draw the conclusions.

use der::{asn1::ObjectIdentifier, Decode as _, Encode as _};
use x509_cert::Certificate;

/// `BasicConstraints` extension OID — RFC 5280 §4.2.1.9.
const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");

/// Locate a certificate extension by OID.
///
/// Returns `None` both when the certificate carries no extensions at all
/// (a v1 or v2 certificate) and when it carries extensions but not this
/// one. The two cases are indistinguishable to every caller here: a
/// rule about an extension's contents has nothing to say about a
/// certificate that does not have it.
#[must_use]
pub fn find_extension(
    cert: &Certificate,
    oid: ObjectIdentifier,
) -> Option<&x509_cert::ext::Extension> {
    cert.tbs_certificate()
        .extensions()?
        .iter()
        .find(|e| e.extn_id == oid)
}

/// Whether the certificate's issuer and subject are the same name.
///
/// "Self-issued" in the RFC 5280 sense (§6.1): the issuer and subject
/// are identical. This is weaker than "self-signed", which additionally
/// requires that the signature verify under the certificate's own public
/// key — a check no `Scope::Certificate` lint can make, since it needs
/// the signature algorithm's verifier.
///
/// The comparison is on the DER encodings rather than on a name-equality
/// relation, which is deliberate: the two fields of a genuinely
/// self-issued certificate are produced by one encoder from one value,
/// so they are byte-identical, and a certificate whose two names are
/// merely *equivalent* under RFC 5280 §7.1 name comparison has been
/// built by something odd enough that the conservative reading — treat
/// it as issued by someone else, and therefore subject to the rule —
/// is the right one.
///
/// Returns `false` if either name fails to re-encode, which cannot
/// happen for a name that was just decoded but is not worth a panic.
#[must_use]
pub fn is_self_issued(cert: &Certificate) -> bool {
    let tbs = cert.tbs_certificate();
    match (tbs.issuer().to_der(), tbs.subject().to_der()) {
        (Ok(issuer), Ok(subject)) => issuer == subject,
        _ => false,
    }
}

/// Whether the certificate asserts `BasicConstraints.cA=TRUE`.
///
/// A missing `BasicConstraints` extension, or one that fails to decode,
/// is not an assertion of `cA`, so both answer `false`. RFC 5280
/// §4.2.1.9 gives the first case that meaning explicitly ("If the basic
/// constraints extension is not present [...] then the certified public
/// key MUST NOT be used to verify certificate signatures").
///
/// The malformed case is reported by
/// [`crate::rfc5280::Rfc5280ExtensionSyntaxLint`], the one lint in this
/// crate whose rule is that an extension decodes at all. Every other
/// lint treats an extension it cannot read as one it has nothing to say
/// about, and so does this predicate.
#[must_use]
pub fn asserts_ca(cert: &Certificate) -> bool {
    find_extension(cert, OID_BASIC_CONSTRAINTS).is_some_and(|ext| {
        x509_cert::ext::pkix::BasicConstraints::from_der(ext.extn_value.as_bytes())
            .is_ok_and(|bc| bc.ca)
    })
}
