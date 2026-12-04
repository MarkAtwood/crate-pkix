//! Spec-neutral certificate predicates shared by [`Lint`] implementations.
//!
//! [`Lint`]: crate::Lint
//!
//! Every lint that reaches into a certificate's extensions needs the same
//! few answers: where is extension X, is this certificate self-issued,
//! does it assert `cA`, and is it unsigned. They are here, and public, for the same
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

use der::{Decode as _, Encode as _, asn1::ObjectIdentifier};
use x509_cert::Certificate;

/// `BasicConstraints` extension OID — RFC 5280 §4.2.1.9.
const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
/// `id-alg-unsigned` — RFC 9925 §3.1's placeholder signature algorithm.
const OID_ALG_UNSIGNED: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.36");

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

/// # RFC 6818 §2 on what is in scope at all
///
/// RFC 6818 added a paragraph to RFC 5280 §3.2:
///
/// > Consistent with Section 3.4.61 of X.509 (11/2008), we note that use
/// > of self-issued certificates and self-signed certificates issued by
/// > entities other than CAs are outside the scope of this
/// > specification. Thus, for example, a web server or client might
/// > generate a self-signed certificate to identify itself. These
/// > certificates and how a relying party uses them to authenticate
/// > asserted identities are both outside the scope of RFC 5280.
///
/// So this predicate answers a structural question and nothing more. It
/// does not say a certificate is a trust anchor, that it may be used to
/// identify anything, or that RFC 5280 has an opinion about it — for a
/// self-signed certificate from something other than a CA, the profile
/// explicitly does not. Callers that treat "self-issued" as "trusted"
/// are reading more into it than either this function or the RFC
/// provides.
///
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
///
/// # An unsigned certificate can satisfy this and still not be self-issued
///
/// [RFC 9925][rfc9925] §3.2 lets the sender of an unsigned certificate
/// set the issuer to the subject, "similar to how they would construct a
/// self-signed certificate", for applications that expect a trust anchor
/// to have a matching issuer and subject. It then says plainly: "This
/// is, however, a placeholder value. The unsigned certificate is not
/// considered self-signed or self-issued."
///
/// This predicate is structural and answers `true` for such a
/// certificate, because its two names *are* the same name. A caller for
/// which §3.2's distinction matters must ask
/// [`is_unsigned_certificate`] as well. Two places in this workspace
/// care, and neither is a hazard:
///
/// - `rfc5280.cert.aki.required` gives a self-issued certificate RFC
///   5280 §4.2.1.1's exception. It now reaches the same outcome for an
///   unsigned certificate by way of RFC 9925 §3.3, which amends that
///   section directly, so the answer no longer depends on this
///   predicate being read the way §3.2 forbids.
/// - `pkix-lint-cabf`'s root-CA AKI profile lint gates on self-issued
///   *and* `cA`, then passes a certificate carrying no AKI. An unsigned
///   certificate reaching it is passed, which is the right answer for a
///   different reason.
///
/// RFC 9925 §3.2's other permitted form — a placeholder issuer of one
/// RDN holding `id-rdna-unsigned` (`1.3.6.1.5.5.7.25.1`) with a
/// zero-length `UTF8String` — does not satisfy this predicate at all,
/// since that name is not the subject.
///
/// `pkix-path` keeps its own self-issued test and is unaffected either
/// way: an unsigned certificate cannot appear inside a validated path,
/// because RFC 9925 §4 requires a verifying relying party to reject
/// `id-alg-unsigned` and `pkix-path`'s verifiers do, so the
/// name-constraints and policy-expansion exemptions keyed on
/// self-issuedness are unreachable for one.
///
/// [rfc9925]: https://www.rfc-editor.org/rfc/rfc9925#section-3.2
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
/// [`crate::x509_profile::Rfc5280ExtensionSyntaxLint`], the one lint in this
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

/// Is this an unsigned certificate in the sense of [RFC 9925][rfc9925] §3.1?
///
/// True when the `TBSCertificate`'s `signature` field carries
/// `id-alg-unsigned` (`1.3.6.1.5.5.7.6.36`). RFC 9925 (2026) defines a
/// profile for a certificate used as a container for subject information
/// with no issuer at all — a trust anchor, or a TLS end entity
/// authenticated out-of-band by fingerprint — where a self-signature
/// would be a placeholder with no security value. §1 gives the reasons
/// to omit it: post-quantum signatures are large, a self-signature over
/// an end-entity key risks cross-protocol attacks, it is ambiguous
/// whether one requires `cA` and `keyCertSign`, and a KEM key has no
/// signature algorithm at all.
///
/// # This reads only the inner field, deliberately
///
/// §3.1 requires the sender to set *both* `signatureAlgorithm` and the
/// `TBSCertificate`'s `signature` to `id-alg-unsigned`. This predicate
/// reads the inner one, because that is the field inside the signed body
/// — for a certificate that were signed, it is the field an attacker
/// could not rewrite without invalidating the signature. Checking the
/// outer field as well would make this predicate disagree with
/// [`rfc5280.cert.signature.algorithm_match`][match-lint], whose whole
/// job is to report a certificate whose two algorithm fields differ. One
/// field per question: this one answers "what does the body say it is",
/// and the match lint answers "do the two agree".
///
/// It also does not check §3.1's other two requirements — parameters
/// omitted, and a zero-length `signatureValue` `BIT STRING`. A
/// certificate that gets those wrong is still asserting
/// `id-alg-unsigned`, and treating it as signed because it is
/// malformed would be the wrong way round.
///
/// # This is not a conformance check
///
/// Like everything else here it answers a question about contents. In
/// particular it draws no conclusion about whether such a certificate
/// may be *used*: RFC 9925 §4 is unambiguous that a validator
/// verifying signatures "MUST reject id-alg-unsigned" and "MUST NOT
/// accept id-alg-unsigned in the place of a signature in the
/// certification path". §5 names the hazard — a validator that accepted
/// it would have the flaw of JWT's `alg: none`. `pkix-path` rejects it
/// because its verifiers recognise no such algorithm, which is what RFC
/// 9925 §4 recommends ("treating id-alg-unsigned as the same as an
/// unrecognized signature algorithm").
///
/// [rfc9925]: https://www.rfc-editor.org/rfc/rfc9925#section-3.1
/// [match-lint]: crate::x509_profile::Rfc5280SignatureAlgorithmMatchLint
#[must_use]
pub fn is_unsigned_certificate(cert: &Certificate) -> bool {
    cert.tbs_certificate().signature().oid == OID_ALG_UNSIGNED
}
