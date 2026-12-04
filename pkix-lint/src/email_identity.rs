//! Certificates used for email: mailbox identity and the S/MIME purpose.
//!
//! This module ships [`Lint`] implementations for [RFC 9598][rfc9598] —
//! Internationalized Email Addresses in X.509 Certificates — which
//! obsoletes RFC 8398 and updates RFC 5280, for the retired RFC 8550
//! encoding it replaced, and for [RFC 8551][rfc8551] §3.3, the
//! `id-kp-emailProtection` requirement folded in here under PKIX-9uqi.
//!
//! RFC 8551's lint arrived in a module of its own called `rfc8551`,
//! which AGENTS.md #8 forbids for the same reason `rfc5280` became
//! [`crate::x509_profile`]: a module is named for its subject, and the
//! subject of a one-lint module about the EKU an S/MIME certificate must
//! assert is the same subject this module already had. The lint id
//! `rfc8551.cert.eku.email_protection` is unchanged.
//!
//! [rfc8551]: https://www.rfc-editor.org/rfc/rfc8551
//!
//! [rfc9598]: https://www.rfc-editor.org/rfc/rfc9598
//!
//! # RFC 9598 reversed RFC 8398's encoding rule
//!
//! Both documents define the same `otherName`:
//!
//! ```text
//! id-on-SmtpUTF8Mailbox OBJECT IDENTIFIER ::= { id-on 9 }
//! SmtpUTF8Mailbox ::= UTF8String (SIZE (1..MAX))
//! ```
//!
//! The OID is unchanged — RFC 9598 §9 records only that IANA repointed
//! the registry entry at the new document. What changed is the one thing
//! this module had encoded, and it changed direction. RFC 8398 §3 said:
//!
//! > In SmtpUTF8Mailbox, labels that include non-ASCII characters MUST be
//! > stored in U-label (rather than A-label) form \[RFC5890\]. This
//! > restriction removes the need to determine which label encoding, A-
//! > or U-label, is present in the domain.
//!
//! RFC 9598 §3 says the opposite:
//!
//! > In SmtpUTF8Mailbox, labels that include non-ASCII characters MUST be
//! > stored in A-label (rather than U-label) form \[RFC5890\]. This
//! > restriction reduces complexity for implementations of the
//! > certification path validation algorithm defined in Section 6 of
//! > \[RFC5280\].
//!
//! So a `SmtpUTF8Mailbox` whose domain carries `café.example` was
//! required under RFC 8398 and is prohibited under RFC 9598, which
//! requires `xn--caf-dma.example`. That is what
//! [`Rfc9598SmtpUtf8DomainALabelLint`] checks, and the reason the
//! migration was not a rename.
//!
//! # What the equivalence lint got wrong
//!
//! This module used to ship `rfc8398.cert.san.mailbox_equivalence`,
//! which reported `Error` when a certificate carried both an
//! `rfc822Name` and a `SmtpUTF8Mailbox` that did not name the same
//! address "modulo IDN A-label / U-label encoding". Its rustdoc
//! presented that rule as a block quote attributed to RFC 8398 §3.
//!
//! **That quote is in neither document.** Searching RFC 8398 for
//! `identical`, `address values`, `with the following exception` and
//! `rendered using A-labels` finds none of them; §3 says nothing about
//! both name forms being present together.
//!
//! The rule is not merely unsourced, it is backwards. Both documents
//! partition the two forms by local-part — RFC 9598 §3, unchanged from
//! RFC 8398:
//!
//! > SmtpUTF8Mailbox subjectAltName MUST NOT be used unless the
//! > Local-part of the email address contains non-ASCII characters. When
//! > the Local-part is ASCII, rfc822Name subjectAltName MUST be used
//! > instead of SmtpUTF8Mailbox.
//!
//! RFC 9598 §5 then states the consequence outright:
//!
//! > Comparison of an SmtpUTF8Mailbox and rfc822Name will always fail.
//! > SmtpUTF8Mailbox values SHALL contain a Local-part that includes one
//! > or more non-ASCII characters, while rfc822Names only includes ASCII
//! > characters (including the Local-part). Thus, an SmtpUTF8Mailbox and
//! > rfc822Name will never match.
//!
//! A certificate carrying both forms therefore carries two *different*
//! addresses, legitimately: one ASCII mailbox and one internationalized
//! mailbox for the same subject. The retired lint reported `Error` on
//! exactly that certificate, because neither address matched the other
//! and both came back as "orphan entries". It enforced a prohibition on
//! a conforming shape and derived it from a quotation that does not
//! exist.
//!
//! What the documents do require of a `SmtpUTF8Mailbox` is the two rules
//! above — a non-ASCII Local-part, and A-labels in the domain — so those
//! are the two lints that replace it. Both are checks on one name form
//! rather than a relation between two, which is also why neither can
//! fire on a certificate that is merely carrying both.
//!
//! # The S/MIME mailbox lint is a SHOULD, not a MUST
//!
//! [`Rfc8550SmimeSanLint`] used to report `Error` when an S/MIME leaf
//! carried no email identity at all, citing "RFC 8398 §3 (+ RFC 5280
//! §4.2.1.6)". Neither section requires one; they say which name form to
//! use *when* an address is present. The document that governs S/MIME
//! certificate contents is RFC 8550, and it says the opposite of the
//! lint:
//!
//! > The email address SHOULD be in the subjectAltName extension and
//! > SHOULD NOT be in the subject distinguished name.
//! >
//! > Receiving agents MUST recognize and accept certificates that
//! > contain no email address.
//!
//! A SHOULD, and an explicit MUST on the verifier to accept the absence.
//! The lint is therefore `Severity::Warn` and cites RFC 8550 §3. It is
//! still worth reporting: an S/MIME certificate with no mailbox cannot
//! be matched to a sender by address alone, and RFC 8550 names the
//! fallback (an address book) rather than endorsing the omission.
//!
//! # Retired ids
//!
//! | retired | now | why |
//! |---|---|---|
//! | `rfc8398.cert.san.mailbox` | `rfc8550.cert.san.mailbox` | document renamed; severity lowered to `Warn` |
//! | `rfc8398.cert.san.mailbox_equivalence` | `rfc9598.cert.san.mailbox_local_part` | the rule it claimed does not exist; this is the nearest real one |
//!
//! Both aliases are in [`crate::ids::RETIRED_LINT_IDS`], so a
//! `DeviationStore` keyed on an old id still resolves.
//! `rfc9598.cert.san.mailbox_domain_a_label` is deliberately **not** an
//! alias target: it is a new `Error` verdict from a rule that reversed,
//! and no recorded deviation ever accepted it.
//!
//! # Provenance
//!
//! Added in PKIX-9vnx.9.2.1 as `rfc8398`. Migrated to RFC 9598 under
//! PKIX-vmur, which is also where the equivalence rule was found to be
//! unsourced and the two over-claimed severities were corrected.

use der::{
    Decode as _,
    asn1::{ObjectIdentifier, Utf8StringRef},
};
use x509_cert::Certificate;
use x509_cert::ext::pkix::name::GeneralName;

use crate::{Lint, LintResult, Scope, Severity, SubjectKind};

// ---------------------------------------------------------------------------
// OID constants
// ---------------------------------------------------------------------------

/// `SubjectAltName` extension OID — RFC 5280 §4.2.1.6.
const OID_SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");

/// `id-on-SmtpUTF8Mailbox` `OtherName` type-id — RFC 8398 §3.
const ID_ON_SMTP_UTF8_MAILBOX: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.8.9");

// ---------------------------------------------------------------------------
// rfc8550.cert.san.mailbox
// ---------------------------------------------------------------------------

/// RFC 8398 §3 + RFC 5280 §4.2.1.6: S/MIME certificates MUST carry a
/// `subjectAltName` containing at least one `rfc822Name` entry or an
/// `otherName` of type `id-on-SmtpUTF8Mailbox`.
///
/// > [...] this document specifies a new name form for inclusion in the
/// > otherName field of GeneralName.  The new name form represents a
/// > native UTF-8 mailbox address used to convey an internationalized
/// > email address.
///
/// The two SAN encodings are equivalent for S/MIME identity-binding
/// purposes: an `rfc822Name` carries an ASCII mailbox address, an
/// `otherName{id-on-SmtpUTF8Mailbox}` carries a UTF-8 mailbox address.
/// Either is sufficient; both may appear (see RFC 8398 §3 for the
/// "MUST be equivalent if both present" rule — checked in a separate
/// lint).
///
/// # Use-case applicability — operator contract
///
/// This lint is **use-case specific** to S/MIME certificates. It
/// asserts a property RFC 8550 §3 recommends of S/MIME certs and
/// **only** S/MIME certs. Registering it against arbitrary leaves
/// produces false-positive findings on TLS server, code-signing,
/// OCSP-responder, or any other non-S/MIME end-entity certificate.
///
/// **Operators MUST register this lint only through a use-case-specific
/// [`LintProfile`][crate::LintProfile] that bundles it with other
/// S/MIME lints (`Rfc8551EkuEmailProtectionLint` etc.).**
/// `pkix_profiles::BasicSmimeProfile` is the canonical bundler. See
/// [`crate::Lint`] trait rustdoc for the contract.
///
/// # Behavior
///
/// - `SubjectAltName` extension absent → `Warn`.
/// - `SubjectAltName` present with no entries → `Warn`.
/// - `SubjectAltName` present but no `rfc822Name` or `id-on-SmtpUTF8Mailbox`
///   `otherName` entry → `Warn`.
/// - `SubjectAltName` present with at least one such entry → `Pass`.
/// - `SubjectAltName` extension value is not decodable →
///   `NotApplicable`; `rfc5280.cert.extensions.syntax` reports the decode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc8550SmimeSanLint;

impl Lint for Rfc8550SmimeSanLint {
    fn id(&self) -> &'static str {
        "rfc8550.cert.san.mailbox"
    }

    fn citation(&self) -> &'static str {
        "RFC 8550 §3"
    }

    fn severity(&self) -> Severity {
        // RFC 8550 §3 makes the email address a SHOULD and puts a MUST
        // on receiving agents to accept a certificate without one.
        Severity::Warn
    }

    fn scope(&self) -> Scope {
        Scope::Certificate
    }

    fn applies_to(&self) -> SubjectKind {
        SubjectKind::Leaf
    }

    fn title(&self) -> &str {
        "S/MIME certificate should include SAN rfc822Name or SmtpUTF8Mailbox"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc8550-3")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc8550#section-3")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        let Some(extensions) = cert.tbs_certificate().extensions() else {
            return LintResult::warn("leaf certificate has no extensions; SubjectAltName absent");
        };

        let Some(san_ext) = extensions
            .iter()
            .find(|e| e.extn_id == OID_SUBJECT_ALT_NAME)
        else {
            return LintResult::warn(
                "SubjectAltName extension absent from leaf certificate; RFC 8550 §3 \
                 recommends an rfc822Name or id-on-SmtpUTF8Mailbox otherName entry. \
                 This is a SHOULD: receiving agents MUST accept a certificate with \
                 no email address.",
            );
        };

        // `pkix_lint::x509_profile::Rfc5280ExtensionSyntaxLint` reports the
        // decode (PKIX-64rb): a lint about an extension's contents has
        // nothing to say about contents it cannot read.
        let Ok(san) = x509_cert::ext::pkix::SubjectAltName::from_der(san_ext.extn_value.as_bytes())
        else {
            return LintResult::NotApplicable;
        };

        if san.0.is_empty() {
            return LintResult::warn("SubjectAltName extension is present but contains no names");
        }

        let has_mailbox = san.0.iter().any(|gn| match gn {
            GeneralName::Rfc822Name(_) => true,
            GeneralName::OtherName(on) => on.type_id == ID_ON_SMTP_UTF8_MAILBOX,
            _ => false,
        });

        if has_mailbox {
            LintResult::Pass
        } else {
            LintResult::warn(
                "SubjectAltName does not contain an rfc822Name or id-on-SmtpUTF8Mailbox \
                 otherName; RFC 8550 §3 recommends at least one for S/MIME identity",
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Shared SmtpUTF8Mailbox collection
// ---------------------------------------------------------------------------

/// Every `id-on-SmtpUTF8Mailbox` `otherName` value in a certificate's
/// `subjectAltName`, decoded as UTF-8.
///
/// `Ok(vec![])` means the extension is absent, present-but-empty, or
/// carries no mailbox of this form — all three are "nothing for these
/// two lints to say", and neither reports on a certificate that has no
/// internationalized mailbox at all.
///
/// `Err` carries the verdict to return: `NotApplicable` when the
/// extension does not decode, which
/// `rfc5280.cert.extensions.syntax` owns (PKIX-64rb), or an `Error` when
/// the extension decodes but an `otherName` value of this type is not a
/// `UTF8String`, which is a violation of the `SmtpUTF8Mailbox ::=
/// UTF8String` production in RFC 9598 §3 itself.
fn smtp_utf8_mailboxes(cert: &Certificate) -> Result<Vec<String>, LintResult> {
    let Some(extensions) = cert.tbs_certificate().extensions() else {
        return Ok(Vec::new());
    };

    let Some(san_ext) = extensions
        .iter()
        .find(|e| e.extn_id == OID_SUBJECT_ALT_NAME)
    else {
        return Ok(Vec::new());
    };

    let Ok(san) = x509_cert::ext::pkix::SubjectAltName::from_der(san_ext.extn_value.as_bytes())
    else {
        return Err(LintResult::NotApplicable);
    };

    let mut out = Vec::new();
    for gn in &san.0 {
        if let GeneralName::OtherName(on) = gn {
            if on.type_id != ID_ON_SMTP_UTF8_MAILBOX {
                continue;
            }
            match Utf8StringRef::try_from(&on.value) {
                Ok(s) => out.push(s.to_string()),
                Err(_) => {
                    return Err(LintResult::error(
                        "SubjectAltName id-on-SmtpUTF8Mailbox otherName value is not a \
                         valid UTF8String; RFC 9598 §3 defines SmtpUTF8Mailbox ::= \
                         UTF8String (SIZE (1..MAX))",
                    ));
                }
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// rfc9598.cert.san.mailbox_local_part
// ---------------------------------------------------------------------------

/// RFC 9598 §3: a `SmtpUTF8Mailbox` MUST NOT be used unless the
/// Local-part contains non-ASCII characters.
///
/// > Due to name constraint compatibility reasons described in Section
/// > 6, SmtpUTF8Mailbox subjectAltName MUST NOT be used unless the
/// > Local-part of the email address contains non-ASCII characters. When
/// > the Local-part is ASCII, rfc822Name subjectAltName MUST be used
/// > instead of SmtpUTF8Mailbox. This is compatible with legacy software
/// > that supports only rfc822Name (and not SmtpUTF8Mailbox).
///
/// Unchanged from RFC 8398 §3, and the reason RFC 9598 §5 can say that a
/// `SmtpUTF8Mailbox` and an `rfc822Name` "will never match": the two
/// forms are partitioned by whether the Local-part is ASCII, so no
/// address is eligible for both.
///
/// The compatibility argument is the point of the rule. A mailbox whose
/// Local-part is ASCII put in a `SmtpUTF8Mailbox` is invisible to every
/// implementation that reads only `rfc822Name`, for no gain — the same
/// address would have been expressible in the form those readers
/// understand.
///
/// # What counts as non-ASCII
///
/// Any Local-part octet outside U+0000..=U+007F. RFC 9598 §5 requires
/// the Local-part be UTF-8 and "MUST NOT be transformed in any way, such
/// as by doing case folding or normalization of any kind", so this lint
/// inspects the octets as they appear and normalizes nothing.
///
/// # Use-case applicability — operator contract
///
/// Unlike [`Rfc8550SmimeSanLint`], this lint is **not** use-case
/// specific. It fires only on a certificate that already carries a
/// `SmtpUTF8Mailbox`, and the prohibition applies wherever that name
/// form appears — RFC 9598 §3 scopes it to "the subjectAltName of a
/// certificate, the issuerAltName of a certificate, or anywhere else
/// that GeneralName is used". A certificate with no such `otherName`
/// passes, so registering it broadly produces no false positives.
///
/// # Behavior
///
/// - No `id-on-SmtpUTF8Mailbox` `otherName` → `Pass`.
/// - Every such entry has a non-ASCII Local-part → `Pass`.
/// - Any such entry has an all-ASCII Local-part → `Error`, naming it.
/// - Any such entry has no `@`, or an empty Local-part → `Error`; RFC
///   9598 §3 requires conformance to the `Mailbox` production of RFC
///   6531 §3.3.
/// - An entry's value is not a `UTF8String` → `Error`.
/// - `SubjectAltName` is not decodable → `NotApplicable`;
///   `rfc5280.cert.extensions.syntax` reports the decode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc9598SmtpUtf8LocalPartLint;

impl Lint for Rfc9598SmtpUtf8LocalPartLint {
    fn id(&self) -> &'static str {
        "rfc9598.cert.san.mailbox_local_part"
    }

    fn citation(&self) -> &'static str {
        "RFC 9598 §3"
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
        "SmtpUTF8Mailbox must not be used for an ASCII Local-part"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc9598-3")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc9598#section-3")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        let mailboxes = match smtp_utf8_mailboxes(cert) {
            Ok(m) => m,
            Err(result) => return result,
        };

        for addr in &mailboxes {
            let Some((local, _domain)) = split_mailbox(addr) else {
                return LintResult::error(format!(
                    "SmtpUTF8Mailbox {addr:?} has no '@' delimiter; RFC 9598 §3 requires \
                     conformance to the Mailbox production of RFC 6531 §3.3"
                ));
            };
            if local.is_empty() {
                return LintResult::error(format!(
                    "SmtpUTF8Mailbox {addr:?} has an empty Local-part"
                ));
            }
            if local.is_ascii() {
                return LintResult::error(format!(
                    "SmtpUTF8Mailbox {addr:?} has an all-ASCII Local-part; RFC 9598 §3 \
                     requires rfc822Name instead, so that implementations reading only \
                     rfc822Name can see the address"
                ));
            }
        }

        LintResult::Pass
    }
}

// ---------------------------------------------------------------------------
// rfc9598.cert.san.mailbox_domain_a_label
// ---------------------------------------------------------------------------

/// RFC 9598 §3: in a `SmtpUTF8Mailbox`, domain labels that include
/// non-ASCII characters MUST be stored in A-label form.
///
/// > In SmtpUTF8Mailbox, labels that include non-ASCII characters MUST
/// > be stored in A-label (rather than U-label) form \[RFC5890\]. This
/// > restriction reduces complexity for implementations of the
/// > certification path validation algorithm defined in Section 6 of
/// > \[RFC5280\].
///
/// **This reverses RFC 8398 §3**, which required the U-label form for
/// the same labels and gave a symmetrical reason ("removes the need to
/// determine which label encoding ... is present"). RFC 9598 §8 lists
/// the reversal as the first of its three major changes, and §1 gives
/// the motivation: mandating A-labels everywhere means a path-validation
/// implementation comparing `rfc822Name` name constraints never has to
/// convert a domain label to Unicode.
///
/// A certificate issued correctly under RFC 8398 therefore violates RFC
/// 9598 if its mailbox domain has a non-ASCII label, and vice versa.
/// This lint reports the RFC 9598 direction, because RFC 8398 is
/// obsolete. An issuer that must still emit the old form has a
/// `DeviationStore` for it; see `pkix-lint/divergences.md`.
///
/// # What this does not check
///
/// That an A-label is *well-formed* — that `xn--` is followed by valid
/// Punycode that decodes to a valid U-label under RFC 5891 §4. This lint
/// reports only the encoding **choice**: a label carrying non-ASCII
/// octets is a U-label and is prohibited. Validating Punycode is a
/// separate question from the one RFC 9598 §3 settles, and
/// `rfc5280.cert.san.dnsname_syntax` is where label syntax lives.
///
/// # Behavior
///
/// - No `id-on-SmtpUTF8Mailbox` `otherName` → `Pass`.
/// - Every such entry's domain is all-ASCII → `Pass`.
/// - Any such entry's domain carries a non-ASCII octet → `Error`,
///   naming the address and the A-label it should have carried.
/// - Any such entry has no `@`, or an empty domain → `Error`.
/// - An entry's value is not a `UTF8String` → `Error`.
/// - `SubjectAltName` is not decodable → `NotApplicable`;
///   `rfc5280.cert.extensions.syntax` reports the decode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc9598SmtpUtf8DomainALabelLint;

impl Lint for Rfc9598SmtpUtf8DomainALabelLint {
    fn id(&self) -> &'static str {
        "rfc9598.cert.san.mailbox_domain_a_label"
    }

    fn citation(&self) -> &'static str {
        "RFC 9598 §3"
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
        "SmtpUTF8Mailbox domain labels must be A-labels, not U-labels"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc9598-3")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc9598#section-3")
    }

    fn check_cert(&self, cert: &Certificate, _kind: SubjectKind, _now_unix: u64) -> LintResult {
        let mailboxes = match smtp_utf8_mailboxes(cert) {
            Ok(m) => m,
            Err(result) => return result,
        };

        for addr in &mailboxes {
            let Some((_local, domain)) = split_mailbox(addr) else {
                return LintResult::error(format!(
                    "SmtpUTF8Mailbox {addr:?} has no '@' delimiter; RFC 9598 §3 requires \
                     conformance to the Mailbox production of RFC 6531 §3.3"
                ));
            };
            if domain.is_empty() {
                return LintResult::error(format!("SmtpUTF8Mailbox {addr:?} has an empty domain"));
            }
            if !domain.is_ascii() {
                // Offer the A-label form the certificate should have
                // carried. A domain that will not convert is reported
                // without the suggestion rather than silently: the
                // encoding choice is still wrong either way.
                let detail = match idna::domain_to_ascii(domain) {
                    Ok(ascii) => format!(
                        "SmtpUTF8Mailbox {addr:?} carries a U-label domain; RFC 9598 §3 \
                         requires the A-label form {ascii:?}. RFC 8398, which this \
                         obsoletes, required the U-label form -- the rule reversed."
                    ),
                    Err(_) => format!(
                        "SmtpUTF8Mailbox {addr:?} carries a non-ASCII domain that is not \
                         a valid U-label either; RFC 9598 §3 requires A-label form"
                    ),
                };
                return LintResult::error(detail);
            }
        }

        LintResult::Pass
    }
}

/// Split a mailbox address on the rightmost `@` into (local-part, domain).
///
/// Returns `None` if the address contains no `@`. RFC 5322 allows
/// quoted-string local-parts that may themselves contain `@`; splitting
/// on the rightmost `@` is the conventional handling for unquoted
/// addresses and is sufficient for the RFC 8398 equivalence check, which
/// presupposes well-formed mailbox addresses.
fn split_mailbox(addr: &str) -> Option<(&str, &str)> {
    let idx = addr.rfind('@')?;
    Some((&addr[..idx], &addr[idx + 1..]))
}

// ---------------------------------------------------------------------------
// OID constants
// ---------------------------------------------------------------------------

/// `ExtendedKeyUsage` extension OID — RFC 5280 §4.2.1.12.
const OID_EXTENDED_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");

/// id-kp-emailProtection — RFC 5280 §4.2.1.12 (email protection).
const ID_KP_EMAIL_PROTECTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.4");

// ---------------------------------------------------------------------------
// rfc8551.cert.eku.email_protection
// ---------------------------------------------------------------------------

/// RFC 5280 §4.2.1.12 + RFC 8551 §3.3: S/MIME certificates MUST assert
/// `id-kp-emailProtection` in `ExtendedKeyUsage`.
///
/// > -- Email protection
/// > -- Key usage bits that may be consistent: digitalSignature,
/// > -- nonRepudiation, and/or (keyEncipherment or keyAgreement)
/// > id-kp-emailProtection        OBJECT IDENTIFIER ::= { id-kp 4 }
///
/// RFC 8551 §3.3 ("Identifying the Originator and Recipients of S/MIME
/// Messages") cites the RFC 5280 EKU mechanism for binding a cert to
/// S/MIME usage.
///
/// There is no TLS-server counterpart in this crate, and the asymmetry
/// is not an oversight. This lint has a document behind it: RFC 8551
/// §3.3 states the requirement. The TLS-server equivalent did not —
/// `rfc5280.cert.eku.server_auth` cited RFC 5280 §4.2.1.12, which makes
/// `extendedKeyUsage` optional and governs only the processing of one
/// already present — so the citation audit deleted it. The TLS rule is
/// CA/B Forum BR §7.1.2.7.10's and lives in
/// `pkix_lint_cabf::cabf_tls_br::EkuServerAuthLint`.
///
/// # Use-case applicability — operator contract
///
/// This lint is **use-case specific** to S/MIME certificates. It asserts
/// a property RFC 8551 §3.3 requires of S/MIME certs and **only** S/MIME
/// certs. Registering it against arbitrary leaves produces false-positive
/// `Error` findings on TLS server, code-signing, OCSP-responder, or any
/// other non-S/MIME end-entity certificate.
///
/// **Operators MUST register this lint only through a use-case-specific
/// [`LintProfile`][crate::LintProfile] that bundles it with other S/MIME
/// lints (`Rfc8398SmimeSanLint` etc.).** `pkix_profiles::BasicSmimeProfile`
/// is the canonical bundler. See [`crate::Lint`] trait rustdoc for the
/// contract.
///
/// # Behavior
///
/// - `ExtendedKeyUsage` extension absent → `Error`.
/// - `ExtendedKeyUsage` present and contains `id-kp-emailProtection` → `Pass`.
/// - `ExtendedKeyUsage` present but does not contain `id-kp-emailProtection`
///   → `Error`.
/// - `ExtendedKeyUsage` extension value is not decodable →
///   `NotApplicable`; `rfc5280.cert.extensions.syntax` reports the decode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rfc8551EkuEmailProtectionLint;

impl Lint for Rfc8551EkuEmailProtectionLint {
    fn id(&self) -> &'static str {
        "rfc8551.cert.eku.email_protection"
    }

    fn citation(&self) -> &'static str {
        "RFC 8551 §3.3 (+ RFC 5280 §4.2.1.12)"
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
        "S/MIME certificate must include id-kp-emailProtection EKU"
    }

    fn spec_section_id(&self) -> Option<&str> {
        Some("rfc8551-3.3")
    }

    fn spec_url(&self) -> Option<&str> {
        Some("https://www.rfc-editor.org/rfc/rfc8551#section-3.3")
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
                if eku.0.contains(&ID_KP_EMAIL_PROTECTION) {
                    LintResult::Pass
                } else {
                    LintResult::error(
                        "ExtendedKeyUsage does not include id-kp-emailProtection \
                         (1.3.6.1.5.5.7.3.4)",
                    )
                }
            }
            // `pkix_lint::x509_profile::Rfc5280ExtensionSyntaxLint` reports
            // the decode (PKIX-64rb).
            Err(_) => LintResult::NotApplicable,
        }
    }
}

#[cfg(test)]
mod tests {
    //! Independent oracle for SAN content (verified 2026-05-12 via
    //! `openssl x509 -text`):
    //!
    //! | fixture                              | SAN content              |
    //! |--------------------------------------|--------------------------|
    //! | smime-self-signed-365d.der           | email:test@example.com   |
    //! | leaf-p256-365d-no-san.der            | (SAN extension absent)   |
    //! | leaf-p256-365d-san-eku.der           | DNS:test.example.com     |

    use super::*;

    fn load_cert(name: &str) -> Certificate {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../pkix-path/tests/fixtures/policy-checks/")
            .join(name);
        let der =
            std::fs::read(&path).unwrap_or_else(|e| panic!("read fixture {}: {e}", path.display()));
        <Certificate as der::Decode>::from_der(&der)
            .unwrap_or_else(|e| panic!("decode fixture {name}: {e}"))
    }

    #[test]
    fn smime_san_lint_accepts_rfc822_san() {
        let lint = Rfc8550SmimeSanLint;
        let cert = load_cert("smime-self-signed-365d.der");
        assert_eq!(
            lint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
    }

    #[test]
    fn smime_san_lint_warns_on_missing_san() {
        let lint = Rfc8550SmimeSanLint;
        let cert = load_cert("leaf-p256-365d-no-san.der");
        match lint.check_cert(&cert, SubjectKind::Leaf, 0) {
            LintResult::Warn(detail) => {
                assert!(
                    detail.contains("SubjectAltName extension absent"),
                    "error detail must mention missing SAN; got: {detail}"
                );
            }
            other => panic!("expected Warn, got: {other:?}"),
        }
    }

    #[test]
    fn smime_san_lint_warns_on_san_without_mailbox() {
        let lint = Rfc8550SmimeSanLint;
        // leaf-p256-365d-san-eku.der has only DNS in SAN — no rfc822Name,
        // no otherName SmtpUTF8Mailbox.
        let cert = load_cert("leaf-p256-365d-san-eku.der");
        match lint.check_cert(&cert, SubjectKind::Leaf, 0) {
            LintResult::Warn(detail) => {
                assert!(
                    detail.contains("rfc822Name") || detail.contains("SmtpUTF8Mailbox"),
                    "error detail must name the required SAN types; got: {detail}"
                );
            }
            other => panic!("expected Warn, got: {other:?}"),
        }
    }

    /// `id-on-UPN` — RFC 4556 §3.2.3, used here only as a well-known
    /// `otherName` type that is *not* `id-on-SmtpUTF8Mailbox`.
    const ID_ON_UPN: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.311.20.2.3");

    /// An `otherName` of the given type carrying `value` as a UTF8String.
    fn other_name(type_id: ObjectIdentifier, value: &str) -> GeneralName {
        let any = der::asn1::Any::new(der::Tag::Utf8String, value.as_bytes())
            .expect("UTF8String Any is well-formed");
        GeneralName::OtherName(x509_cert::ext::pkix::name::OtherName {
            type_id,
            value: any,
        })
    }

    /// An `rfc822Name` carrying `value`.
    fn rfc822_name(value: &str) -> GeneralName {
        GeneralName::Rfc822Name(der::asn1::Ia5String::new(value).expect("address is IA5"))
    }

    /// Replace the SAN of `smime-self-signed-365d.der` with exactly
    /// `names`.
    ///
    /// No fixture in the workspace carries an `id-on-SmtpUTF8Mailbox`
    /// `otherName`, which is why every branch that depends on one was
    /// untested. Neither lint here verifies a signature, so the SAN is
    /// re-encoded into the `raw_cert` mirror rather than generated: what
    /// a certificate generator will emit is a different question from
    /// what the lint can be shown.
    fn cert_with_san(names: Vec<GeneralName>) -> Certificate {
        use der::Encode as _;
        let san_der = x509_cert::ext::pkix::SubjectAltName(names)
            .to_der()
            .expect("encode SubjectAltName");
        crate::raw_cert::edit_cert(&load_cert("smime-self-signed-365d.der"), |c| {
            let exts = c
                .tbs_certificate
                .extensions
                .as_mut()
                .expect("fixture carries extensions");
            exts.retain(|e| e.extn_id != OID_SUBJECT_ALT_NAME);
            exts.push(x509_cert::ext::Extension {
                extn_id: OID_SUBJECT_ALT_NAME,
                critical: false,
                extn_value: der::asn1::OctetString::new(san_der).expect("wrap SAN in OCTET STRING"),
            });
        })
    }

    /// RFC 8398 §3: an `id-on-SmtpUTF8Mailbox` `otherName` alone satisfies
    /// the S/MIME mailbox requirement — an `rfc822Name` is not additionally
    /// required.
    ///
    /// This is the name form RFC 8398 was written to introduce, and it had
    /// no test: no fixture carried one, so the `otherName` arm of the SAN
    /// scan could be deleted outright, or its OID comparison inverted, and
    /// the suite stayed green. A certificate for an internationalized
    /// mailbox carries this and nothing else, so either mutation refuses
    /// exactly the certificates the RFC exists to admit.
    #[test]
    fn smime_san_lint_accepts_smtputf8_mailbox_alone() {
        let lint = Rfc8550SmimeSanLint;
        let cert = cert_with_san(vec![other_name(ID_ON_SMTP_UTF8_MAILBOX, "π@café.example")]);
        assert_eq!(
            lint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
    }

    /// RFC 8398 §3: an `otherName` of some other type is not a mailbox.
    ///
    /// `id-on-UPN` is a Microsoft principal name, not an email address.
    /// Accepting it would let a smart-card logon certificate pass as an
    /// S/MIME certificate with no mailbox binding at all.
    #[test]
    fn smime_san_lint_warns_on_other_name_of_a_different_type() {
        let lint = Rfc8550SmimeSanLint;
        let cert = cert_with_san(vec![other_name(ID_ON_UPN, "alice@example.com")]);
        match lint.check_cert(&cert, SubjectKind::Leaf, 0) {
            LintResult::Warn(detail) => assert!(
                detail.contains("SmtpUTF8Mailbox"),
                "detail must name the required otherName type; got: {detail}"
            ),
            other => panic!("expected Warn, got: {other:?}"),
        }
    }

    #[test]
    fn smime_san_lint_metadata_matches_rfc_section() {
        let lint = Rfc8550SmimeSanLint;
        assert_eq!(lint.id(), "rfc8550.cert.san.mailbox");
        assert_eq!(lint.citation(), "RFC 8550 §3");
        assert_eq!(
            lint.title(),
            "S/MIME certificate should include SAN rfc822Name or SmtpUTF8Mailbox"
        );
        assert_eq!(lint.severity(), Severity::Warn);
        assert_eq!(lint.scope(), Scope::Certificate);
        assert_eq!(lint.applies_to(), SubjectKind::Leaf);
        assert_eq!(lint.spec_section_id(), Some("rfc8550-3"));
        assert_eq!(
            lint.spec_url(),
            Some("https://www.rfc-editor.org/rfc/rfc8550#section-3")
        );
    }

    // -----------------------------------------------------------------------
    // rfc9598.cert.san.mailbox_local_part and
    // rfc9598.cert.san.mailbox_domain_a_label
    //
    // No fixture in the workspace carries an id-on-SmtpUTF8Mailbox
    // otherName, so every case below is built with `cert_with_san`.
    // Neither lint verifies a signature, so splicing the SAN into the
    // raw_cert mirror tests exactly what the lint reads.
    //
    // Independent oracle for the A-label encodings:
    //   python3 -c 'import idna; print(idna.encode("café.example").decode())'
    //     -> xn--caf-dma.example
    //   python3 -c 'import idna; print(idna.encode("例え.テスト").decode())'
    //     -> xn--r8jz45g.xn--zckzah
    // Verified 2026-11-29.
    // -----------------------------------------------------------------------

    /// The shape RFC 9598 exists to admit: non-ASCII Local-part, domain
    /// in A-label form.
    #[test]
    fn conforming_internationalized_mailbox_passes_both_lints() {
        let cert = cert_with_san(vec![other_name(
            ID_ON_SMTP_UTF8_MAILBOX,
            "ユーザ@xn--caf-dma.example",
        )]);
        assert_eq!(
            Rfc9598SmtpUtf8LocalPartLint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
        assert_eq!(
            Rfc9598SmtpUtf8DomainALabelLint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
    }

    /// An all-ASCII domain needs no encoding decision, so the A-label
    /// lint passes; RFC 9598 §3's Table 1 row 2 is exactly this shape.
    #[test]
    fn ascii_domain_with_non_ascii_local_part_passes_both_lints() {
        let cert = cert_with_san(vec![other_name(
            ID_ON_SMTP_UTF8_MAILBOX,
            "ユーザ@example.com",
        )]);
        assert_eq!(
            Rfc9598SmtpUtf8LocalPartLint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
        assert_eq!(
            Rfc9598SmtpUtf8DomainALabelLint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
    }

    /// RFC 9598 §3: when the Local-part is ASCII, `rfc822Name` MUST be
    /// used instead.
    #[test]
    fn ascii_local_part_in_smtputf8_is_an_error() {
        let cert = cert_with_san(vec![other_name(
            ID_ON_SMTP_UTF8_MAILBOX,
            "alice@xn--caf-dma.example",
        )]);
        match Rfc9598SmtpUtf8LocalPartLint.check_cert(&cert, SubjectKind::Leaf, 0) {
            LintResult::Error(detail) => {
                assert!(
                    detail.contains("all-ASCII Local-part"),
                    "detail must name the defect; got: {detail}"
                );
                assert!(
                    detail.contains("rfc822Name"),
                    "detail must name the form that should have been used; got: {detail}"
                );
            }
            other => panic!("expected Error, got: {other:?}"),
        }
    }

    /// **The reversal.** This address was *required* by RFC 8398 §3 and
    /// is *prohibited* by RFC 9598 §3. The old module normalized it away
    /// silently; this lint reports it and offers the A-label form.
    #[test]
    fn u_label_domain_is_an_error_and_the_detail_offers_the_a_label() {
        let cert = cert_with_san(vec![other_name(
            ID_ON_SMTP_UTF8_MAILBOX,
            "ユーザ@café.example",
        )]);
        match Rfc9598SmtpUtf8DomainALabelLint.check_cert(&cert, SubjectKind::Leaf, 0) {
            LintResult::Error(detail) => {
                assert!(
                    detail.contains("U-label domain"),
                    "detail must name the defect; got: {detail}"
                );
                assert!(
                    detail.contains("xn--caf-dma.example"),
                    "detail must offer the A-label the certificate should carry; \
                     got: {detail}"
                );
                assert!(
                    detail.contains("reversed"),
                    "detail must say the rule reversed, because an issuer who read \
                     RFC 8398 did this deliberately; got: {detail}"
                );
            }
            other => panic!("expected Error, got: {other:?}"),
        }
    }

    /// A second script, to show the A-label suggestion is computed and
    /// not a single hard-coded string.
    #[test]
    fn u_label_domain_error_names_the_right_a_label_for_another_script() {
        let cert = cert_with_san(vec![other_name(
            ID_ON_SMTP_UTF8_MAILBOX,
            "ユーザ@例え.テスト",
        )]);
        match Rfc9598SmtpUtf8DomainALabelLint.check_cert(&cert, SubjectKind::Leaf, 0) {
            LintResult::Error(detail) => assert!(
                detail.contains("xn--r8jz45g.xn--zckzah"),
                "detail must offer this address's own A-label form; got: {detail}"
            ),
            other => panic!("expected Error, got: {other:?}"),
        }
    }

    /// The certificate the retired equivalence lint reported `Error` on:
    /// one ASCII mailbox and one internationalized mailbox, which RFC
    /// 9598 §5 says "will never match" and which is conforming. Neither
    /// replacement lint fires.
    #[test]
    fn both_name_forms_for_different_addresses_is_conforming() {
        let cert = cert_with_san(vec![
            rfc822_name("alice@example.com"),
            other_name(ID_ON_SMTP_UTF8_MAILBOX, "ユーザ@xn--caf-dma.example"),
        ]);
        assert_eq!(
            Rfc9598SmtpUtf8LocalPartLint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass,
            "RFC 9598 §5: an SmtpUTF8Mailbox and an rfc822Name never match, so \
             carrying both is two addresses, not a contradiction"
        );
        assert_eq!(
            Rfc9598SmtpUtf8DomainALabelLint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
        // And the S/MIME identity lint is satisfied by either form.
        assert_eq!(
            Rfc8550SmimeSanLint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
    }

    /// Neither lint has anything to say about a certificate carrying no
    /// `SmtpUTF8Mailbox`, whatever else is in its SAN.
    #[test]
    fn no_smtputf8_mailbox_passes_both_lints() {
        for san in [
            vec![rfc822_name("alice@example.com")],
            vec![other_name(ID_ON_UPN, "alice@example.com")],
            vec![],
        ] {
            let cert = cert_with_san(san);
            assert_eq!(
                Rfc9598SmtpUtf8LocalPartLint.check_cert(&cert, SubjectKind::Leaf, 0),
                LintResult::Pass
            );
            assert_eq!(
                Rfc9598SmtpUtf8DomainALabelLint.check_cert(&cert, SubjectKind::Leaf, 0),
                LintResult::Pass
            );
        }
        // Including a certificate with no SAN extension at all.
        let no_san = load_cert("leaf-p256-365d-no-san.der");
        assert_eq!(
            Rfc9598SmtpUtf8LocalPartLint.check_cert(&no_san, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
        assert_eq!(
            Rfc9598SmtpUtf8DomainALabelLint.check_cert(&no_san, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
    }

    #[test]
    fn malformed_mailboxes_are_errors_in_both_lints() {
        for addr in ["no-at-sign", "ユーザ@", "@xn--caf-dma.example"] {
            let cert = cert_with_san(vec![other_name(ID_ON_SMTP_UTF8_MAILBOX, addr)]);
            let local = Rfc9598SmtpUtf8LocalPartLint.check_cert(&cert, SubjectKind::Leaf, 0);
            let domain = Rfc9598SmtpUtf8DomainALabelLint.check_cert(&cert, SubjectKind::Leaf, 0);
            assert!(
                matches!(local, LintResult::Error(_)) || matches!(domain, LintResult::Error(_)),
                "{addr:?} must be an Error in at least one lint; got {local:?} and {domain:?}"
            );
        }
    }

    /// Every entry is checked, not just the first.
    #[test]
    fn a_second_mailbox_entry_is_also_checked() {
        let cert = cert_with_san(vec![
            other_name(ID_ON_SMTP_UTF8_MAILBOX, "ユーザ@xn--caf-dma.example"),
            other_name(ID_ON_SMTP_UTF8_MAILBOX, "alice@example.com"),
        ]);
        match Rfc9598SmtpUtf8LocalPartLint.check_cert(&cert, SubjectKind::Leaf, 0) {
            LintResult::Error(detail) => assert!(
                detail.contains("alice@example.com"),
                "the second entry's defect must be reported; got: {detail}"
            ),
            other => panic!("expected Error from the second entry, got: {other:?}"),
        }
    }

    /// `SmtpUTF8Mailbox ::= UTF8String`, so another ASN.1 type in the
    /// `otherName` value is a violation of §3's own production.
    #[test]
    fn a_non_utf8string_mailbox_value_is_an_error() {
        let any = der::asn1::Any::new(der::Tag::Ia5String, b"alice@example.com".as_slice())
            .expect("IA5String Any is well-formed");
        let cert = cert_with_san(vec![GeneralName::OtherName(
            x509_cert::ext::pkix::name::OtherName {
                type_id: ID_ON_SMTP_UTF8_MAILBOX,
                value: any,
            },
        )]);
        for result in [
            Rfc9598SmtpUtf8LocalPartLint.check_cert(&cert, SubjectKind::Leaf, 0),
            Rfc9598SmtpUtf8DomainALabelLint.check_cert(&cert, SubjectKind::Leaf, 0),
        ] {
            match result {
                LintResult::Error(detail) => assert!(
                    detail.contains("UTF8String"),
                    "detail must name the expected type; got: {detail}"
                ),
                other => panic!("expected Error, got: {other:?}"),
            }
        }
    }

    #[test]
    fn new_lint_metadata_matches_the_rfc_sections() {
        let local = Rfc9598SmtpUtf8LocalPartLint;
        assert_eq!(local.id(), "rfc9598.cert.san.mailbox_local_part");
        assert_eq!(local.citation(), "RFC 9598 §3");
        assert_eq!(local.severity(), Severity::Error);
        assert_eq!(local.spec_section_id(), Some("rfc9598-3"));
        assert_eq!(
            local.spec_url(),
            Some("https://www.rfc-editor.org/rfc/rfc9598#section-3")
        );

        let domain = Rfc9598SmtpUtf8DomainALabelLint;
        assert_eq!(domain.id(), "rfc9598.cert.san.mailbox_domain_a_label");
        assert_eq!(domain.citation(), "RFC 9598 §3");
        assert_eq!(domain.severity(), Severity::Error);

        // The S/MIME identity lint now cites the document that actually
        // governs it, at the severity that document uses.
        let smime = Rfc8550SmimeSanLint;
        assert_eq!(smime.id(), "rfc8550.cert.san.mailbox");
        assert_eq!(smime.citation(), "RFC 8550 §3");
        assert_eq!(
            smime.severity(),
            Severity::Warn,
            "RFC 8550 §3 makes the email address a SHOULD and puts a MUST on \
             receiving agents to accept a certificate without one"
        );
    }
}

#[cfg(test)]
mod smime_eku_tests {
    //! Independent oracle for EKU content (verified 2026-05-12 via
    //! `openssl x509 -text`):
    //!
    //! | fixture                              | EKU                      |
    //! |--------------------------------------|--------------------------|
    //! | smime-self-signed-365d.der           | E-mail Protection        |
    //! | leaf-p256-365d-wrong-eku.der         | E-mail Protection        |
    //! | leaf-p256-365d-no-eku.der            | (EKU absent)             |
    //! | leaf-p256-365d-san-eku.der           | TLS Web Server Auth      |
    //!
    //! Both `smime-self-signed-365d.der` and `leaf-p256-365d-wrong-eku.der`
    //! carry `E-mail Protection` EKU; the latter exists because in the
    //! TLS-server-auth context an emailProtection EKU is "wrong", but it
    //! is "right" for the S/MIME context. Both are valid positive cases
    //! for this lint.

    use super::*;

    fn load_cert(name: &str) -> Certificate {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../pkix-path/tests/fixtures/policy-checks/")
            .join(name);
        let der =
            std::fs::read(&path).unwrap_or_else(|e| panic!("read fixture {}: {e}", path.display()));
        <Certificate as der::Decode>::from_der(&der)
            .unwrap_or_else(|e| panic!("decode fixture {name}: {e}"))
    }

    #[test]
    fn email_protection_lint_accepts_email_protection_eku() {
        let lint = Rfc8551EkuEmailProtectionLint;
        let cert = load_cert("smime-self-signed-365d.der");
        assert_eq!(
            lint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
    }

    #[test]
    fn email_protection_lint_accepts_wrong_eku_fixture() {
        // leaf-p256-365d-wrong-eku.der has emailProtection EKU — positive
        // for this lint (it's "wrong" relative to TLS server auth, not
        // relative to S/MIME).
        let lint = Rfc8551EkuEmailProtectionLint;
        let cert = load_cert("leaf-p256-365d-wrong-eku.der");
        assert_eq!(
            lint.check_cert(&cert, SubjectKind::Leaf, 0),
            LintResult::Pass
        );
    }

    #[test]
    fn email_protection_lint_rejects_missing_eku() {
        let lint = Rfc8551EkuEmailProtectionLint;
        let cert = load_cert("leaf-p256-365d-no-eku.der");
        match lint.check_cert(&cert, SubjectKind::Leaf, 0) {
            LintResult::Error(detail) => {
                assert!(
                    detail.contains("ExtendedKeyUsage extension absent"),
                    "error detail must mention missing EKU; got: {detail}"
                );
            }
            other => panic!("expected Error, got: {other:?}"),
        }
    }

    #[test]
    fn email_protection_lint_rejects_server_auth_only() {
        let lint = Rfc8551EkuEmailProtectionLint;
        // leaf-p256-365d-san-eku.der has serverAuth EKU only — must reject.
        let cert = load_cert("leaf-p256-365d-san-eku.der");
        match lint.check_cert(&cert, SubjectKind::Leaf, 0) {
            LintResult::Error(detail) => {
                assert!(
                    detail.contains("id-kp-emailProtection"),
                    "error detail must mention id-kp-emailProtection; got: {detail}"
                );
            }
            other => panic!("expected Error, got: {other:?}"),
        }
    }

    #[test]
    fn email_protection_lint_metadata_matches_rfc_section() {
        let lint = Rfc8551EkuEmailProtectionLint;
        assert_eq!(lint.id(), "rfc8551.cert.eku.email_protection");
        assert_eq!(lint.citation(), "RFC 8551 §3.3 (+ RFC 5280 §4.2.1.12)");
        assert_eq!(
            lint.title(),
            "S/MIME certificate must include id-kp-emailProtection EKU"
        );
        assert_eq!(lint.severity(), Severity::Error);
        assert_eq!(lint.scope(), Scope::Certificate);
        assert_eq!(lint.applies_to(), SubjectKind::Leaf);
        assert_eq!(lint.spec_section_id(), Some("rfc8551-3.3"));
        assert_eq!(
            lint.spec_url(),
            Some("https://www.rfc-editor.org/rfc/rfc8551#section-3.3")
        );
    }
}
