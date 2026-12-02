//! The OIDs `pkix_identity::oid` publishes, pinned to their dotted
//! strings.
//!
//! # Why a test rather than trust in the source
//!
//! A mistyped OID compiles, type-checks, and silently matches nothing:
//! `ObjectIdentifier::new_unwrap` accepts any well-formed arc, and the
//! matcher comparing against a wrong value simply never fires. That is
//! the failure mode PKIX-68mt.30 raised as the reason to publish these
//! at all, so each value is asserted against the string the defining
//! document gives.
//!
//! The assertions are against the dotted form on purpose. Comparing
//! `oid::SUBJECT_ALT_NAME` against another constant written the same way
//! in the same crate would prove only that the file is self-consistent.

use pkix_identity::oid;

/// RFC 5280 §4.2.1.6:
///
/// > id-ce-subjectAltName OBJECT IDENTIFIER ::=  { id-ce 17 }
///
/// with `id-ce OBJECT IDENTIFIER ::= { joint-iso-ccitt(2) ds(5) 29 }`
/// from §4.2, giving 2.5.29.17.
#[test]
fn subject_alt_name_is_2_5_29_17() {
    assert_eq!(oid::SUBJECT_ALT_NAME.to_string(), "2.5.29.17");
}

/// RFC 8398 §3:
///
/// > id-on-SmtpUTF8Mailbox OBJECT IDENTIFIER ::= { id-on 9 }
///
/// with `id-on OBJECT IDENTIFIER ::= { id-pkix 8 }` and
/// `id-pkix OBJECT IDENTIFIER ::= { 1 3 6 1 5 5 7 }`, giving
/// 1.3.6.1.5.5.7.8.9.
#[test]
fn smtp_utf8_mailbox_is_1_3_6_1_5_5_7_8_9() {
    assert_eq!(oid::SMTP_UTF8_MAILBOX.to_string(), "1.3.6.1.5.5.7.8.9");
}

/// RFC 4519 §2.3 gives `commonName` the OID 2.5.4.3 (X.520
/// `id-at-commonName`, `{ id-at 3 }` under
/// `id-at OBJECT IDENTIFIER ::= { joint-iso-ccitt(2) ds(5) 4 }`).
#[test]
fn common_name_is_2_5_4_3() {
    assert_eq!(oid::COMMON_NAME.to_string(), "2.5.4.3");
}

/// The three are distinct. A copy-paste that left two of them equal
/// would pass every assertion above that it did not itself break, and
/// would make one matcher consult the wrong extension.
#[test]
fn the_three_oids_are_distinct() {
    assert_ne!(oid::SUBJECT_ALT_NAME, oid::SMTP_UTF8_MAILBOX);
    assert_ne!(oid::SUBJECT_ALT_NAME, oid::COMMON_NAME);
    assert_ne!(oid::SMTP_UTF8_MAILBOX, oid::COMMON_NAME);
}
