//! `CertIdentities`: decode a SAN once, and report what matched.
//!
//! The `verify_*` functions answer "does this certificate claim this
//! identity" and discard everything else they learned. Two costs follow.
//!
//! A verifier checking one certificate against N candidate identities
//! decoded the extension N times, and a truststore adapter asking what
//! identities an anchored certificate claims had no way to enumerate
//! them without asking one question at a time. AGENTS.md non-negotiable
//! #6 names batch validation and prevalidation as supported use cases.
//!
//! And a caller that wanted to record *which* entry bound the identity
//! -- "vended for example.com via the `*.example.com` wildcard" -- had
//! to walk the SAN again after a successful match, paying a second parse
//! to learn what the first already knew.
//!
//! `verify_dns_name` and `verify_mailbox` now delegate here, so there is
//! one matching implementation rather than two that can drift. The tests
//! in `verify_dns_name.rs` and `verify_mailbox.rs` are unchanged and
//! still pass, which is what establishes the delegation is faithful.
//!
//! Oracle: the fixture contents, read with `openssl x509 -text` and
//! recorded in `tests/fixtures/README.md`.

use der::Decode as _;
use pkix_identity::{
    CertIdentities, IdentityError, MailboxName, SanMatch, ServerName, verify_dns_name,
    verify_mailbox,
};
use x509_cert::Certificate;

fn load(name: &str) -> Certificate {
    let path = format!("tests/fixtures/{name}");
    let der = std::fs::read(&path).unwrap_or_else(|e| panic!("fixture not found: {path}: {e}"));
    Certificate::from_der(&der).unwrap_or_else(|e| panic!("invalid DER in {path}: {e}"))
}

/// `san-multi-dns.der` carries `www.example.com`, `api.example.com` and
/// `*.cdn.example.com`, in that order. Enumeration is what a truststore
/// adapter needs and what no previous API offered.
#[test]
fn dns_names_enumerates_every_entry_in_certificate_order() {
    let ids = CertIdentities::from_cert(&load("san-multi-dns.der")).expect("a SAN");
    let names: Vec<&str> = ids.dns_names().collect();
    assert_eq!(
        names,
        ["www.example.com", "api.example.com", "*.cdn.example.com"],
        "wildcards are yielded verbatim, and order is the certificate's"
    );
}

/// An exact match reports the entry that matched, not merely that one
/// did.
#[test]
fn an_exact_match_names_the_entry() {
    let ids = CertIdentities::from_cert(&load("san-multi-dns.der")).expect("a SAN");
    let target = ServerName::dns_name("api.example.com").expect("a valid name");
    assert_eq!(
        ids.match_dns_name(&target).expect("matches"),
        SanMatch::DnsExact("api.example.com")
    );
}

/// A wildcard match reports the PATTERN rather than the name it matched.
///
/// That is the deliberate choice: an operator judging whether a binding
/// is as narrow as they meant needs to see `*.cdn.example.com`, not
/// `assets.cdn.example.com`, which they already knew because they asked
/// about it.
#[test]
fn a_wildcard_match_reports_the_pattern_the_certificate_spells() {
    let ids = CertIdentities::from_cert(&load("san-multi-dns.der")).expect("a SAN");
    let target = ServerName::dns_name("assets.cdn.example.com").expect("a valid name");
    assert_eq!(
        ids.match_dns_name(&target).expect("matches the wildcard"),
        SanMatch::DnsWildcard("*.cdn.example.com")
    );
}

/// The two DNS variants are distinguishable, which is the point: a
/// caller can treat a wildcard binding differently from an exact one
/// without re-parsing anything.
#[test]
fn exact_and_wildcard_matches_are_distinguishable() {
    let ids = CertIdentities::from_cert(&load("san-multi-dns.der")).expect("a SAN");
    let exact = ids
        .match_dns_name(&ServerName::dns_name("www.example.com").expect("name"))
        .expect("matches");
    let wild = ids
        .match_dns_name(&ServerName::dns_name("x.cdn.example.com").expect("name"))
        .expect("matches");
    assert!(matches!(exact, SanMatch::DnsExact(_)));
    assert!(matches!(wild, SanMatch::DnsWildcard(_)));
    assert_ne!(exact, wild);
}

/// An IP match reports the raw octets the certificate holds.
#[test]
fn an_ip_match_reports_the_certificate_octets() {
    let ids = CertIdentities::from_cert(&load("san-mixed.der")).expect("a SAN");
    let target = ServerName::ip_address("203.0.113.10").expect("a valid literal");
    assert_eq!(
        ids.match_dns_name(&target).expect("matches"),
        SanMatch::IpAddress(&[203, 0, 113, 10])
    );
    assert_eq!(
        ids.ip_addresses().collect::<Vec<_>>(),
        [&[203u8, 0, 113, 10][..]]
    );
}

/// A mailbox match distinguishes an `rfc822Name` from an
/// `SmtpUTF8Mailbox`, which RFC 9598 §5 makes a real distinction: the
/// two never match each other, so which one bound the identity is
/// information a compliance record wants.
#[test]
fn a_mailbox_match_names_which_form_bound_the_identity() {
    let ids = CertIdentities::from_cert(&load("san-rfc822.der")).expect("a SAN");
    let mailbox = MailboxName::parse("alice@example.com").expect("a valid mailbox");
    assert!(matches!(
        ids.match_mailbox(&mailbox).expect("matches"),
        SanMatch::Rfc822Name("alice@example.com")
    ));
}

/// No match is `NoMatchingSan`, the same error the `verify_*` functions
/// report -- the new surface does not invent an error vocabulary.
#[test]
fn no_match_reports_no_matching_san() {
    let ids = CertIdentities::from_cert(&load("san-exact-dns.der")).expect("a SAN");
    let target = ServerName::dns_name("not-in-the-cert.example").expect("a valid name");
    assert_eq!(
        ids.match_dns_name(&target).expect_err("must not match"),
        IdentityError::NoMatchingSan
    );
}

/// The three structural errors are raised once at construction rather
/// than once per question, which is the whole saving for a caller
/// asking about many identities.
#[test]
fn structural_errors_are_raised_at_construction() {
    assert_eq!(
        CertIdentities::from_cert(&load("san-missing.der")).expect_err("no SAN"),
        IdentityError::MissingSan
    );
    assert_eq!(
        CertIdentities::from_cert(&load("san-duplicate-ext.der")).expect_err("two SANs"),
        IdentityError::DuplicateSan
    );
}

/// The delegation is faithful: for every fixture and target to hand,
/// `verify_dns_name` succeeds exactly when `match_dns_name` does.
///
/// This is the test that makes the refactor safe to believe. The two
/// paths share an implementation now, so it would be circular — except
/// that it also covers the error mapping, where the wrapper discards a
/// `SanMatch` and must not change which error surfaces.
#[test]
fn verify_dns_name_agrees_with_match_dns_name() {
    for fixture in [
        "san-multi-dns.der",
        "san-exact-dns.der",
        "san-wildcard-dns.der",
        "san-mixed.der",
        "san-missing.der",
        "san-duplicate-ext.der",
    ] {
        let cert = load(fixture);
        for target in [
            "www.example.com",
            "assets.cdn.example.com",
            "host.example.com",
            "nope.example",
        ] {
            let name = ServerName::dns_name(target).expect("a valid name");
            let wrapper = verify_dns_name(&cert, &name);
            let direct =
                CertIdentities::from_cert(&cert).and_then(|i| i.match_dns_name(&name).map(|_| ()));
            assert_eq!(
                wrapper, direct,
                "{fixture} / {target}: the wrapper and the method must agree, \
                 including on which error"
            );
        }
    }
}

/// And the same for mailboxes.
#[test]
fn verify_mailbox_agrees_with_match_mailbox() {
    for fixture in ["san-rfc822.der", "san-mailbox-mixed.der", "san-missing.der"] {
        let cert = load(fixture);
        for target in ["alice@example.com", "bob@example.com"] {
            let mailbox = MailboxName::parse(target).expect("a valid mailbox");
            let wrapper = verify_mailbox(&cert, &mailbox);
            let direct = CertIdentities::from_cert(&cert)
                .and_then(|i| i.match_mailbox(&mailbox).map(|_| ()));
            assert_eq!(wrapper, direct, "{fixture} / {target}");
        }
    }
}
