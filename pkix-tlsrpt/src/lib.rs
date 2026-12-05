//! TLSRPT — SMTP TLS Reporting, RFC 8460.
//!
//! A recipient domain publishes a reporting endpoint; senders send it daily
//! summaries of TLS negotiation and policy-validation failures. This crate
//! holds the `_smtp._tls` record (§3), the report schema (§4.4), the result
//! types (§4.3) and the report filename (§5.1).
//!
//! No DNS, no HTTP, no SMTP, no clock — the same shape as `pkix-mta-sts`.
//!
//! # Why a sender should bother
//!
//! MTA-STS's `testing` mode exists so a domain can deploy a policy and find
//! out what would break **before** enforcing it. Without senders that report,
//! `testing` tells the domain nothing: it is a policy that never applies.
//!
//! So a sender implementing MTA-STS or DANE without TLSRPT is a free rider on
//! the domains that do report — it takes the protection and contributes
//! nothing to anyone else's rollout. That is the argument for implementing
//! this, and it is not a security argument: a report protects the *recipient's
//! deployment*, not the sender's mail.
//!
//! # What a report says about someone else
//!
//! A report states which of a domain's MX hosts failed TLS, how, and from
//! which sending IP. That is operational detail about a third party, sent to
//! an address that third party nominated in **unsigned** DNS (§3 — the
//! `_smtp._tls` record carries no authentication, exactly like `_mta-sts`).
//!
//! §7 covers the consequences. Two follow directly:
//!
//! - A `rua` address is not trustworthy merely because it came from the
//!   domain it describes. An attacker who can forge the TXT answer redirects
//!   a domain's failure reports to themselves.
//! - A report is a map of which of a domain's hosts have broken TLS, which is
//!   reconnaissance if it reaches the wrong party.
//!
//! This crate therefore carries only what §4.4 defines and nothing more
//! helpful. In particular [`FailureDetail::failure_reason_code`] is the only
//! free-text field, it is optional, and its documentation says what not to
//! put in it.
//!
//! # Scope
//!
//! Report **delivery** is not here, and that is deliberate rather than
//! unfinished — see the crate README. In short: `mailto` delivery MUST carry
//! a DKIM signature by the reporting domain (§3), which means a mail library
//! and a signing key inside a PKI library, and §5.3 requires a sender to
//! ignore its own MTA-STS and DANE failures when delivering a report, which
//! is MTA policy rather than PKI. `https` delivery is a POST a caller with an
//! HTTP client writes in a line.
//!
//! Compression (§5.2, a SHOULD) is likewise the caller's: it needs a gzip
//! dependency this crate does not otherwise want, and
//! [`ReportFilename::extension`] already distinguishes the two cases.

// Documentation links to `pkix_mta_sts_http::Error`, which sits
// behind `mta-sts-http`. Without it the item does not exist, so the
// link cannot resolve and `cargo doc` on a consumer's own feature
// selection reports an error.
//
// Allowing the lint only where it cannot tell a gated item from a
// mistake loses no signal: a mistyped link is broken with every feature
// enabled too, and the all-features doc build is what the quality gate
// runs under RUSTDOCFLAGS=-D warnings. Demoting the links to code spans
// instead would cost every docs.rs reader a working link, to spare a
// configuration nobody publishes documentation from.
#![cfg_attr(not(feature = "mta-sts-http"), allow(rustdoc::broken_intra_doc_links))]
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs, rust_2018_idioms)]
#![cfg_attr(docsrs, feature(doc_cfg))]

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

pub mod classify;
mod record;
mod report;
mod result_type;

pub use record::{Error, ReportingEndpoint, TlsRptRecord};
pub use report::{
    DateRange, FailureDetail, PolicyBlock, PolicyDescriptor, PolicyType, Report, ReportFilename,
    Summary, sts_policy_string,
};
pub use result_type::ResultType;

/// The DNS label pair prefixed to a policy domain to find the record (§3).
///
/// For `example.com`, query `_smtp._tls.example.com`.
pub const TXT_PREFIX: &str = "_smtp._tls";

/// The DNS name to query for a domain's reporting policy (§3).
///
/// A trailing dot on an absolute name is not carried through, so the result
/// is always relative-form.
#[must_use]
pub fn txt_name(policy_domain: &str) -> String {
    format!("{TXT_PREFIX}.{}", policy_domain.trim_end_matches('.'))
}

/// The MIME type for a gzipped report attached to a mail message (§5.3).
pub const GZIP_MEDIA_TYPE: &str = "application/tlsrpt+gzip";

/// The MIME type for an uncompressed JSON report (§5.4).
pub const JSON_MEDIA_TYPE: &str = "application/tlsrpt+json";

/// Format `unix_secs` as the RFC 3339 UTC timestamp §4.4 requires.
///
/// "formatted according to Internet Date/Time Format, Section 5.6 of
/// RFC 3339. The report should be for a full UTC day, 00:00-24:00."
///
/// Total, and never panics: a timestamp past the end of RFC 3339's
/// four-digit year saturates at `9999-12-31T23:59:59Z` rather than
/// failing, because §4.4 gives this function no way to report a failure
/// and a report is not worth losing over an absurd clock.
///
/// The calendar arithmetic used to be written out here, to avoid a
/// `strftime` dependency that would have been the largest thing in the
/// crate. Five other crates in this workspace reached that same
/// conclusion independently and one of them had a leap-year bug the
/// others never heard about, so the arithmetic now comes from `time`.
/// PKIX-q74z.24 has the survey.
#[must_use]
pub fn rfc3339_utc(unix_secs: u64) -> String {
    // RFC 3339's `date-fullyear = 4DIGIT`, so 9999-12-31T23:59:59Z is
    // the last instant the grammar can express, and it is also `time`'s
    // ceiling without the `large-dates` feature. Saturating there keeps
    // this total over `u64` and keeps the output conformant.
    let clamped = i64::try_from(unix_secs)
        .unwrap_or(MAX_RFC3339_UNIX)
        .min(MAX_RFC3339_UNIX);

    // The calendar comes from `time`; the formatting is written out
    // here, and that split is forced rather than chosen. `time`'s
    // `formatting` feature enables `time/std`
    // (`formatting = ["std", ...]` in its manifest), and this crate is
    // `#![no_std]` and built for thumbv7em-none-eabi by CI. So
    // `OffsetDateTime::format` is unavailable at any price, while
    // `from_unix_timestamp` and the field accessors need only `alloc`.
    //
    // Which is the half worth having: the leap-year arithmetic is what
    // six hand-rolled copies in this workspace kept getting differently,
    // and `{y:04}-{mo:02}-...` is not.
    //
    // `clamped` is in `0..=MAX_RFC3339_UNIX`, so the fallback is
    // unreachable; `the_ceiling_formats_to_the_literal_the_fallback_uses`
    // is what keeps the two spellings of the ceiling in agreement.
    match time::OffsetDateTime::from_unix_timestamp(clamped) {
        Ok(t) => format!(
            "{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z",
            y = t.year(),
            mo = u8::from(t.month()),
            d = t.day(),
            h = t.hour(),
            mi = t.minute(),
            s = t.second(),
        ),
        Err(_) => String::from("9999-12-31T23:59:59Z"),
    }
}

/// The last instant RFC 3339 can express, as Unix seconds.
const MAX_RFC3339_UNIX: i64 = 253_402_300_799;

/// Join a TXT record's character-strings without inserting anything (§3).
///
/// "If the resulting TXT record contains multiple strings... then the record
/// MUST be treated as if those strings are concatenated without adding
/// spaces."
///
/// A DNS TXT record is length-prefixed character-strings of at most 255 bytes
/// each, so a record with several `rua` URIs arrives split. Joining with a
/// space — the intuitive thing — would corrupt whichever URI straddles the
/// boundary, and the reports would go nowhere.
///
/// The same rule as RFC 8461 §3.1, implemented separately rather than shared
/// with `pkix-mta-sts`: TLSRPT reports on DANE as well as MTA-STS, so
/// depending on the MTA-STS crate to read a TXT record would make every DANE
/// reporter pull in MTA-STS. Four lines of byte copying is the cheaper of the
/// two costs, and a divergence here is a correctness bug rather than a
/// security one — a report misrouted, not a connection downgraded.
#[must_use]
pub fn join_txt_strings(strings: &[&[u8]]) -> Option<String> {
    let mut joined = Vec::with_capacity(strings.iter().map(|s| s.len()).sum());
    for s in strings {
        joined.extend_from_slice(s);
    }
    core::str::from_utf8(&joined).ok().map(ToString::to_string)
}

#[cfg(test)]
mod rfc3339_utc_tests {
    use super::{MAX_RFC3339_UNIX, rfc3339_utc};

    /// `MAX_RFC3339_UNIX` and the unreachable fallback literal in
    /// `rfc3339_utc` are two spellings of one instant. This is what makes
    /// them agree.
    #[test]
    fn the_ceiling_formats_to_the_literal_the_fallback_uses() {
        let ceiling = u64::try_from(MAX_RFC3339_UNIX).expect("positive");
        assert_eq!(rfc3339_utc(ceiling), "9999-12-31T23:59:59Z");
    }

    /// Total over `u64`, saturating at the grammar's ceiling. The
    /// arithmetic this replaced emitted `584554051223-11-09T07:00:15Z`
    /// for `u64::MAX`, which is exact and is not RFC 3339: the ABNF
    /// fixes `date-fullyear` at four digits.
    #[test]
    fn an_absurd_clock_saturates_at_the_grammars_ceiling() {
        for secs in [u64::MAX, u64::MAX / 2, i64::MAX as u64, 253_402_300_800] {
            assert_eq!(rfc3339_utc(secs), "9999-12-31T23:59:59Z", "{secs}");
        }
    }

    #[test]
    fn ordinary_instants_render_as_rfc3339_requires() {
        assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_utc(1_709_578_800), "2024-03-04T19:00:00Z");
        // A leap day, and the last second of a year.
        assert_eq!(rfc3339_utc(1_709_164_800), "2024-02-29T00:00:00Z");
        assert_eq!(rfc3339_utc(1_735_689_599), "2024-12-31T23:59:59Z");
    }
}
