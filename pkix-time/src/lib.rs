//! RFC 3339 timestamps and proleptic Gregorian date arithmetic, with no
//! dependencies and no allocator.
//!
//! # Why this crate exists
//!
//! Six places in this workspace had grown their own copy of Howard
//! Hinnant's calendar algorithms — three parsers and three formatters —
//! each hand-rolled for the same reason: a date library is the largest
//! thing you can add to a crate that needs one format and owes nothing
//! to leap seconds or time zones. The reason was good every time. The
//! result was not, because a fix to one copy reached none of the others.
//!
//! That was not hypothetical. `pkix-ct`'s parser had been taught that
//! `2024-02-31` is not a date — the day count is arithmetic and never
//! consults a calendar, so a loose `day <= 31` check turns February 31st
//! into March 2nd and returns it as an ordinary timestamp. The copy in
//! `pkix-difftest` still had the loose check, and nothing connected the
//! two. PKIX-wnnn.12 has the inventory.
//!
//! So this crate is the one implementation, and it is the strict one.
//!
//! # What is deliberately not here
//!
//! Time zones, leap seconds, local time, durations, and any notion of
//! "now". Every caller in this workspace wants UTC seconds or
//! milliseconds since the Unix epoch, because that is what a
//! certificate's validity window, a CT log's usable window and an
//! OSCAL report timestamp are all compared in.
//!
//! A leap second parses: RFC 3339 §5.6 permits `60` in the seconds
//! field, and it rolls into the following minute. That is what treating
//! UTC as 86 400 seconds a day costs, it is what every copy this crate
//! replaces already did, and it is the only sane choice for a type whose
//! output is compared against a `u64` clock.
//!
//! # Range
//!
//! The parsers refuse anything before 1970-01-01T00:00:00Z, because
//! their output is unsigned. [`civil_from_unix`] accepts every `u64` and
//! never panics: the arithmetic is `i64` throughout and
//! `u64::MAX / 86_400` is about 2.1e14, which leaves `i64` four orders
//! of magnitude of headroom. A year past 9999 simply formats as more
//! than four digits.

#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(docsrs, feature(doc_cfg))]

#[cfg(feature = "alloc")]
extern crate alloc;

/// Why a timestamp or civil date was refused.
///
/// `Copy` and comparable, so a caller can match on it, cache it, or
/// carry it in its own error enum (AGENTS.md non-negotiable #6).
///
/// The variants distinguish what a caller can act on: a malformed string
/// is a bug in the producer, an out-of-range field is a bug in the
/// producer's clock or calendar, and `BeforeEpoch` is a value this
/// crate's unsigned return type cannot represent even though it is a
/// perfectly good date.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TimeError {
    /// The string is not RFC 3339 `date-time` shaped: wrong length, a
    /// separator in the wrong place, a non-digit where a digit belongs,
    /// or a missing or malformed time-zone designator.
    Malformed,
    /// Every field is digits in the right place, but one of them is not
    /// a time or a date: month 13, hour 24, or February 30th.
    ///
    /// Separate from [`Malformed`](Self::Malformed) because it is the
    /// failure that used to pass. `2024-03-04T99:99:99Z` parsed as a
    /// timestamp about four days after the date it encoded.
    FieldOutOfRange,
    /// A well-formed instant before 1970-01-01T00:00:00Z, which the
    /// unsigned return type cannot carry.
    BeforeEpoch,
}

impl core::fmt::Display for TimeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "not an RFC 3339 date-time",
            Self::FieldOutOfRange => "RFC 3339 date-time field out of range",
            Self::BeforeEpoch => "RFC 3339 date-time precedes the Unix epoch",
        })
    }
}

impl core::error::Error for TimeError {}

/// A civil date and time in UTC, as [`civil_from_unix`] decomposes it.
///
/// `year` is `i64` and unbounded in both directions: the type exists to
/// be formatted, and clamping it would hide the input rather than
/// describe it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CivilDateTime {
    /// Proleptic Gregorian year. May exceed four digits.
    pub year: i64,
    /// Month, 1..=12.
    pub month: u32,
    /// Day of month, 1..=31.
    pub day: u32,
    /// Hour, 0..=23.
    pub hour: u32,
    /// Minute, 0..=59.
    pub minute: u32,
    /// Second, 0..=59. Never 60: a leap second was folded into the
    /// following minute when the instant was parsed.
    pub second: u32,
}

/// Days from the Unix epoch to `year-month-day`, negative before it.
///
/// Howard Hinnant's `days_from_civil`, from
/// <https://howardhinnant.github.io/date_algorithms.html#days_from_civil>
/// (CC0). Exact for the proleptic Gregorian calendar.
///
/// # Errors
///
/// [`TimeError::FieldOutOfRange`] if `month` is not 1..=12, or `day` is
/// not a day that month has. **The month-length check is the point.**
/// The algorithm computes a day count arithmetically and never consults
/// a calendar, so without it `days_from_civil(2024, 2, 31)` returns the
/// count for March 2nd — a plausible number for an impossible date.
///
/// # Examples
///
/// ```
/// use pkix_time::{TimeError, days_from_civil};
///
/// assert_eq!(days_from_civil(1970, 1, 1), Ok(0));
/// assert_eq!(days_from_civil(2000, 1, 1), Ok(10_957));
/// // 2024 is a leap year, 2100 is not.
/// assert!(days_from_civil(2024, 2, 29).is_ok());
/// assert_eq!(days_from_civil(2100, 2, 29), Err(TimeError::FieldOutOfRange));
/// // The date that used to become March 2nd.
/// assert_eq!(days_from_civil(2024, 2, 31), Err(TimeError::FieldOutOfRange));
/// ```
pub fn days_from_civil(year: i32, month: u32, day: u32) -> Result<i64, TimeError> {
    if !(1..=12).contains(&month) {
        return Err(TimeError::FieldOutOfRange);
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        // Unreachable: month is 1..=12 by the check above.
        _ => return Err(TimeError::FieldOutOfRange),
    };
    if !(1..=days_in_month).contains(&day) {
        return Err(TimeError::FieldOutOfRange);
    }

    let y = i64::from(if month <= 2 { year - 1 } else { year });
    // The `y - 399` branch handles year 0 and earlier. It is reachable
    // here — `days_from_civil` is public and takes any `i32` year — even
    // though the parsers in this crate refuse a pre-epoch result. Kept in
    // Hinnant's published form rather than trimmed to what the parsers
    // need.
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let doy = i64::from((153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1);
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    Ok(era * 146_097 + doe - 719_468)
}

/// Decompose Unix seconds into a UTC civil date and time.
///
/// Hinnant's `civil_from_days`, the inverse of [`days_from_civil`]. The
/// era is shifted to begin in March so the leap day lands at the end of
/// a year and month lengths become a formula.
///
/// Total, and never panics: see the crate docs on range.
///
/// # Examples
///
/// ```
/// use pkix_time::civil_from_unix;
///
/// let t = civil_from_unix(1_709_578_800);
/// assert_eq!((t.year, t.month, t.day), (2024, 3, 4));
/// assert_eq!((t.hour, t.minute, t.second), (19, 0, 0));
///
/// let epoch = civil_from_unix(0);
/// assert_eq!((epoch.year, epoch.month, epoch.day), (1970, 1, 1));
/// ```
#[must_use]
pub fn civil_from_unix(unix_secs: u64) -> CivilDateTime {
    // Divide in u64 first: the quotient is at most u64::MAX / 86_400,
    // about 2.1e14, so the i64 cast and everything after it stay in
    // range for the whole u64 domain. No saturating cast needed, which
    // is why this cannot panic rather than merely not panicking in
    // practice.
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = (unix_secs % 86_400) as u32;

    // Shift to an era beginning 0000-03-01.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11], March = 0
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32; // [1, 12]

    CivilDateTime {
        year: if month <= 2 { y + 1 } else { y },
        month,
        day,
        hour: secs_of_day / 3600,
        minute: (secs_of_day % 3600) / 60,
        second: secs_of_day % 60,
    }
}

/// Parse an RFC 3339 `date-time` that ends in a literal `Z`, to
/// milliseconds since the Unix epoch.
///
/// Accepts `YYYY-MM-DDTHH:MM:SSZ` and `YYYY-MM-DDTHH:MM:SS.fffZ` with
/// one to six fractional digits, of which the first three are kept.
///
/// # Why this refuses a numeric offset
///
/// [`parse_rfc3339_secs`] accepts `±HH:MM`; this function does not, and
/// the difference is a requirement rather than an oversight. Its caller
/// is `pkix-ct`, reading a signed Google log list whose schema mandates
/// `Z`. A parser for a document that is both signed and
/// schema-constrained should refuse what the schema forbids, because
/// anything else arriving there means something upstream is wrong and
/// the useful response is to say so.
///
/// # Errors
///
/// [`TimeError::Malformed`] for a wrong shape, including a numeric
/// offset. [`TimeError::FieldOutOfRange`] for digits in the right places
/// that are not a date or a time. [`TimeError::BeforeEpoch`] for a
/// pre-1970 instant.
///
/// # Examples
///
/// ```
/// use pkix_time::{TimeError, parse_rfc3339_utc_ms};
///
/// assert_eq!(parse_rfc3339_utc_ms("1970-01-01T00:00:00Z"), Ok(0));
/// assert_eq!(parse_rfc3339_utc_ms("2024-03-04T19:00:00.500Z"), Ok(1_709_578_800_500));
///
/// // Right digits, wrong separators: this used to parse.
/// assert_eq!(parse_rfc3339_utc_ms("2024:03:04T19:00:00Z"), Err(TimeError::Malformed));
/// // An offset is valid RFC 3339 and still refused here.
/// assert_eq!(parse_rfc3339_utc_ms("2024-03-04T19:00:00+00:00"), Err(TimeError::Malformed));
/// ```
pub fn parse_rfc3339_utc_ms(s: &str) -> Result<u64, TimeError> {
    let bytes = s.as_bytes();
    if bytes.len() < 20 || !s.ends_with('Z') {
        return Err(TimeError::Malformed);
    }
    let fields = parse_date_time_fields(bytes)?;

    // Fractional seconds, between offset 19 and the trailing `Z`.
    let frac_ms: u64 = if bytes[19] == b'.' {
        let frac = &s[20..s.len() - 1];
        if frac.is_empty() || frac.len() > 6 || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return Err(TimeError::Malformed);
        }
        // Keep three digits, zero-padding a shorter fraction: ".5" is
        // 500 ms, not 5.
        let mut ms = 0u64;
        for i in 0..3 {
            let digit = frac.as_bytes().get(i).map_or(0, |b| u64::from(b - b'0'));
            ms = ms * 10 + digit;
        }
        ms
    } else if bytes[19] == b'Z' && bytes.len() == 20 {
        0
    } else {
        return Err(TimeError::Malformed);
    };

    Ok(fields.to_unix_secs(0)? * 1000 + frac_ms)
}

/// Parse an RFC 3339 `date-time` to whole seconds since the Unix epoch,
/// accepting either `Z` or a `±HH:MM` offset.
///
/// Fractional seconds are accepted and truncated, not rounded: the
/// result is the second the instant falls in.
///
/// # Errors
///
/// As [`parse_rfc3339_utc_ms`], except that a numeric offset is
/// accepted. An offset whose hour exceeds 23 or minute exceeds 59 is
/// [`TimeError::FieldOutOfRange`].
///
/// # Examples
///
/// ```
/// use pkix_time::parse_rfc3339_secs;
///
/// assert_eq!(parse_rfc3339_secs("2026-01-19T17:25:55+00:00"), Ok(1_768_843_555));
/// // The same instant, three ways of writing it.
/// assert_eq!(
///     parse_rfc3339_secs("2024-03-04T19:00:00Z"),
///     parse_rfc3339_secs("2024-03-04T20:00:00+01:00"),
/// );
/// assert_eq!(
///     parse_rfc3339_secs("2024-03-04T19:00:00Z"),
///     parse_rfc3339_secs("2024-03-04T18:00:00-01:00"),
/// );
/// ```
pub fn parse_rfc3339_secs(s: &str) -> Result<u64, TimeError> {
    let bytes = s.as_bytes();
    if bytes.len() < 20 {
        return Err(TimeError::Malformed);
    }
    let fields = parse_date_time_fields(bytes)?;

    // Skip fractional seconds; whole seconds is the contract.
    let mut cursor = 19;
    if bytes[cursor] == b'.' {
        cursor += 1;
        let start = cursor;
        while cursor < bytes.len() && bytes[cursor].is_ascii_digit() {
            cursor += 1;
        }
        let digits = cursor - start;
        if digits == 0 || digits > 6 {
            return Err(TimeError::Malformed);
        }
    }

    let offset_secs: i64 = match bytes.get(cursor) {
        Some(b'Z') if cursor + 1 == bytes.len() => 0,
        Some(sign @ (b'+' | b'-')) => {
            if cursor + 6 != bytes.len() || bytes[cursor + 3] != b':' {
                return Err(TimeError::Malformed);
            }
            let hours = i64::from(two_digits(&bytes[cursor + 1..cursor + 3])?);
            let minutes = i64::from(two_digits(&bytes[cursor + 4..cursor + 6])?);
            if hours > 23 || minutes > 59 {
                return Err(TimeError::FieldOutOfRange);
            }
            let magnitude = hours * 3600 + minutes * 60;
            if *sign == b'+' { magnitude } else { -magnitude }
        }
        _ => return Err(TimeError::Malformed),
    };

    fields.to_unix_secs(offset_secs)
}

/// Format Unix seconds as the RFC 3339 §5.6 UTC `date-time` that every
/// caller in this workspace wants: `YYYY-MM-DDTHH:MM:SSZ`, no
/// fractional part, literal `Z`.
///
/// Total, and never panics. A year past 9999 is emitted with as many
/// digits as it has, which is still ASCII and still well-formed; the
/// alternative is to clamp, which hides the input instead of describing
/// it.
///
/// # Examples
///
/// ```
/// use pkix_time::format_rfc3339_utc;
///
/// assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
/// assert_eq!(format_rfc3339_utc(1_709_578_800), "2024-03-04T19:00:00Z");
/// ```
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
#[must_use]
pub fn format_rfc3339_utc(unix_secs: u64) -> alloc::string::String {
    use alloc::format;

    let t = civil_from_unix(unix_secs);
    format!(
        "{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z",
        y = t.year,
        mo = t.month,
        d = t.day,
        h = t.hour,
        mi = t.minute,
        s = t.second,
    )
}

// --- Shared parsing ---------------------------------------------------------

/// The fixed-width head of an RFC 3339 `date-time`, validated.
///
/// Both parsers read the same 19 bytes the same way and differ only in
/// what may follow them. Sharing this is the whole reason the two live
/// in one crate: the field checks below are what the copies this crate
/// replaces kept getting differently.
struct DateTimeFields {
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
}

impl DateTimeFields {
    fn to_unix_secs(&self, offset_secs: i64) -> Result<u64, TimeError> {
        let days = days_from_civil(self.year, self.month, self.day)?;
        let local = days * 86_400
            + i64::from(self.hour) * 3600
            + i64::from(self.minute) * 60
            + i64::from(self.second);
        let utc = local - offset_secs;
        u64::try_from(utc).map_err(|_| TimeError::BeforeEpoch)
    }
}

/// Validate and read `YYYY-MM-DDTHH:MM:SS` from the first 19 bytes.
///
/// `bytes` must be at least 20 long; both callers check that first,
/// because what byte 19 may be is the thing they disagree about.
fn parse_date_time_fields(bytes: &[u8]) -> Result<DateTimeFields, TimeError> {
    // The separators, each in its own position, not just the digits.
    // Without this, "2024:03:04T19:00:00Z" parsed happily: every digit
    // pair sits where it should, so nothing downstream notices that the
    // date separators are wrong.
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(TimeError::Malformed);
    }

    let fields = DateTimeFields {
        year: i32::try_from(four_digits(&bytes[0..4])?).map_err(|_| TimeError::Malformed)?,
        month: two_digits(&bytes[5..7])?,
        day: two_digits(&bytes[8..10])?,
        hour: two_digits(&bytes[11..13])?,
        minute: two_digits(&bytes[14..16])?,
        second: two_digits(&bytes[17..19])?,
    };

    // Digits are not times. "2024-03-04T99:99:99Z" used to parse: the
    // bogus fields added 99*3600 + 99*60 + 99 seconds, about four days,
    // and came back as an ordinary timestamp four days after the date it
    // encoded. Silently wrong is worse than refused here, because the
    // value decides whether an SCT falls inside a log's usable window.
    //
    // `second == 60` is allowed: RFC 3339 §5.6 permits it for a leap
    // second, and it rolls into the following minute. The month and day
    // are checked by `days_from_civil`, which is the only place that
    // knows how long a month is.
    if fields.hour > 23 || fields.minute > 59 || fields.second > 60 {
        return Err(TimeError::FieldOutOfRange);
    }

    Ok(fields)
}

fn two_digits(bytes: &[u8]) -> Result<u32, TimeError> {
    debug_assert_eq!(bytes.len(), 2);
    ascii_digits(bytes)
}

fn four_digits(bytes: &[u8]) -> Result<u32, TimeError> {
    debug_assert_eq!(bytes.len(), 4);
    ascii_digits(bytes)
}

fn ascii_digits(bytes: &[u8]) -> Result<u32, TimeError> {
    let mut out: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(TimeError::Malformed);
        }
        // Cannot overflow for the four-digit maximum this is called
        // with, but checked anyway so the helper is safe to reuse.
        out = out
            .checked_mul(10)
            .and_then(|v| v.checked_add(u32::from(b - b'0')))
            .ok_or(TimeError::Malformed)?;
    }
    Ok(out)
}

// Cache-friendliness (AGENTS.md non-negotiable #6): the error and the
// decomposed date are both plain data a caller can keep.
const _: () = {
    fn _assert_send_sync<T: Send + Sync>() {}
    fn _assertions() {
        _assert_send_sync::<TimeError>();
        _assert_send_sync::<CivilDateTime>();
    }
};
