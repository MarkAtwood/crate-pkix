//! The behaviour `pkix-time` inherited from the six copies it replaces,
//! plus the surface none of them had.
//!
//! # Oracles
//!
//! RFC 3339 §5.6 `date-time` for what is well-formed; Howard Hinnant's
//! published `days_from_civil` / `civil_from_days` for the arithmetic;
//! Python's `datetime` for the landmark instants, which is an
//! independent implementation rather than a restatement of this one.
//!
//! Most malformed cases are here because a mutation sweep found the
//! check they exercise. The separator test in particular: the shape
//! check is a chain of `||`, and narrowing one to `&&` satisfies the
//! whole chain for almost every input, so each position needs its own
//! case or six mutants survive.

use pkix_time::{
    CivilDateTime, TimeError, civil_from_unix, days_from_civil, format_rfc3339_utc,
    parse_rfc3339_secs, parse_rfc3339_utc_ms,
};

// --- Shape -----------------------------------------------------------------

/// Every separator, in its own position. One wrong separator and the
/// fields are read from the wrong offsets, which is how
/// `2024:03:04T19:00:00Z` used to parse happily: every digit pair sits
/// where it belongs.
#[test]
fn each_separator_is_checked_in_its_place() {
    for s in [
        "2024_01-02T03:04:05Z", // '-' at index 4
        "2024-01_02T03:04:05Z", // '-' at index 7
        "2024-01-02X03:04:05Z", // 'T' at index 10
        "2024-01-02T03_04:05Z", // ':' at index 13
        "2024-01-02T03:04_05Z", // ':' at index 16
        "2024:03:04T19:00:00Z", // all three date separators wrong
        "2024-01-02T03:04:05z", // lowercase 'z' is not RFC 3339
        "2024-01-02T03:04:0Z",  // too short
        "not-a-date",
        "",
    ] {
        assert_eq!(
            parse_rfc3339_utc_ms(s),
            Err(TimeError::Malformed),
            "{s:?} is not an RFC 3339 date-time"
        );
    }
    // The well-formed spelling of the same instant is accepted.
    assert_eq!(
        parse_rfc3339_utc_ms("2024-01-02T03:04:05Z"),
        Ok(1_704_164_645_000)
    );
}

/// A non-digit where a digit belongs, one field at a time.
#[test]
fn a_non_digit_in_any_field_is_malformed() {
    for s in [
        "20x4-01-02T03:04:05Z",
        "2024-x1-02T03:04:05Z",
        "2024-01-x2T03:04:05Z",
        "2024-01-02Tx3:04:05Z",
        "2024-01-02T03:x4:05Z",
        "2024-01-02T03:04:x5Z",
    ] {
        assert_eq!(parse_rfc3339_utc_ms(s), Err(TimeError::Malformed), "{s:?}");
    }
}

// --- Fields that are digits but not times ----------------------------------

/// Digit checks say nothing about ranges. `2024-03-04T99:99:99Z` used to
/// parse: the bogus fields added about four days and came back as an
/// ordinary timestamp four days after the date it encoded.
#[test]
fn an_out_of_range_time_field_is_refused_not_carried() {
    for s in [
        "2024-03-04T24:00:00Z", // hour 24
        "2024-03-04T99:00:00Z",
        "2024-03-04T19:60:00Z", // minute 60
        "2024-03-04T19:99:00Z",
        "2024-03-04T19:00:61Z", // second 61
        "2024-03-04T99:99:99Z",
    ] {
        assert_eq!(
            parse_rfc3339_utc_ms(s),
            Err(TimeError::FieldOutOfRange),
            "{s:?}"
        );
    }
    // The boundaries are inside.
    assert!(parse_rfc3339_utc_ms("2024-03-04T23:59:59Z").is_ok());
    assert!(parse_rfc3339_utc_ms("2024-03-04T00:00:00Z").is_ok());
}

/// RFC 3339 §5.6 permits `60` in the seconds field for a leap second.
/// It rolls into the following minute, which is what treating UTC as
/// 86 400 seconds a day costs.
#[test]
fn a_leap_second_rolls_into_the_following_minute() {
    assert_eq!(
        parse_rfc3339_utc_ms("2016-12-31T23:59:60Z"),
        parse_rfc3339_utc_ms("2017-01-01T00:00:00Z"),
    );
}

// --- The calendar ----------------------------------------------------------

/// The bug that motivated this crate. The day count is arithmetic and
/// never consults a calendar, so a `day <= 31` check turns February 31st
/// into March 2nd and returns it as a plausible timestamp. The copy in
/// pkix-difftest had exactly that check.
#[test]
fn a_day_that_month_does_not_have_is_refused() {
    for (s, why) in [
        ("2024-02-30T00:00:00Z", "February never has 30"),
        ("2024-02-31T00:00:00Z", "the one that became March 2nd"),
        ("2023-02-29T00:00:00Z", "2023 is not a leap year"),
        ("2024-04-31T00:00:00Z", "April has 30"),
        ("2024-06-31T00:00:00Z", "June has 30"),
        ("2024-09-31T00:00:00Z", "September has 30"),
        ("2024-11-31T00:00:00Z", "November has 30"),
        ("2024-01-32T00:00:00Z", "no month has 32"),
        ("2024-01-00T00:00:00Z", "no month has a day 0"),
        ("2024-00-01T00:00:00Z", "no month 0"),
        ("2024-13-01T00:00:00Z", "no month 13"),
    ] {
        assert_eq!(
            parse_rfc3339_utc_ms(s),
            Err(TimeError::FieldOutOfRange),
            "{s:?}: {why}"
        );
    }
    // The last day of each short month is fine.
    for s in [
        "2024-02-29T00:00:00Z",
        "2023-02-28T00:00:00Z",
        "2024-04-30T00:00:00Z",
        "2024-12-31T00:00:00Z",
    ] {
        assert!(parse_rfc3339_utc_ms(s).is_ok(), "{s:?}");
    }
}

/// All three branches of the Gregorian leap rule: divisible by 4,
/// excluded by 100, restored by 400.
#[test]
fn the_leap_year_rule_has_all_three_branches() {
    assert!(days_from_civil(2024, 2, 29).is_ok(), "2024: /4");
    assert_eq!(
        days_from_civil(2100, 2, 29),
        Err(TimeError::FieldOutOfRange),
        "2100: /100 and not /400"
    );
    assert!(days_from_civil(2100, 2, 28).is_ok());
    assert!(days_from_civil(2000, 2, 29).is_ok(), "2000: /400");
    assert_eq!(
        days_from_civil(2023, 2, 29),
        Err(TimeError::FieldOutOfRange)
    );
}

/// Landmarks against Python's `datetime`, the independent
/// implementation:
///
/// ```text
/// (date(2000,1,1)   - date(1970,1,1)).days -> 10957
/// (date(2024,3,4)   - date(1970,1,1)).days -> 19786
/// (date(1969,12,31) - date(1970,1,1)).days -> -1
/// ```
#[test]
fn days_from_civil_matches_an_independent_implementation() {
    assert_eq!(days_from_civil(1970, 1, 1), Ok(0));
    assert_eq!(days_from_civil(2000, 1, 1), Ok(10_957));
    assert_eq!(days_from_civil(2024, 3, 4), Ok(19_786));
    assert_eq!(days_from_civil(1969, 12, 31), Ok(-1));
}

/// `days_from_civil` is public and signed, so pre-epoch and pre-year-0
/// dates reach the `y - 399` branch the parsers never can. Two mutants
/// of that subtraction used to survive for exactly that reason.
#[test]
fn days_from_civil_is_exact_before_the_epoch_and_before_year_zero() {
    for (y, m, d) in [(1969, 12, 31), (1900, 1, 1), (1, 1, 1), (0, 3, 1)] {
        let days = days_from_civil(y, m, d).expect("a real date");
        let back = civil_from_signed_days(days);
        assert_eq!(
            (back.year, back.month, back.day),
            (i64::from(y), m, d),
            "{y:04}-{m:02}-{d:02} did not round-trip"
        );
    }
}

/// `civil_from_unix` takes unsigned seconds, so a negative day count
/// needs shifting first. 146_097 days is exactly 400 Gregorian years, a
/// whole number of leap cycles, so shifting by it changes the year and
/// nothing else.
fn civil_from_signed_days(days: i64) -> CivilDateTime {
    const CYCLE_DAYS: i64 = 146_097;
    const CYCLE_YEARS: i64 = 400;
    let mut shifted = days;
    let mut cycles = 0;
    while shifted < 0 {
        shifted += CYCLE_DAYS;
        cycles += 1;
    }
    let secs = u64::try_from(shifted * 86_400).expect("non-negative after shifting");
    let t = civil_from_unix(secs);
    CivilDateTime {
        year: t.year - cycles * CYCLE_YEARS,
        ..t
    }
}

// --- Epoch bound -----------------------------------------------------------

#[test]
fn the_epoch_is_the_lower_bound_and_it_is_inclusive() {
    assert_eq!(parse_rfc3339_utc_ms("1970-01-01T00:00:00Z"), Ok(0));
    assert_eq!(parse_rfc3339_utc_ms("1970-01-01T00:00:01Z"), Ok(1_000));
    assert_eq!(
        parse_rfc3339_utc_ms("1969-12-31T23:59:59Z"),
        Err(TimeError::BeforeEpoch),
        "a real instant the unsigned return type cannot carry"
    );
}

// --- Fractional seconds ----------------------------------------------------

/// One to six digits accepted, first three kept, a shorter fraction
/// zero-padded rather than left-aligned: `.5` is 500 ms, not 5.
#[test]
fn fractional_seconds_are_padded_to_milliseconds_not_left_aligned() {
    let base = 1_704_164_645_000;
    assert_eq!(
        parse_rfc3339_utc_ms("2024-01-02T03:04:05.123Z"),
        Ok(base + 123)
    );
    assert_eq!(
        parse_rfc3339_utc_ms("2024-01-02T03:04:05.1Z"),
        Ok(base + 100)
    );
    assert_eq!(
        parse_rfc3339_utc_ms("2024-01-02T03:04:05.5Z"),
        Ok(base + 500)
    );
    assert_eq!(
        parse_rfc3339_utc_ms("2024-01-02T03:04:05.05Z"),
        Ok(base + 50)
    );
    // Beyond three digits is truncated, not rounded.
    assert_eq!(
        parse_rfc3339_utc_ms("2024-01-02T03:04:05.123456Z"),
        Ok(base + 123)
    );
    assert_eq!(
        parse_rfc3339_utc_ms("2024-01-02T03:04:05.999999Z"),
        Ok(base + 999)
    );
}

#[test]
fn a_malformed_fraction_is_refused() {
    for s in [
        "2024-01-02T03:04:05.Z",        // empty
        "2024-01-02T03:04:05.1234567Z", // seven digits
        "2024-01-02T03:04:05.12xyZ",    // not digits
    ] {
        assert_eq!(parse_rfc3339_utc_ms(s), Err(TimeError::Malformed), "{s:?}");
    }
}

// --- Offsets, and the deliberate difference between the two parsers --------

/// `parse_rfc3339_utc_ms` reads a signed, schema-constrained document
/// whose schema mandates `Z`, so it refuses a numeric offset even though
/// RFC 3339 permits one. `parse_rfc3339_secs` reads third-party test
/// corpora and accepts both.
#[test]
fn only_the_seconds_parser_accepts_a_numeric_offset() {
    let z = "2024-03-04T19:00:00Z";
    let plus = "2024-03-04T20:00:00+01:00";
    let minus = "2024-03-04T18:00:00-01:00";
    let zero = "2024-03-04T19:00:00+00:00";

    assert_eq!(parse_rfc3339_utc_ms(plus), Err(TimeError::Malformed));
    assert_eq!(parse_rfc3339_utc_ms(zero), Err(TimeError::Malformed));

    let expected = 1_709_578_800;
    for s in [z, plus, minus, zero] {
        assert_eq!(parse_rfc3339_secs(s), Ok(expected), "{s:?}");
    }
}

#[test]
fn a_malformed_or_out_of_range_offset_is_refused() {
    for s in [
        "2024-03-04T19:00:00+0100",   // no colon
        "2024-03-04T19:00:00+01:0",   // too short
        "2024-03-04T19:00:00+01:000", // too long
        "2024-03-04T19:00:00Zextra",  // trailing bytes after Z
        "2024-03-04T19:00:00",        // no designator at all
    ] {
        assert_eq!(parse_rfc3339_secs(s), Err(TimeError::Malformed), "{s:?}");
    }
    for s in ["2024-03-04T19:00:00+24:00", "2024-03-04T19:00:00-01:60"] {
        assert_eq!(
            parse_rfc3339_secs(s),
            Err(TimeError::FieldOutOfRange),
            "{s:?}"
        );
    }
}

/// An offset can carry an instant back across the epoch.
#[test]
fn an_offset_that_crosses_the_epoch_is_refused() {
    assert_eq!(parse_rfc3339_secs("1970-01-01T00:00:00Z"), Ok(0));
    assert_eq!(
        parse_rfc3339_secs("1970-01-01T00:00:00+01:00"),
        Err(TimeError::BeforeEpoch),
        "one hour before the epoch in UTC"
    );
    assert_eq!(parse_rfc3339_secs("1970-01-01T00:00:00-01:00"), Ok(3_600));
}

/// The seconds parser truncates a fraction rather than rounding: the
/// result is the second the instant falls in.
#[test]
fn the_seconds_parser_truncates_the_fraction() {
    assert_eq!(
        parse_rfc3339_secs("2024-03-04T19:00:00.999Z"),
        Ok(1_709_578_800)
    );
}

// --- Formatting ------------------------------------------------------------

#[test]
fn format_matches_the_shape_rfc3339_requires() {
    assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
    assert_eq!(format_rfc3339_utc(1_709_578_800), "2024-03-04T19:00:00Z");
    assert_eq!(format_rfc3339_utc(1_704_164_645), "2024-01-02T03:04:05Z");
    // A leap day, and the last second of a year.
    assert_eq!(format_rfc3339_utc(1_709_164_800), "2024-02-29T00:00:00Z");
    assert_eq!(format_rfc3339_utc(1_735_689_599), "2024-12-31T23:59:59Z");
}

/// Parse and format are inverses wherever the fraction is zero. This is
/// the check that the two algorithms in this crate are each other's
/// inverse rather than two nearly-right implementations.
#[test]
fn parse_and_format_round_trip() {
    for s in [
        "1970-01-01T00:00:00Z",
        "1970-01-01T00:00:01Z",
        "2000-02-29T12:34:56Z",
        "2024-03-04T19:00:00Z",
        "2038-01-19T03:14:07Z", // the 32-bit overflow instant
        "2100-02-28T23:59:59Z",
        "9999-12-31T23:59:59Z",
    ] {
        let secs = parse_rfc3339_secs(s).unwrap_or_else(|e| panic!("{s:?}: {e}"));
        assert_eq!(format_rfc3339_utc(secs), s, "round trip through {secs}");
    }
}

/// Every day of a leap year and the year after it. This is the sweep
/// that catches an off-by-one in the month-length formula, which
/// landmark dates can miss.
#[test]
fn every_day_of_two_years_round_trips() {
    for year in [2024_i32, 2025] {
        for month in 1..=12_u32 {
            for day in 1..=31_u32 {
                let Ok(days) = days_from_civil(year, month, day) else {
                    continue; // not a day that month has
                };
                let secs = u64::try_from(days * 86_400).expect("after 1970");
                let t = civil_from_unix(secs);
                assert_eq!(
                    (t.year, t.month, t.day),
                    (i64::from(year), month, day),
                    "{year:04}-{month:02}-{day:02} round-tripped wrong"
                );
            }
        }
    }
}

/// `civil_from_unix` is total over `u64`, and the formatter with it. The
/// year runs past four digits and is emitted with the digits it has,
/// which is still ASCII and still well-formed -- the alternative is to
/// clamp, which hides the input.
#[test]
fn the_whole_u64_domain_is_formattable_without_panicking() {
    for secs in [u64::MAX, u64::MAX / 2, i64::MAX as u64, 1 << 60] {
        let out = format_rfc3339_utc(secs);
        assert!(out.ends_with('Z'), "{secs}: {out}");
        assert!(out.is_ascii(), "{secs}: {out}");
        let t = civil_from_unix(secs);
        assert!((1..=12).contains(&t.month), "{secs}: month {}", t.month);
        assert!((1..=31).contains(&t.day), "{secs}: day {}", t.day);
        assert!(t.hour <= 23 && t.minute <= 59 && t.second <= 59, "{secs}");
    }
}

// --- Error surface ---------------------------------------------------------

/// `TimeError` is cache-friendly data per AGENTS.md non-negotiable #6,
/// and its Display says which of the three things went wrong.
#[test]
fn the_error_is_plain_comparable_data_with_a_distinct_message() {
    let all = [
        TimeError::Malformed,
        TimeError::FieldOutOfRange,
        TimeError::BeforeEpoch,
    ];
    for (i, a) in all.iter().enumerate() {
        assert_eq!(*a, *a);
        assert!(!a.to_string().is_empty());
        for b in &all[i + 1..] {
            assert_ne!(a, b);
            assert_ne!(a.to_string(), b.to_string(), "two errors, one message");
        }
    }
}
