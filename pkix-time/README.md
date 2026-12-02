# pkix-time

RFC 3339 timestamps and proleptic Gregorian date arithmetic. `no_std`,
no dependencies, no allocator unless you ask for one.

```rust
use pkix_time::{days_from_civil, format_rfc3339_utc, parse_rfc3339_secs};

assert_eq!(parse_rfc3339_secs("2024-03-04T19:00:00Z"), Ok(1_709_578_800));
assert_eq!(format_rfc3339_utc(1_709_578_800), "2024-03-04T19:00:00Z");
assert_eq!(days_from_civil(1970, 1, 1), Ok(0));
```

## Why this exists

Six places in the `pkix` workspace had grown their own copy of Howard
Hinnant's calendar algorithms — three parsers and three formatters — each
hand-rolled for the same good reason: a date library is the largest thing
you can add to a crate that needs one format and owes nothing to leap
seconds or time zones.

The reason was good every time. The result was not, because a fix to one
copy reached none of the others.

That was not hypothetical. One copy had been taught that `2024-02-31` is
not a date — the day count is computed arithmetically and never consults
a calendar, so a loose `day <= 31` check turns February 31st into March
2nd and hands it back as a perfectly ordinary timestamp. Another copy
still had the loose check. Nothing connected them.

So this crate is the one implementation, and it is the strict one.

## What it does

| | |
|---|---|
| `parse_rfc3339_utc_ms` | `date-time` ending in a literal `Z`, to milliseconds |
| `parse_rfc3339_secs` | `date-time` with `Z` **or** `±HH:MM`, to whole seconds |
| `format_rfc3339_utc` | Unix seconds to `YYYY-MM-DDTHH:MM:SSZ` (needs `alloc`) |
| `days_from_civil` | civil date to days from the epoch, month lengths checked |
| `civil_from_unix` | Unix seconds to a `CivilDateTime`, total over `u64` |

The two parsers differ on purpose. The `_utc_ms` one reads a signed,
schema-constrained document whose schema mandates `Z`, so it refuses a
numeric offset even though RFC 3339 permits one: anything else arriving
there means something upstream is wrong, and saying so is more useful
than coping. The `_secs` one reads third-party test corpora and takes
both forms.

## What it deliberately does not do

Time zones, leap seconds, local time, durations, and any notion of
"now". Every caller wants UTC seconds or milliseconds since the Unix
epoch, because that is what a certificate's validity window, a CT log's
usable window and a report timestamp are all compared in.

A leap second *parses* — RFC 3339 §5.6 permits `60` in the seconds field
— and rolls into the following minute. That is what treating UTC as
86 400 seconds a day costs, and it is the only sane choice for a type
whose output is compared against a `u64` clock.

## Range

The parsers refuse anything before 1970-01-01T00:00:00Z, because their
output is unsigned. `days_from_civil` is signed and exact before the
epoch. `civil_from_unix` accepts every `u64` and never panics: the
arithmetic is `i64` throughout and `u64::MAX / 86_400` is about 2.1e14,
which leaves four orders of magnitude of headroom. A year past 9999
formats as more than four digits, which is still ASCII and still
well-formed.

## Features

- `alloc` — `format_rfc3339_utc`, which returns a `String`. The parsers
  and the calendar arithmetic need no allocator, so a `no_std` consumer
  that only compares timestamps does not pay for one.

## License

Apache-2.0. The calendar algorithms are Howard Hinnant's, published at
<https://howardhinnant.github.io/date_algorithms.html> under CC0.
