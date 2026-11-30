//! The crate's one lowercase-hex encoder and one hex decoder.
//!
//! Four copies of this used to live in the crate — a serde helper in
//! [`crate`], `hex_encode` in [`crate::deviation`], `hex` plus
//! `hex_digit` in [`crate::oscal::emit`], and `hex_decode` plus
//! `nibble` in [`crate::oscal::parse`] — with a fifth in `emit`'s own
//! tests. They agreed, which is the problem: nothing made them agree,
//! and the one asymmetry that matters (emit lowercase, accept mixed
//! case) was stated in a comment in one of them and nowhere else.
//!
//! No `hex` crate dependency, which is why they were hand-rolled in the
//! first place. One copy of twenty lines is cheaper than a dependency
//! and cheaper than four copies.
//!
//! # Case
//!
//! [`encode`] emits lowercase and nothing else. That matches the digest
//! conventions in OSCAL `Link`/`Prop` hrefs and every Unix `sha256sum`,
//! and it is what the OSCAL emitter's output is compared against in
//! tests.
//!
//! [`decode`] accepts either case, because it reads caller-supplied
//! OSCAL JSON and a document that spells a digest in uppercase is not
//! wrong, merely not what this crate would have written.

/// Encode bytes as lowercase hex, no separators.
pub(crate) fn encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(digit(b >> 4));
        s.push(digit(b & 0x0f));
    }
    s
}

/// One nibble as a lowercase hex digit.
///
/// # Panics
///
/// Never, for input from [`encode`]: both call sites mask to 4 bits. The
/// arm exists because the compiler cannot see that, and `unreachable!`
/// rather than a wildcard digit so a future caller that passes a whole
/// byte fails loudly instead of emitting a wrong character.
fn digit(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'a' + nibble - 10) as char,
        _ => unreachable!("nibble must be in 0..=15"),
    }
}

/// Decode an ASCII hex string. `None` on odd length or any non-hex byte.
///
/// Accepts upper, lower and mixed case. Returns `None` rather than
/// panicking on non-ASCII input, including the continuation bytes of a
/// multi-byte UTF-8 sequence — that was a panic surface once
/// (PKIX-7f92.1) and the `nibble` wildcard is what closes it.
pub(crate) fn decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    // Fixed-size chunks rather than an index stepped by two, deliberately.
    // The counter form carried an `i += 2` that a sweep rewrites as
    // `i *= 2`, leaving the index at zero and the loop pushing the same
    // byte until memory runs out -- and this function decodes
    // caller-supplied OSCAL JSON. An operator a mutation can turn into a
    // non-terminating loop is better not written.
    //
    // `nibble` returns 0..=15, so `hi << 4` occupies only the high
    // nibble and `lo` only the low one: the two share no set bit, which
    // makes `|` and `^` the same function here and the `| -> ^` mutant
    // of this line uncatchable.
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[hi, lo]| Some((nibble(hi)? << 4) | nibble(lo)?))
        .collect()
}

/// One ASCII hex byte as its 4-bit value, or `None` for anything else.
fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encode is lowercase, and the round trip is the identity. Pinned
    /// because the OSCAL emitter's expected output is written lowercase
    /// by hand in several tests.
    #[test]
    fn encode_is_lowercase_and_round_trips() {
        let bytes: Vec<u8> = (0u8..=255).collect();
        let s = encode(&bytes);
        assert_eq!(s.len(), 512);
        assert!(
            s.chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
            "encode must emit lowercase hex only"
        );
        assert_eq!(decode(&s).as_deref(), Some(bytes.as_slice()));
    }

    /// The asymmetry this module exists to state once: decode takes
    /// either case, encode emits one.
    #[test]
    fn decode_accepts_either_case_and_mixed() {
        for s in ["deadbeef", "DEADBEEF", "DeAdBeEf"] {
            assert_eq!(
                decode(s).as_deref(),
                Some(&[0xde, 0xad, 0xbe, 0xef][..]),
                "{s}"
            );
        }
        assert_eq!(encode(&[0xde, 0xad, 0xbe, 0xef]), "deadbeef");
    }

    #[test]
    fn decode_rejects_odd_length_and_non_hex() {
        assert_eq!(decode("abc"), None, "odd length");
        assert_eq!(decode("zz"), None, "non-hex");
        assert_eq!(decode("ab cd"), None, "space is not hex");
    }

    /// Non-ASCII input returns `None` rather than panicking. This was a
    /// real panic surface (PKIX-7f92.1): a multi-byte UTF-8 sequence
    /// gives `as_bytes` continuation bytes above 0x7f, which no arm
    /// matches.
    #[test]
    fn decode_rejects_non_ascii_without_panicking() {
        assert_eq!(decode("é"), None, "two UTF-8 bytes, neither hex");
        assert_eq!(decode(" café"), None);
        assert_eq!(decode("日本"), None);
    }

    #[test]
    fn encode_and_decode_handle_the_empty_slice() {
        assert_eq!(encode(&[]), "");
        assert_eq!(decode("").as_deref(), Some(&[][..]));
    }
}
