//! `TeletexString` attribute values in RFC 5280 §7.1 name comparison, and
//! the line between the part that can be compared as text and the part that
//! cannot.
//!
//! T.61 is not ASCII. Its upper half carries a supplementary set in which
//! `0xC0`–`0xCF` are *non-spacing diacritics* preceding the letter they
//! modify, and its lower half descends from ISO 646, which leaves twelve
//! positions to national variation — the IRV already puts the international
//! currency sign where ASCII has `$`. So neither half can be read as ASCII
//! on faith.
//!
//! What can be is the **ISO 646 invariant set**: the positions identical in
//! every variant, covering the letters, the digits, space, and the
//! punctuation that actually appears in distinguished names.
//! `any_to_str_bytes` dispatches a `TeletexString` to the normalizing
//! comparison only when every octet lies there, and otherwise returns
//! `None` so the value falls to the raw tag-and-bytes comparison. That is
//! fail-closed: a value this cannot read compares equal only to a
//! byte-identical one.
//!
//! # Why both halves of that line are tested here
//!
//! A guard like this fails in two directions. Too strict and the ASCII case
//! stays byte-compared, which is the gap being closed. Too loose and a
//! combining diacritic gets fed to a pipeline that will treat `0xC8` as an
//! opaque byte, so `Regulierungsbeh<0xC8>orde` would compare equal to
//! nothing sensible while *looking* as though it had been decoded. The
//! second is worse, so there is a fixture for each.
//!
//! # The fixtures
//!
//! All four are subject `Name` values lifted from vendored stores.
//!
//! Inside the invariant set, from `uefi-oem-pk` — a Hewlett-Packard Secure
//! Boot Platform Key, 123 bytes, which puts `O` and `CN` in
//! `TeletexString` beside a `PrintableString` `OU`:
//!
//! * `fixtures/hp-dn-teletexstring.der`, SHA-256 prefix `24893296b6124e47`
//! * `fixtures/hp-dn-printablestring.der`, the same bytes with the two
//!   `TeletexString` tags changed to `PrintableString`, prefix
//!   `aab9a9dcc8d8d6c3`
//!
//! Outside it, from `eu-eidas` — the German telecoms regulator's root, 113
//! bytes, whose `O` is `Regulierungsbeh<0xC8>orde f<0xC8>ur
//! Telekommunikation und Post`, that is "Regulierungsbehörde für" with
//! `0xC8` as a combining diaeresis:
//!
//! * `fixtures/de-dn-teletex-diacritic.der`, prefix `d0f68d2ba5454d25`
//! * `fixtures/de-dn-retagged-utf8.der`, the same bytes with the two tags
//!   changed to `UTF8String`, prefix `e23f0caae050a410`

use der::{Decode as _, Encode as _};
use x509_cert::name::Name;

const HP_TELETEX: &[u8] = include_bytes!("fixtures/hp-dn-teletexstring.der");
const HP_PRINTABLE: &[u8] = include_bytes!("fixtures/hp-dn-printablestring.der");
const DE_TELETEX: &[u8] = include_bytes!("fixtures/de-dn-teletex-diacritic.der");
const DE_RETAGGED: &[u8] = include_bytes!("fixtures/de-dn-retagged-utf8.der");

/// `TeletexString`, tag 0x14.
const TAG_TELETEX_STRING: u8 = 0x14;

/// `PrintableString`, tag 0x13.
const TAG_PRINTABLE_STRING: u8 = 0x13;

/// T.61 non-spacing diaeresis, the octet that puts the German fixture
/// outside the invariant set.
const T61_COMBINING_DIAERESIS: u8 = 0xC8;

fn name(der: &[u8]) -> Name {
    Name::from_der(der).expect("the fixture should be a valid Name")
}

fn differing(a: &[u8], b: &[u8]) -> Vec<usize> {
    a.iter()
        .zip(b.iter())
        .enumerate()
        .filter(|(_, (x, y))| x != y)
        .map(|(i, _)| i)
        .collect()
}

/// The HP pair differs in exactly two bytes, both string tags, and its
/// content is entirely inside the invariant set.
///
/// The premise guard for the positive case. If the content strayed outside
/// the invariant set the equality below would be testing the fallback
/// rather than the dispatch, and the two tests would be measuring the same
/// thing.
#[test]
fn the_hp_pair_differs_only_in_tags_and_is_inside_the_invariant_set() {
    let diff = differing(HP_TELETEX, HP_PRINTABLE);
    assert_eq!(diff.len(), 2, "two tags should differ; got {diff:?}");
    for at in diff {
        assert_eq!(
            (HP_TELETEX[at], HP_PRINTABLE[at]),
            (TAG_TELETEX_STRING, TAG_PRINTABLE_STRING),
            "byte {at} should be a TeletexString tag becoming PrintableString"
        );
    }

    // The twelve positions ISO 646 leaves to national variation.
    const VARIANT: [u8; 12] = [
        0x23, 0x24, 0x40, 0x5B, 0x5C, 0x5D, 0x5E, 0x60, 0x7B, 0x7C, 0x7D, 0x7E,
    ];
    assert!(
        !HP_TELETEX.iter().any(|b| *b > 0x7E || VARIANT.contains(b)),
        "the HP fixture should contain no octet outside the ISO 646 invariant set"
    );
}

/// An all-invariant `TeletexString` name equals the same name encoded as
/// `PrintableString`.
///
/// The gap being closed. Before the dispatch, `TeletexString` fell to raw
/// tag-and-bytes comparison, so `O=Hewlett-Packard` as `TeletexString`
/// compared as a different organisation from the identical text as
/// `PrintableString` — a false negative, surfacing as a path that will not
/// chain with nothing to say an encoding caused it.
#[test]
fn an_invariant_teletexstring_name_equals_the_printablestring_encoding() {
    assert!(
        pkix_path::names_match(&name(HP_TELETEX), &name(HP_PRINTABLE)),
        "for content in the ISO 646 invariant set the two encodings hold \
         the same name"
    );
}

/// The comparison is symmetric for that pair.
#[test]
fn the_invariant_comparison_is_symmetric() {
    let a = name(HP_TELETEX);
    let b = name(HP_PRINTABLE);
    assert_eq!(
        pkix_path::names_match(&a, &b),
        pkix_path::names_match(&b, &a),
        "§7.1 name comparison must be symmetric"
    );
}

/// A different name is still a different name.
///
/// The negative half of the positive case. One letter of the HP common
/// name is changed, so the two differ in content while agreeing in every
/// encoding — which a dispatch that ignored `TeletexString` content
/// altogether would not catch.
#[test]
fn a_different_teletexstring_value_is_a_different_name() {
    let needle = b"HP UEFI Secure Boot";
    let at = HP_TELETEX
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("the HP common name should be findable");
    let mut altered = HP_TELETEX.to_vec();
    altered[at] = b'X'; // "HP UEFI..." -> "XP UEFI..."

    assert!(
        !pkix_path::names_match(&name(HP_TELETEX), &name(&altered)),
        "changing a letter must change the name"
    );
}

/// The German fixture really is outside the invariant set, and really does
/// differ from its re-tagged twin in tags alone.
///
/// The premise guard for the fallback case.
#[test]
fn the_german_pair_carries_a_combining_diacritic() {
    assert!(
        DE_TELETEX.contains(&T61_COMBINING_DIAERESIS),
        "the German fixture should carry T.61's non-spacing diaeresis"
    );
    let diff = differing(DE_TELETEX, DE_RETAGGED);
    assert_eq!(diff.len(), 2, "two tags should differ; got {diff:?}");
    for at in diff {
        assert_eq!(
            DE_TELETEX[at], TAG_TELETEX_STRING,
            "byte {at} should be a TeletexString tag in the original"
        );
    }
}

/// A `TeletexString` holding a combining diacritic is not passed through,
/// so it does not match the same octets under another string tag.
///
/// This is the half that matters more. The content is `0xC8` followed by
/// `o`, which is one character — `ö` — and no byte-oriented pipeline can
/// know that. Treating it as text would assert an equality nothing has
/// established. The guard keeps it on raw tag-and-bytes comparison, where
/// a differing tag means not equal.
///
/// Would catch a dispatch widened to all of `TeletexString`, which is the
/// obvious wrong simplification and would pass every other test in this
/// file.
#[test]
fn a_teletexstring_with_a_diacritic_is_not_compared_as_text() {
    assert!(
        !pkix_path::names_match(&name(DE_TELETEX), &name(DE_RETAGGED)),
        "T.61 content outside the invariant set must stay fail-closed: \
         0xC8 'o' is one character and nothing here decodes it"
    );
}

/// It still equals itself, which is what makes the fallback usable rather
/// than merely safe.
///
/// Both of the regulator's certificates encode this name identically in
/// subject and issuer, so byte comparison chains them correctly and the
/// restriction above costs those certificates nothing.
#[test]
fn a_teletexstring_with_a_diacritic_still_equals_itself() {
    let n = name(DE_TELETEX);
    assert!(
        pkix_path::names_match(&n, &n),
        "raw comparison must still match a name against itself"
    );
}

/// Every fixture re-encodes to its own bytes.
///
/// Guards against a fixture that only appears to differ because the parser
/// normalised something on the way in.
#[test]
fn all_four_fixtures_round_trip() {
    for (label, der) in [
        ("hp teletex", HP_TELETEX),
        ("hp printable", HP_PRINTABLE),
        ("de teletex", DE_TELETEX),
        ("de retagged", DE_RETAGGED),
    ] {
        let encoded = name(der).to_der().expect("a parsed Name should re-encode");
        assert_eq!(encoded, der, "{label} should re-encode to its own bytes");
    }
}
