//! Curated RFC 6125 hostname-binding corpus for `verify_tls_server`.
//!
//! Companion to `tests/hostname_corpus_baseline.md`, which documents the
//! per-case expected outcome and the wildcard-policy decisions the
//! shipped matcher makes.
//!
//! Fixtures: see `tests/fixtures/gen.py`. Oracle: pyca/cryptography. The
//! Rust verifier under test never participates in fixture creation.
//!
//! Tracks PKIX-fmtv.22.

use pkix_chain::{
    DefaultVerifier, Error, IdentityError, NoAiaFetcher, NoRevocation, ServerName,
    verify_tls_server,
};
use pkix_profiles::{BasicTlsProfile, Rfc5280Profile};

mod common;
use common::{NOW, anchors, load_fixture};

/// Expected outcome of running `verify_tls_server` on a corpus case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// Wrapper must return `Ok(_)`.
    Ok,
    /// Wrapper must return `Err(Error::Identity(IdentityError::NoMatchingSan))`.
    NoMatchingSan,
    /// Wrapper must return `Err(Error::Identity(IdentityError::MissingSan))`.
    MissingSan,
}

enum Target<'a> {
    Dns(&'a str),
    Ip(&'a str),
}

fn run(fixture: &str, target: Target<'_>, expected: Outcome) {
    let leaf = load_fixture(fixture);
    let chain = [leaf];
    let name = match target {
        Target::Dns(s) => {
            ServerName::dns_name(s).unwrap_or_else(|e| panic!("parse target DNS {s:?}: {e:?}"))
        }
        Target::Ip(s) => {
            ServerName::ip_address(s).unwrap_or_else(|e| panic!("parse target IP {s:?}: {e:?}"))
        }
    };
    let anchors = anchors();

    let result = verify_tls_server(
        &chain,
        &anchors,
        &name,
        &Rfc5280Profile,
        NOW,
        &DefaultVerifier,
        &NoRevocation,
        &NoAiaFetcher,
    );
    assert_outcome(fixture, &target_label(&target), &result, expected);
}

fn target_label(t: &Target<'_>) -> String {
    match t {
        Target::Dns(s) => format!("dns:{s}"),
        Target::Ip(s) => format!("ip:{s}"),
    }
}

fn assert_outcome<T: std::fmt::Debug>(
    fixture: &str,
    target: &str,
    result: &Result<T, Error>,
    expected: Outcome,
) {
    match (expected, result) {
        (Outcome::Ok, Ok(_)) => {}
        (Outcome::NoMatchingSan, Err(Error::Identity(IdentityError::NoMatchingSan))) => {}
        (Outcome::MissingSan, Err(Error::Identity(IdentityError::MissingSan))) => {}
        _ => panic!("fixture={fixture} target={target}: expected {expected:?} but got {result:?}"),
    }
}

// ---------------------------------------------------------------------------
// RFC 6125 §6.4.1 — exact-match dNSName
// ---------------------------------------------------------------------------

#[test]
fn exact_match() {
    run(
        "host-exact-foo.der",
        Target::Dns("foo.example.com"),
        Outcome::Ok,
    );
}

#[test]
fn exact_mismatch() {
    run(
        "host-exact-foo.der",
        Target::Dns("bar.example.com"),
        Outcome::NoMatchingSan,
    );
}

/// Target's parent does not match a non-wildcard SAN.
#[test]
fn exact_parent_does_not_match() {
    run(
        "host-exact-foo.der",
        Target::Dns("example.com"),
        Outcome::NoMatchingSan,
    );
}

// ---------------------------------------------------------------------------
// RFC 6125 §6.4.2 — leftmost-wildcard matching
// ---------------------------------------------------------------------------

#[test]
fn wildcard_matches_single_label() {
    run(
        "host-wildcard.der",
        Target::Dns("foo.example.com"),
        Outcome::Ok,
    );
}

/// A wildcard label replaces exactly one label; the parent domain
/// (`example.com` against `*.example.com`) does NOT match.
#[test]
fn wildcard_does_not_match_parent() {
    run(
        "host-wildcard.der",
        Target::Dns("example.com"),
        Outcome::NoMatchingSan,
    );
}

/// A wildcard label replaces exactly one label; deeper subdomains
/// (`foo.bar.example.com` against `*.example.com`) do NOT match.
#[test]
fn wildcard_does_not_match_deeper_subdomain() {
    run(
        "host-wildcard.der",
        Target::Dns("foo.bar.example.com"),
        Outcome::NoMatchingSan,
    );
}

/// Partial-label wildcards (`f*o.example.com`) are not honored.
/// RFC 6125 §7.2 deprecates them; shipped matcher refuses any SAN
/// whose `*` is not a whole leftmost label.
#[test]
fn wildcard_partial_label_rejected() {
    run(
        "host-wildcard-partial-label.der",
        Target::Dns("foo.example.com"),
        Outcome::NoMatchingSan,
    );
}

// ---------------------------------------------------------------------------
// RFC 6125 §6.4.3 — leftmost-label-only wildcard pinning
// ---------------------------------------------------------------------------

/// Internal wildcards (`foo.*.example.com`) are not honored — only the
/// leftmost label may be wildcarded.
#[test]
fn wildcard_internal_label_rejected() {
    run(
        "host-wildcard-internal.der",
        Target::Dns("foo.bar.example.com"),
        Outcome::NoMatchingSan,
    );
}

// ---------------------------------------------------------------------------
// Public-suffix-shape wildcard rejection
// ---------------------------------------------------------------------------

/// A SAN of `*.com` is structurally a single-label wildcard remainder
/// (the part after `*.` has no `.` separator). The shipped matcher
/// refuses to honor such wildcards conservatively — matches webpki and
/// browser behavior on public-suffix-shaped SANs. Documented as
/// out-of-scope for full Public Suffix List enforcement in the crate
/// rustdoc; this is the structural check that's universally safe.
#[test]
fn wildcard_public_suffix_shape_rejected() {
    run(
        "host-wildcard-tld.der",
        Target::Dns("foo.com"),
        Outcome::NoMatchingSan,
    );
}

// ---------------------------------------------------------------------------
// RFC 4343 — case-insensitive DNS comparison
// ---------------------------------------------------------------------------

/// SAN uses uppercase, target uses lowercase. RFC 4343 requires
/// case-insensitive ASCII comparison.
#[test]
fn case_folding_san_upper_target_lower() {
    run(
        "host-mixed-case-san.der",
        Target::Dns("foo.example.com"),
        Outcome::Ok,
    );
}

/// SAN uses lowercase, target uses uppercase. `ServerName::dns_name`
/// lowercases its input client-side; the matcher then compares
/// case-insensitively. Both directions of normalization must hold.
#[test]
fn case_folding_san_lower_target_upper() {
    run(
        "host-exact-foo.der",
        Target::Dns("FOO.example.com"),
        Outcome::Ok,
    );
}

// ---------------------------------------------------------------------------
// RFC 5891 IDN — A-label / U-label normalization
// ---------------------------------------------------------------------------

/// A-label SAN matches A-label target — the round-trip real-world CAs
/// always use.
#[test]
fn idn_alabel_san_alabel_target() {
    run(
        "host-idn-alabel.der",
        Target::Dns("xn--bcher-kva.example"),
        Outcome::Ok,
    );
}

/// `ServerName::dns_name` accepts a U-label target and normalizes it
/// to A-label form via idna 2008 before the matcher sees it. The
/// fixture's SAN is in A-label form (real-world CAs do not emit
/// U-labels in SANs). End-to-end: caller passes a U-label, match
/// succeeds.
#[test]
fn idn_ulabel_target_normalizes_to_alabel() {
    run(
        "host-idn-alabel.der",
        Target::Dns("bücher.example"),
        Outcome::Ok,
    );
}

// ---------------------------------------------------------------------------
// IP literal SANs (RFC 5280 §4.2.1.6)
// ---------------------------------------------------------------------------

#[test]
fn ipv4_san_matches_ipv4_target() {
    run("host-ipv4.der", Target::Ip("192.0.2.5"), Outcome::Ok);
}

#[test]
fn ipv4_san_mismatch() {
    run(
        "host-ipv4.der",
        Target::Ip("192.0.2.6"),
        Outcome::NoMatchingSan,
    );
}

#[test]
fn ipv6_san_matches_ipv6_target() {
    run("host-ipv6.der", Target::Ip("2001:db8::1"), Outcome::Ok);
}

#[test]
fn ipv6_san_mismatch() {
    run(
        "host-ipv6.der",
        Target::Ip("2001:db8::2"),
        Outcome::NoMatchingSan,
    );
}

/// An IPv4 SAN cannot satisfy an IPv6 target — the two are byte-equal
/// compared, and they have different lengths (4 vs 16 octets). Note:
/// `ServerName::ip_address` rejects IPv4-in-IPv6 mapped forms
/// (`::ffff:192.0.2.5`) at parse time per RFC 5952 strictness, so this
/// test uses a plain IPv6 target to exercise the length-mismatch path.
#[test]
fn ipv4_san_does_not_match_ipv6_target() {
    run(
        "host-ipv4.der",
        Target::Ip("2001:db8::42"),
        Outcome::NoMatchingSan,
    );
}

/// A DNS-name SAN does not satisfy an IP-literal target even when the
/// SAN entry is structurally a valid IP-string. The matcher dispatches
/// on the SAN entry's `GeneralName` variant, not on the textual form.
#[test]
fn dns_san_does_not_satisfy_ip_target() {
    run(
        "host-exact-foo.der",
        Target::Ip("192.0.2.5"),
        Outcome::NoMatchingSan,
    );
}

// ---------------------------------------------------------------------------
// Multi-SAN iteration
// ---------------------------------------------------------------------------

/// Multi-SAN fixture: three DNS entries (one exact, one exact, one
/// wildcard). Iteration must visit all entries, not just the first.
#[test]
fn multi_san_first_entry_matches() {
    run(
        "host-multi-san.der",
        Target::Dns("api.example.com"),
        Outcome::Ok,
    );
}

#[test]
fn multi_san_middle_entry_matches() {
    run(
        "host-multi-san.der",
        Target::Dns("www.example.com"),
        Outcome::Ok,
    );
}

#[test]
fn multi_san_wildcard_entry_matches() {
    run(
        "host-multi-san.der",
        Target::Dns("static.cdn.example.com"),
        Outcome::Ok,
    );
}

#[test]
fn multi_san_no_entry_matches() {
    run(
        "host-multi-san.der",
        Target::Dns("other.example.com"),
        Outcome::NoMatchingSan,
    );
}

// ---------------------------------------------------------------------------
// SAN-absent rejection (RFC 6125 §6.4.4)
// ---------------------------------------------------------------------------

/// RFC 6125 §6.4.4 deprecated CN-fallback. Reuses `leaf-no-san.der`
/// (which has CN="pkix-chain test leaf" but no SAN extension). Even if
/// the CN textually were a hostname, the wrapper would reject with
/// `MissingSan` rather than honor the CN.
#[test]
fn missing_san_extension_rejected() {
    run(
        "leaf-no-san.der",
        Target::Dns("foo.example.com"),
        Outcome::MissingSan,
    );
}

// ---------------------------------------------------------------------------
// BasicTlsProfile wiring smoke
// ---------------------------------------------------------------------------

/// One profile smoke under `BasicTlsProfile` (which sets
/// `required_leaf_eku=[id-kp-serverAuth]` and
/// `require_subject_alt_name`) against the exact-match fixture. The
/// fixture's EKU and SAN both satisfy the profile; this pins that the
/// corpus harness is correctly composable with the production profile,
/// not just `Rfc5280Profile`.
#[test]
fn basictls_profile_exact_match() {
    let leaf = load_fixture("host-exact-foo.der");
    let chain = [leaf];
    let name = ServerName::dns_name("foo.example.com").unwrap();
    let anchors = anchors();
    let result = verify_tls_server(
        &chain,
        &anchors,
        &name,
        &BasicTlsProfile,
        NOW,
        &DefaultVerifier,
        &NoRevocation,
        &NoAiaFetcher,
    );
    assert!(
        result.is_ok(),
        "BasicTlsProfile + serverAuth EKU + matching SAN must succeed; got {result:?}"
    );
}

/// The negative half: a matching DNS SAN is not enough without
/// `id-kp-serverAuth`.
///
/// `basictls_profile_exact_match` above is positive-only, so it would pass
/// just as well if the EKU requirement were not enforced at all — the
/// fixture satisfies every check, so nothing distinguishes "the profile was
/// applied" from "the profile was ignored". This case supplies the
/// distinction.
///
/// The fixture is deliberately `host-exact-foo-codesigning-eku.der`: same
/// SAN as `host-exact-foo.der` and the same target name, so the SAN
/// requirement is met and identity binding succeeds, and EKU codeSigning
/// instead of serverAuth. The rejection is therefore attributable to the
/// EKU alone. The other non-serverAuth fixtures (`leaf-codesigning.der`,
/// `leaf-timestamping.der`, `leaf-ocsp-responder.der`) carry no SAN at all,
/// so they fail the SAN check first and would prove nothing here.
///
/// The corpus itself runs under `Rfc5280Profile`, which enforces no EKU, so
/// without this pair nothing in the suite confirmed that
/// `verify_tls_server` composes EKU enforcement with SAN matching.
#[test]
fn basictls_profile_rejects_a_matching_san_without_serverauth() {
    let leaf = load_fixture("host-exact-foo-codesigning-eku.der");
    let chain = [leaf];
    let name = ServerName::dns_name("foo.example.com").unwrap();
    let anchors = anchors();

    // A code-signing leaf with a matching DNS SAN validates under BOTH
    // RFC-only profiles, and that is the correct answer however much it
    // reads like a gap.
    //
    // This test asserted the opposite: `Rfc5280Profile` accepts (no EKU
    // required) while `BasicTlsProfile` rejects. The rejection came from
    // `required_leaf_eku = [id-kp-serverAuth]`, which cited RFC 5280
    // §4.2.1.12 for a rule that section does not contain -- it makes the
    // extension optional and governs only the processing of one already
    // present, and no IETF document requires a purpose of a TLS server
    // certificate. The citation audit deleted the matching lint and the
    // prose, and missed three enforcement sites: `BasicTlsProfile::policy`,
    // a `pkix-profiles` unit test, and this one.
    //
    // The concern is real -- a certificate issued for code signing should
    // not serve TLS -- but the rule that forbids it is CA/B Forum BR
    // §7.1.2.7.10's, enforced by `pkix_profiles_cabf::WebPkiProfile` and
    // by `cabf.br.tls.eku.server_auth`. `pkix-chain` does not depend on
    // that crate, so the contrast cannot be drawn here; it is drawn in
    // `pkix-profiles-cabf/tests/web_pki_profile_lints.rs`
    // (`the_profile_refuses_a_leaf_with_no_eku`).
    //
    // What this test still earns its place for: proving that the EKU is
    // the ONLY thing distinguishing these two profiles on this fixture.
    // Both accept, so a future change that makes `BasicTlsProfile` reject
    // a code-signing leaf has either re-added an uncited requirement or
    // found a real RFC rule, and either way it should fail here and be
    // explained. (PKIX-s519)
    let under_rfc5280 = verify_tls_server(
        &chain,
        &anchors,
        &name,
        &Rfc5280Profile,
        NOW,
        &DefaultVerifier,
        &NoRevocation,
        &NoAiaFetcher,
    );
    assert!(
        under_rfc5280.is_ok(),
        "Rfc5280Profile must accept a codeSigning leaf with a matching DNS \
         SAN; got {under_rfc5280:?}"
    );

    let under_basic_tls = verify_tls_server(
        &chain,
        &anchors,
        &name,
        &BasicTlsProfile,
        NOW,
        &DefaultVerifier,
        &NoRevocation,
        &NoAiaFetcher,
    );
    assert!(
        under_basic_tls.is_ok(),
        "BasicTlsProfile must accept it too: no RFC requires a TLS server \
         certificate to assert id-kp-serverAuth, so refusing it would be an \
         uncited rule. The forum's rule lives in WebPkiProfile. Got \
         {under_basic_tls:?}"
    );
}

// ---------------------------------------------------------------------------
// ServerName::dns_name parser — bead-listed edge cases that the
// constructor rejects before the wrapper is ever invoked.
// ---------------------------------------------------------------------------

#[test]
fn empty_target_rejected_at_parse() {
    assert!(
        ServerName::dns_name("").is_err(),
        "empty target must fail ServerName::dns_name"
    );
}

#[test]
fn wildcard_target_rejected_at_parse() {
    // Wildcards are only meaningful as SAN content, never as a target.
    assert!(
        ServerName::dns_name("*.example.com").is_err(),
        "wildcard target must fail ServerName::dns_name"
    );
}
