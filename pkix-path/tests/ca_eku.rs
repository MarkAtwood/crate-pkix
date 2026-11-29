//! EKU nesting: what a CA's `ExtendedKeyUsage` constrains below it.
//!
//! RFC 5280 §6.1 has no EKU step, and §4.2.1.12 says only that the
//! extension "will appear only in end entity certificates" "in general".
//! So this is not an RFC 5280 path validation rule — it is the WebPKI
//! profile's, and it is what every other verifier does: rustls-webpki
//! enforces it, OpenSSL enforces it under `-purpose`, browsers enforce
//! it. [`ValidationPolicy::enforce_ca_eku`] is on by default because
//! without it a CA restricted to one purpose can issue for another.
//!
//! The rule, and each half of it is pinned below:
//!
//! * a CA with no EKU extension constrains nothing;
//! * a CA with `anyExtendedKeyUsage` constrains nothing;
//! * otherwise the permitted set narrows by intersection down the chain,
//!   and two CAs with disjoint EKUs leave nothing issuable;
//! * a leaf carrying an EKU must share a purpose with the permitted set —
//!   intersection, not containment;
//! * a leaf with no EKU claims no purpose, so the nesting rule alone does
//!   not refuse it; `required_leaf_eku` is what demands one, and it is
//!   additionally checked against the permitted set.
//!
//! Found as PKIX-etms, by way of x509-limbo's `bettertls::pathbuilding`
//! tc44, tc71 and tc77 — the last three unexamined entries from
//! PKIX-hbzo.2. All three expect FAILURE and every path to their trusted
//! root runs through an `emailProtection`-only CA under a `serverAuth`
//! leaf; BetterTLS states the reason itself, as
//! `requiredFeatures: ["BRANCHING", "INVALID_REASON_BAD_EKU"]`.
//!
//! Fixtures: `tests/fixtures/ca-eku/` (see `gen.py`).

use der::Decode as _;
use pkix_path::{DefaultVerifier, Error, TrustAnchor, ValidationPolicy};
use x509_cert::Certificate;

/// The generated fixtures are valid 2020-01-01 to 2040-01-01, so any
/// instant inside is as good as any other. 2026-01-01 00:00:00 UTC.
///
/// Oracle: `date -u -d '2026-01-01 00:00:00' +%s`.
const NOW: u64 = 1_767_225_600;

/// The corpus chain has its own one-second-old validity window —
/// BetterTLS mints certificates at generation time — so it needs the
/// validation time x509-limbo pins for that testcase,
/// `2026-01-19T17:25:55+00:00`.
///
/// Oracle: `date -u -d '2026-01-19 17:25:55' +%s`.
const TC44_NOW: u64 = 1_768_843_555;

/// `id-kp-serverAuth`, RFC 5280 §4.2.1.12.
const ID_KP_SERVER_AUTH: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");

fn load(name: &str) -> Certificate {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/ca-eku")
        .join(format!("{name}.der"));
    Certificate::from_der(&std::fs::read(&p).expect("fixture present")).expect("parses")
}

/// Validate `<case>-leaf` under `<case>-root`, through `<case>-ica` when
/// the case has one.
fn run_with(case: &str, policy: &ValidationPolicy) -> pkix_path::Result<pkix_path::ValidatedPath> {
    let root = load(&format!("{case}-root"));
    let anchor = TrustAnchor::from_cert_ref(&root).expect("fixture root is a usable anchor");
    let ica_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/ca-eku")
        .join(format!("{case}-ica.der"));
    let chain: Vec<Certificate> = if ica_path.exists() {
        vec![load(&format!("{case}-leaf")), load(&format!("{case}-ica"))]
    } else {
        vec![load(&format!("{case}-leaf"))]
    };
    pkix_path::validate_path(&chain, &[anchor], policy, &DefaultVerifier)
}

fn run(case: &str) -> pkix_path::Result<pkix_path::ValidatedPath> {
    run_with(case, &ValidationPolicy::new(NOW))
}

/// The case this came from, on real corpus bytes: the only path to the
/// trusted root runs through a CA whose EKU is `emailProtection`, and the
/// leaf is a `serverAuth` certificate.
#[test]
fn an_email_only_ca_cannot_issue_a_tls_server_certificate() {
    let root = load("tc44-root");
    let anchor = TrustAnchor::from_cert_ref(&root).expect("corpus root is a usable anchor");
    let chain = [load("tc44-leaf"), load("tc44-ica")];
    let result = pkix_path::validate_path(
        &chain,
        &[anchor],
        &ValidationPolicy::new(TC44_NOW),
        &DefaultVerifier,
    );
    assert!(
        matches!(result, Err(Error::EkuNotPermittedByIssuer { index: 1 })),
        "the CA at index 1 is restricted to emailProtection and cannot issue \
         a serverAuth leaf; got {result:?}"
    );
}

/// Unconstrained CAs stay unconstrained. This is the common case — 2,627
/// of 2,872 CA certificates in `third_party/trust-stores` carry no EKU at
/// all — and breaking it would break almost every real chain.
#[test]
fn a_ca_without_an_eku_constrains_nothing() {
    assert!(
        run("none").is_ok(),
        "a CA with no EKU extension restricts nothing"
    );
}

/// `anyExtendedKeyUsage` on a CA is a CA declining to constrain its
/// subtree. No real CA in the trust stores uses it, which is exactly why
/// this fixture is generated: the branch has no real data behind it.
#[test]
fn any_extended_key_usage_on_a_ca_constrains_nothing() {
    assert!(
        run("any").is_ok(),
        "anyExtendedKeyUsage declines to restrict, so nothing is excluded"
    );
}

/// Intersection, not containment. A leaf listing `serverAuth` and
/// `clientAuth` under a `serverAuth`-only CA is accepted: the unusable
/// extra claim is not a reason to refuse a chain that works for what it
/// is being used for, and the shape is common in the real WebPKI — all
/// five real chains in `pkix-bench/fixtures` have a `serverAuth` leaf
/// under an intermediate asserting `serverAuth, clientAuth`.
#[test]
fn a_leaf_may_claim_more_than_its_issuer_permits() {
    assert!(
        run("wider-leaf").is_ok(),
        "serverAuth is shared, so the chain is usable for serverAuth"
    );
}

/// With nothing shared, there is no purpose the chain supports.
#[test]
fn a_leaf_sharing_no_purpose_with_its_issuer_is_refused() {
    let result = run("wrong-leaf");
    assert!(
        matches!(result, Err(Error::EkuNotPermittedByIssuer { index: 1 })),
        "a clientAuth leaf under a serverAuth-only CA can be used for \
         nothing; got {result:?}"
    );
}

/// Narrowing accumulates down the chain, and the reported index is the CA
/// that did the narrowing — not the root that permitted `serverAuth`, and
/// not the leaf that asked for it.
#[test]
fn narrowing_accumulates_and_names_the_ca_that_narrowed() {
    let result = run("narrowing");
    assert!(
        matches!(result, Err(Error::EkuNotPermittedByIssuer { index: 1 })),
        "the root permits serverAuth and clientAuth, the intermediate at \
         index 1 narrows to clientAuth, so the serverAuth leaf is excluded \
         by the intermediate; got {result:?}"
    );
}

/// Two CAs with disjoint EKUs leave nothing issuable, and that is decided
/// at the second CA rather than deferred to whatever leaf turns up.
#[test]
fn disjoint_ca_ekus_leave_nothing_issuable() {
    let result = run("disjoint");
    assert!(
        matches!(result, Err(Error::EkuNotPermittedByIssuer { index: 1 })),
        "a serverAuth root over an emailProtection intermediate can issue \
         nothing at all; got {result:?}"
    );
}

/// A leaf with no EKU claims no purpose, so the nesting rule has nothing
/// to contradict and does not refuse it on its own.
#[test]
fn a_leaf_without_an_eku_is_not_refused_by_nesting_alone() {
    assert!(
        run("bare-leaf").is_ok(),
        "an emailProtection CA over a leaf that claims no purpose is not a \
         contradiction; required_leaf_eku is what demands a purpose"
    );
}

/// …and once a purpose *is* demanded, the CA's restriction applies to the
/// demand. Here the leaf has no EKU, so the existing `MissingEku` rule
/// fires first — which is the right answer and is pinned so that adding
/// the nesting check did not reorder it.
#[test]
fn a_demanded_purpose_on_a_bare_leaf_still_reports_the_missing_eku() {
    let mut policy = ValidationPolicy::new(NOW);
    policy.required_leaf_eku = Some(vec![ID_KP_SERVER_AUTH]);
    assert!(
        matches!(run_with("bare-leaf", &policy), Err(Error::MissingEku)),
        "the leaf carries no EKU at all, which is what the caller learns first"
    );
}

/// The one shape where the demanded-purpose check fires on its own: the
/// leaf lists the demanded purpose, the nesting check passes because
/// *another* of the leaf's purposes is permitted, and the chain still
/// cannot serve what was asked for.
#[test]
fn a_demanded_purpose_the_ca_forbids_is_refused_even_when_the_leaf_lists_it() {
    let mut policy = ValidationPolicy::new(NOW);
    policy.required_leaf_eku = Some(vec![ID_KP_SERVER_AUTH]);

    // Without the demand the chain is fine: clientAuth is shared.
    assert!(
        run("demanded").is_ok(),
        "clientAuth is permitted and claimed, so the chain is usable"
    );

    let result = run_with("demanded", &policy);
    assert!(
        matches!(result, Err(Error::EkuNotPermittedByIssuer { index: 1 })),
        "the leaf lists serverAuth and the CA permits only clientAuth, so the \
         leaf's own EKU cannot show the chain is unusable for serverAuth; \
         got {result:?}"
    );
}

/// The escape hatch, for a PKI that puts EKUs on CA certificates
/// decoratively. Pinned because a security check with a flag that does
/// not actually disable it is worse than no flag.
#[test]
fn the_check_can_be_turned_off() {
    let mut policy = ValidationPolicy::new(NOW);
    policy.enforce_ca_eku = false;
    for case in ["wrong-leaf", "narrowing", "disjoint"] {
        assert!(
            run_with(case, &policy).is_ok(),
            "{case}: enforce_ca_eku = false must restore the prior behaviour"
        );
    }
}
