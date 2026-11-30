//! Every profile has a `LintProfile`, and the baseline is really shared.
//!
//! Six of the eight profiles in this crate had no `LintProfile` impl, so
//! `pkix_lint::check_shape` could not be called with them at all — a
//! caller using `BasicCodeSigningProfile` could not shape-check while a
//! caller using `BasicTlsProfile` could, for no reason anyone had
//! decided (PKIX-rm8.66).
//!
//! All eight have one now, and they share `rfc5280_baseline_lints`
//! rather than each carrying a hand-maintained copy of the same twelve
//! entries. The failure mode that invites is a lint added to the
//! baseline reaching seven of the eight, so the sharing is asserted
//! here rather than assumed.
//!
//! Oracle: `pkix_lint::LintProfile::lints` on each profile, and the
//! baseline function itself.

use pkix_lint::{check_shape, LintProfile, SubjectKind};
use pkix_profiles::{
    rfc5280_baseline_lints, BasicCodeSigningProfile, BasicOcspResponderProfile, BasicSmimeProfile,
    BasicSmtpMtaProfile, BasicTimeStampingProfile, BasicTlsClientProfile, BasicTlsProfile,
    Rfc5280Profile,
};

fn ids(p: &dyn LintProfile) -> Vec<String> {
    let mut v: Vec<String> = p.lints().iter().map(|l| l.id().to_owned()).collect();
    v.sort();
    v
}

fn baseline_ids() -> Vec<String> {
    let mut v: Vec<String> = rfc5280_baseline_lints()
        .iter()
        .map(|l| l.id().to_owned())
        .collect();
    v.sort();
    v
}

/// The eight profiles, each as a `&dyn LintProfile`. Listed rather than
/// discovered, because the point is that none is missing.
fn all_profiles() -> Vec<(&'static str, Box<dyn LintProfile>)> {
    vec![
        ("Rfc5280Profile", Box::new(Rfc5280Profile)),
        ("BasicTlsProfile", Box::new(BasicTlsProfile)),
        ("BasicSmtpMtaProfile", Box::new(BasicSmtpMtaProfile)),
        ("BasicTlsClientProfile", Box::new(BasicTlsClientProfile)),
        ("BasicSmimeProfile", Box::new(BasicSmimeProfile)),
        ("BasicCodeSigningProfile", Box::new(BasicCodeSigningProfile)),
        (
            "BasicTimeStampingProfile",
            Box::new(BasicTimeStampingProfile),
        ),
        (
            "BasicOcspResponderProfile",
            Box::new(BasicOcspResponderProfile),
        ),
    ]
}

/// Every profile's lint set contains the whole baseline.
///
/// This is the assertion that catches a baseline lint reaching some
/// profiles and not others — which is what eight hand-maintained lists
/// produced before they were factored.
#[test]
fn every_profile_contains_the_whole_baseline() {
    let baseline = baseline_ids();
    assert!(!baseline.is_empty(), "the baseline must not be empty");

    for (name, profile) in all_profiles() {
        let have = ids(profile.as_ref());
        for id in &baseline {
            assert!(
                have.contains(id),
                "{name} is missing baseline lint {id}; it has {have:?}"
            );
        }
    }
}

/// `Rfc5280Profile` is the baseline exactly — no more, no less.
///
/// It makes no claim about what a certificate is for, so it carries
/// only the rules that hold for any certificate. Pinned because the
/// temptation is to add a useful-looking use-case lint to it, and the
/// profile's whole value is being the intersection.
#[test]
fn the_rfc5280_profile_is_exactly_the_baseline() {
    assert_eq!(ids(&Rfc5280Profile), baseline_ids());
}

/// No profile registers a CA/B Forum lint.
///
/// The baseline profiles here are RFC-only by intent: the SHA-1
/// prohibition, the RSA minimum key size and the SC-081 validity caps
/// live on `pkix_profiles_cabf`'s profiles. A `cabf.` id appearing here
/// would mean that split had quietly moved.
#[test]
fn no_baseline_profile_registers_a_cabf_lint() {
    for (name, profile) in all_profiles() {
        for id in ids(profile.as_ref()) {
            assert!(
                !id.starts_with("cabf."),
                "{name} registers {id}, but this crate's profiles are RFC-only"
            );
        }
    }
}

/// The mutually-exclusive use-case lints stay in their own profiles.
///
/// `Lint`'s rustdoc warns that a bundle mixing TLS-server and S/MIME
/// lints produces two contradictory `Error` findings on every leaf,
/// because no certificate satisfies both. Asserted from both sides.
#[test]
fn the_tls_and_smime_use_case_lints_do_not_mix() {
    let tls = ids(&BasicTlsProfile);
    let smime = ids(&BasicSmimeProfile);

    assert!(tls.iter().any(|i| i.starts_with("rfc9525.")));
    assert!(!tls.iter().any(|i| i.starts_with("rfc8551.")));
    assert!(!tls.iter().any(|i| i.starts_with("rfc9598.")));

    assert!(smime.iter().any(|i| i.starts_with("rfc9598.")));
    assert!(smime.iter().any(|i| i.starts_with("rfc8551.")));
    assert!(!smime.iter().any(|i| i.starts_with("rfc9525.")));

    // And neither carries the other's EKU rule. The S/MIME side is
    // asserted above by the `rfc8551.` prefix check. The TLS side has no
    // counterpart to name: `rfc5280.cert.eku.server_auth` used to be
    // that lint, and the citation audit deleted it because RFC 5280
    // §4.2.1.12 requires no EKU purpose -- the rule is CA/B Forum BR
    // §7.1.2.7.10's, and `no_baseline_profile_registers_a_cabf_lint`
    // above is what keeps it out of these profiles.
    assert!(
        !tls.iter().any(|i| i.contains(".eku.")),
        "BasicTlsProfile must carry no EKU lint: there is no RFC rule to \
         carry, and the forum's rule belongs to WebPkiProfile; got {:?}",
        tls.iter()
            .filter(|i| i.contains(".eku."))
            .collect::<Vec<_>>()
    );
}

/// `check_shape` is callable with every profile, which is the capability
/// six of the eight did not have.
///
/// Uses a real certificate so the call actually runs the lints rather
/// than merely type-checking. The verdict is not asserted — a
/// TLS-server fixture legitimately fails the S/MIME profile — only that
/// the call completes and returns findings either way, which is the
/// contract `check_shape` carries now that both arms are populated.
#[test]
fn check_shape_is_callable_with_every_profile() {
    use der::Decode as _;
    let cert = x509_cert::Certificate::from_der(include_bytes!(
        "../../pkix-path/tests/fixtures/policy-checks/webpki-self-signed-365d.der"
    ))
    .expect("fixture is valid DER");

    for (name, profile) in all_profiles() {
        let findings = match check_shape(&cert, SubjectKind::Leaf, 1_767_225_600, profile.as_ref())
        {
            Ok(f) | Err(f) => f,
        };
        assert!(
            !findings.is_empty(),
            "{name}: check_shape must run the lints and report findings on \
             both arms, not return an empty Ok"
        );
    }
}
