//! What `Error` and `IoFailure` say when something asks.
//!
//! Neither type's `Display` nor `Error::source` has a caller inside the
//! crate: loading returns an `Error` and rendering it is the consumer's
//! business. So none of these impls was exercised, and each fails
//! quietly in its own way -- a `Display` that writes nothing still
//! returns `Ok`, and a `source` that answers `None` still satisfies the
//! trait while breaking every chained report of the cause.
//!
//! The variants are built through the crate's public entry points
//! wherever one produces them, so the shapes here are the shapes a
//! caller actually receives.

use pkix_truststore::{Error, IoFailure, from_der, from_der_iter, from_pem};
use std::error::Error as _;
use std::io;

/// One of every `Error` variant, with how it was obtained.
fn every_variant() -> Vec<(&'static str, Error)> {
    // `Error::Io` is deliberately NOT behind the `fs` feature, so this
    // helper must be able to build it without a filesystem. Gating the
    // variant would have made the serde wire form depend on the feature
    // set: an `Error` serialized by an fs-enabled producer would fail to
    // deserialize in an fs-disabled consumer, which is exactly what
    // AGENTS.md non-negotiable #6's cross-process transfer rules out.
    // So the variant stays, and this constructs it directly.
    let io_err = Error::Io(IoFailure::from_io(&io::Error::new(
        io::ErrorKind::NotFound,
        "no such file or directory",
    )));
    // A `BEGIN` with no `END`, not merely an undecodable body between
    // intact boundaries. The latter stopped producing this variant when
    // the loader learned to tell doubt about one certificate from doubt
    // about the delimitation: an intact frame around garbage is now one
    // entry in `LoadedAnchors::rejected`. `Error::Pem` is still reached
    // by both of the cases that remain fatal, an unterminated block and
    // a block containing an embedded `BEGIN`; this uses the first.
    let pem_err =
        from_pem(b"-----BEGIN CERTIFICATE-----\nnot base64!\n").expect_err("undecodable PEM");
    let der_err = from_der(&[0x30, 0x01, 0xff]).expect_err("undecodable DER");
    let none = from_pem(b"no markers here").expect_err("no certificates");
    // A certificate whose critical `NameConstraints` cannot be parsed
    // cannot be a trust anchor, and `from_der` has no bundle to report it
    // in, so this is the entry point that produces the variant.
    let rejected = from_der(
        &std::fs::read("tests/fixtures/anchor-malformed-nc.der").expect("fixture missing"),
    )
    .expect_err("a malformed critical extension cannot be an anchor");
    vec![
        ("Io", io_err),
        ("Pem", pem_err),
        ("Der", der_err),
        ("NoCertificates", none),
        // Obtained from the API rather than built with a struct
        // expression. Both variants are `#[non_exhaustive]`, so a test
        // cannot construct them -- which is the point: what gets rendered
        // here is what a caller can actually be handed. The third entry is
        // the bad one, so the reported position is 2 and the non-zero
        // index is exercised.
        ("MalformedAnchor", {
            let good = std::fs::read("tests/fixtures/cert1.der").expect("fixture missing");
            let inputs: [&[u8]; 3] = [&good, &good, &[0x30, 0x01, 0xff]];
            from_der_iter(inputs).expect_err("the third entry is not a certificate")
        }),
        ("AnchorRejected", rejected),
    ]
}

/// Every variant renders something, and no two render the same thing.
///
/// An `Error` whose message is empty, or shared with another variant,
/// tells a caller nothing about why a trust store failed to load --
/// which is the one thing a deployment reads when its anchors do not
/// appear.
#[test]
fn every_error_variant_renders_a_distinct_message() {
    let variants = every_variant();
    let rendered: Vec<String> = variants.iter().map(|(_, e)| format!("{e}")).collect();
    for ((name, _), text) in variants.iter().zip(&rendered) {
        assert!(!text.is_empty(), "Error::{name} renders nothing");
    }
    for (i, a) in rendered.iter().enumerate() {
        for (j, b) in rendered.iter().enumerate().skip(i + 1) {
            assert_ne!(
                a, b,
                "Error::{} and Error::{} render the same message",
                variants[i].0, variants[j].0
            );
        }
    }
}

/// Every variant but `NoCertificates` exposes the cause it wraps.
///
/// `NoCertificates` is the only one with nothing underneath it: there is
/// no inner failure, the input simply held no certificate. The rest
/// carry one, and a `source` answering `None` drops it from every
/// chained report -- the position in `MalformedAnchor` survives in the
/// message, but the DER failure that explains it lives only in the
/// wrapped value.
#[test]
fn every_variant_with_a_cause_exposes_it() {
    for (name, err) in &every_variant() {
        let expected = *name != "NoCertificates";
        assert_eq!(
            err.source().is_some(),
            expected,
            "Error::{name} source presence"
        );
    }
}

/// `IoFailure` renders its message, which is the whole of what it holds
/// besides the kind.
///
/// `Error::Io`'s own rendering interpolates it, so an `IoFailure` that
/// rendered nothing would leave "i/o error: " and no cause.
#[test]
fn an_io_failure_renders_its_message() {
    let failure = IoFailure::from_io(&io::Error::new(
        io::ErrorKind::PermissionDenied,
        "anchors.pem: permission denied",
    ));
    assert_eq!(format!("{failure}"), failure.message);
    assert!(
        failure.message.contains("permission denied"),
        "the message carries the cause; got {}",
        failure.message
    );

    let wrapped = Error::Io(failure.clone());
    assert!(
        format!("{wrapped}").contains(&failure.message),
        "Error::Io interpolates it rather than discarding it"
    );
}
