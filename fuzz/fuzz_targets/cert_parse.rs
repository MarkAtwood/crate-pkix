//! `Certificate::from_der` and then the whole of `validate_path`.
//!
//! The deepest of the targets: a parse that succeeds runs on into path
//! validation against a fixed anchor, which is where the guards against
//! superlinear work live. Signature checking is stubbed out so the
//! fuzzer can get that far; see `pkix_fuzz`'s module documentation.
//!
//! The input is read as a *concatenation* of certificates rather than
//! as one, so the chain can hold several. At one certificate it could
//! not reach `check_inputs`' pairwise duplicate scan at all -- the
//! inner loop starts at `i + 1` -- which is half the reason this target
//! exists.
//!
//! Concatenation rather than splitting the buffer, because the corpus
//! is seeded with whole certificates: cutting one in half leaves
//! neither side decodable, and the seeds stop earning their keep.
//! Measured, on this corpus: splitting dropped coverage from 2614 to
//! 1661. Appending a second certificate is also a mutation libFuzzer
//! can discover, while reassembling two halves of a split is not.
//!
//! `validate_path`'s chain-length bound stays out of reach either way
//! -- it trips above `max_chain_certs`, which no plausible mutation of
//! a seed will build -- so this target does not claim it.
#![no_main]

use std::sync::OnceLock;

use der::{Decode as _, Reader as _, SliceReader};
use libfuzzer_sys::fuzz_target;
use pkix_fuzz::{AcceptAll, NOW};
use pkix_path::{ValidationPolicy, validate_path};
use pkix_truststore::TrustAnchor;
use x509_cert::Certificate;

/// PKITS' own root, so a seeded corpus entry chains to something.
const ROOT_DER: &[u8] =
    include_bytes!("../../pkix-path/tests/pkits/certs/TrustAnchorRootCertificate.crt");

fn anchors() -> &'static [TrustAnchor] {
    static ANCHORS: OnceLock<Vec<TrustAnchor>> = OnceLock::new();
    ANCHORS.get_or_init(|| match pkix_truststore::from_der(ROOT_DER) {
        Ok(anchor) => vec![anchor],
        // An unusable anchor would make every iteration fail the same
        // way, which is a silently useless target rather than a crash.
        Err(e) => panic!("the vendored PKITS root should load as an anchor: {e}"),
    })
}

/// How many certificates to take from one input.
///
/// `max_chain_certs` is far above anything a mutated seed reaches, so
/// this is a bound on the fuzzer's own time rather than a reflection of
/// the validator's limit: a pathological input should not spend the
/// budget decoding.
const MAX_CERTS: usize = 8;

fuzz_target!(|data: &[u8]| {
    let Ok(mut reader) = SliceReader::new(data) else {
        return;
    };

    let mut chain = Vec::new();
    while !reader.is_finished() && chain.len() < MAX_CERTS {
        match Certificate::decode(&mut reader) {
            Ok(cert) => chain.push(cert),
            // Trailing bytes that are not a certificate are ordinary:
            // take what was read and validate that.
            Err(_) => break,
        }
    }
    if chain.is_empty() {
        return;
    }

    let policy = ValidationPolicy::new(NOW);
    let _ = validate_path(&chain, anchors(), &policy, &AcceptAll);
});
