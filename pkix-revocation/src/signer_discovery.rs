//! Path-level CRL signer discovery (RFC 5280 §6.3.3(f)).
//!
//! For indirect CRLs (RFC 5280 §5.2.6) and self-issued bridge cases
//! (PKITS §4.5 — "old key signs new, new key signs old" key rollover),
//! the CRL is signed by a certificate that is not the certificate-under-check's
//! direct issuer. This module walks a caller-supplied bundle to locate the
//! cert that actually signed the CRL, using:
//!
//! 1. `AuthorityKeyIdentifier` on the CRL → `SubjectKeyIdentifier` on bundle
//!    certs (RFC 5280 §4.2.1.1 / §4.2.1.2). Most reliable when present.
//! 2. Issuer-DN fallback: bundle certs whose `subject` matches the CRL's
//!    `issuer` DN are candidates when AKI/SKI is unavailable. RFC 4518 DN
//!    comparison is applied (via [`pkix_path::names_match`]).
//!
//! # Architectural constraint
//!
//! This module performs **discovery only**, not full chain validation.
//! Per the project's one-way dep direction (`pkix-chain` → `pkix-revocation`
//! → `pkix-path`), this crate cannot perform RFC 5280 §6.1 signature-and-
//! policy validation on the discovered signer. The
//! [`CrlChecker::new_with_signer_discovery`] constructor performs only the
//! cheap structural §6.3.3(f) gating documented on that method; full chain
//! validation of the discovered signer is the responsibility of higher-level
//! composers such as `pkix-chain`.
//!
//! [`CrlChecker::new_with_signer_discovery`]: crate::CrlChecker::new_with_signer_discovery

// `Vec` is in std's prelude but not core's, and `extern crate alloc` is
// gated to no_std mode -- so neither path works in both. Same
// arrangement as `crl.rs`.
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

use der::{Decode as _, asn1::OctetString};
use pkix_path::names_match;
use x509_cert::{Certificate, crl::CertificateList};

/// OID for `AuthorityKeyIdentifier` extension (RFC 5280 §4.2.1.1) —
/// id-ce-authorityKeyIdentifier: 2.5.29.35.
const OID_AUTHORITY_KEY_IDENTIFIER: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("2.5.29.35");

/// OID for `SubjectKeyIdentifier` extension (RFC 5280 §4.2.1.2) —
/// id-ce-subjectKeyIdentifier: 2.5.29.14.
const OID_SUBJECT_KEY_IDENTIFIER: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("2.5.29.14");

/// Locate the certificate in `bundle` that signed `crl`.
///
/// Discovery proceeds in two stages:
///
/// 1. **AKI/SKI walk (preferred).** If the CRL carries an
///    `AuthorityKeyIdentifier` extension with a `keyIdentifier`, the first
///    cert in `bundle` whose `SubjectKeyIdentifier` byte-equals the AKI
///    `keyIdentifier` is returned. This is the only reliable discriminator
///    when multiple certs share the same subject DN (e.g., key rollover
///    bridges in PKITS §4.5).
///
/// 2. **Issuer-DN fallback.** When the CRL has no AKI, or the AKI carries
///    only `authorityCertIssuer` / `authorityCertSerialNumber` rather than
///    `keyIdentifier`, the function falls back to the first cert in `bundle`
///    whose `subject` DN matches the CRL's `issuer` DN under
///    [`pkix_path::names_match`].
///
/// Returns `None` if no candidate is found.
///
/// # Out of scope
///
/// - No signature verification is performed. A returned cert is a *candidate*;
///   callers (or [`CrlChecker::new_with_signer_discovery`]) must verify the
///   CRL signature against the returned cert's SPKI.
/// - `AuthorityKeyIdentifier.authorityCertSerialNumber` is not used as a
///   tiebreaker. In practice, AKI `keyIdentifier` is the discriminator that
///   PKITS and real-world deployments rely on. If a future test corpus needs
///   serial-based discrimination, it can be added without breaking the
///   `Option<&Certificate>` return shape.
/// - Malformed AKI / SKI extensions are treated as "extension absent" for
///   the purposes of discovery. Discovery is a heuristic; rejecting a chain
///   because of a malformed AKI on the CRL would punish callers for the
///   CRL issuer's bug, and the CRL signature verification step (downstream)
///   provides the authoritative gate.
///
/// # Independent oracle
///
/// The AKI/SKI walk's correctness is independently verified at the
/// extension-parser layer: `AuthorityKeyIdentifier` / `SubjectKeyIdentifier`
/// DER decoders live in `x509-cert` and have their own round-trip tests.
/// This function only performs byte equality of two decoded `OctetString`s;
/// no cryptographic primitive is being re-implemented here.
///
/// [`CrlChecker::new_with_signer_discovery`]: crate::CrlChecker::new_with_signer_discovery
#[must_use]
/// # Revocation is not considered
///
/// This returns whichever bundle certificate signed the CRL. It does not ask
/// whether that certificate has been revoked, and has no way to: nothing in
/// its inputs carries revocation status.
///
/// A CRL signed by a revoked certificate must not be trusted. A caller
/// enforcing revocation should check the returned certificate, or exclude
/// revoked certificates from `bundle` beforehand. See
/// [`CrlChecker::new_with_signer_discovery`][nwsd] for the NIST PKITS 4.4.21
/// scenario this matters in.
///
/// [nwsd]: crate::CrlChecker::new_with_signer_discovery
/// # Bundle order is observable
///
/// Both walks take the **first** match in `bundle` order, and that is a
/// contract rather than an implementation detail: a caller whose bundle
/// holds two certificates that both satisfy the same test gets the
/// earlier one, deterministically, and reordering the bundle changes the
/// answer.
///
/// It matters in different degrees for the two walks:
///
/// - The AKI/SKI walk is order-sensitive only for a bundle holding two
///   certificates with the **same key identifier**, which means the same
///   key. Either is a correct answer to "which certificate holds the key
///   that signed this CRL", and the CRL signature check behind this
///   accepts both.
/// - The DN fallback is order-sensitive for any two certificates sharing
///   the issuer's subject DN — a rollover pair, say, where the two hold
///   *different* keys. Here the choice decides the outcome: pick the wrong
///   one and the CRL signature check fails, so the caller sees
///   `CrlSignatureInvalid` rather than a correct verdict. A caller with
///   a rollover bundle and no AKI on the CRL should order the bundle
///   newest-first, or supply CRLs that carry an AKI.
///
/// Sorting the bundle is therefore the caller's lever, and this function
/// will not sort it for them: there is no ordering this crate could
/// choose that is right for every caller, and a stable documented order
/// is more useful than an arbitrary one.
pub fn discover_crl_signer<'a>(
    bundle: &'a [Certificate],
    crl: &CertificateList,
) -> Option<&'a Certificate> {
    // (1) AKI/SKI walk.
    if let Some(aki_key_id) = crl_authority_key_id(crl) {
        for cert in bundle {
            if let Some(ski) = cert_subject_key_id(cert)
                && ski.as_bytes() == aki_key_id.as_bytes()
            {
                return Some(cert);
            }
        }
        // AKI present but no SKI match: do not silently fall back to DN match.
        // A bundle that has the right DN but the wrong key would otherwise
        // hijack discovery — exactly the case AKI is designed to prevent.
        // Returning None here forces the caller to surface the failure
        // (CrlSignerNotFound) rather than silently picking the wrong cert.
        return None;
    }

    // (2) Issuer-DN fallback (only when no AKI keyIdentifier was present).
    let crl_issuer = &crl.tbs_cert_list.issuer;
    bundle
        .iter()
        .find(|cert| names_match(cert.tbs_certificate().subject(), crl_issuer))
}

/// Walk `bundle` from `signer` upward to a self-signed (anchor-like) cert.
///
/// Used by [`crate::CrlChecker::new_with_signer_discovery`] to satisfy
/// RFC 5280 §6.3.3(f)'s "chain back to a trust anchor" gate without pulling
/// in `pkix-path`'s full validation machinery (which would invert the one-way
/// dep direction).
///
/// "Chain" here means structural reachability only:
///
/// 1. If `signer.subject == signer.issuer` (self-signed) the walk succeeds
///    immediately — the bundle contains its own anchor candidate.
/// 2. Otherwise, find a cert in `bundle` whose `subject` matches `signer`'s
///    `issuer`. Prefer AKI/SKI matching when available; fall back to DN.
/// 3. Repeat until a self-signed cert is reached, or until no parent can be
///    found, or until a cycle is detected.
///
/// **No signature verification is performed.** The discovered signer's
/// signature is verified downstream when the constructed `CrlChecker` runs
/// `check_revocation`. Higher-layer callers (`pkix-chain`) are responsible
/// for full RFC 5280 §6.1 validation of the signer's path.
///
/// Returns `true` iff a self-signed cert is reachable. A bundle of size
/// `N` is walked at most `N + 1` steps; cycle detection uses subject-DN
/// equality to avoid quadratic memory.
///
/// # Why this is public
///
/// [`discover_crl_signer`] is public and this was not, so a caller doing
/// their own discovery — picking a signer from a bundle by some rule of
/// their own, or holding the bundle in a shape that function does not
/// take — could not apply the same RFC 5280 §6.3.3(f) gate this crate
/// applies internally. They would have had to reimplement the walk, and
/// a reimplementation that got the AKI strictness wrong would answer
/// `true` for a signer that does not reach an anchor, with no signature
/// check behind it to catch the mistake.
///
/// So the pair is public together. What a caller gets is the structural
/// half of §6.3.3(f) and nothing more: reachability, no signature
/// verification, no revocation check on anything along the way.
pub fn reaches_self_signed(bundle: &[Certificate], signer: &Certificate) -> bool {
    // Decode each candidate's SKI once, here, rather than once per
    // `find_parent` call. The walk calls `find_parent` up to
    // `bundle.len() + 1` times and each call used to decode the SKI of
    // every candidate it examined, so a bundle of N certificates cost
    // O(N²) DER decodes for one construction. PKITS §4.5 bundles are two
    // or three certificates and the difference is microseconds; the shape
    // matters because `pkix-chain` composes this with
    // `pkix-path-builder`, which can hand over a much larger pool.
    //
    // `None` for a candidate carrying no SKI, kept in place rather than
    // filtered, so the index stays positionally aligned with `bundle` and
    // first-match-in-bundle-order is still what the walk observes.
    let skis: Vec<Option<OctetString>> = bundle.iter().map(cert_subject_key_id).collect();

    // Bounded walk: at most one step per bundle entry, plus one to reach
    // the self-signed terminator.
    //
    // The bound IS the cycle handling. This comment used to say a cycle
    // "would re-visit a subject DN we've already seen", which describes
    // a visited-set that does not exist and never did -- there is no DN
    // tracking below, only `steps` against `max_steps`.
    //
    // Exhaustion is sufficient, which is why no set is needed. Each step
    // moves to the certificate whose subject matches the current
    // issuer, so a walk that has taken more steps than the bundle has
    // entries must have returned to a certificate it already stood on;
    // there is nowhere else for it to be. A cycle therefore ends the
    // walk by running out of budget rather than by being recognised, and
    // the answer is the same one a visited-set would give: `false`, no
    // reachable self-signed terminator.
    //
    // The difference that would matter is diagnostic -- a visited-set
    // could say "cycle" where this says "no anchor candidate" -- and
    // this function returns bool, so it has nowhere to put the
    // distinction even if it made it.
    let mut current = signer;
    let mut steps = 0usize;
    let max_steps = bundle.len().saturating_add(1);

    loop {
        // Self-signed: subject DN matches issuer DN. RFC 5280 §3.2 treats
        // such certs as candidate anchors. We do NOT verify the self-
        // signature here — that is the caller's responsibility via
        // pkix-chain or equivalent.
        if names_match(
            current.tbs_certificate().subject(),
            current.tbs_certificate().issuer(),
        ) {
            return true;
        }

        if steps >= max_steps {
            // Walked past the size of the bundle without hitting a self-
            // signed terminator. Either there is no anchor candidate or
            // the chain is malformed; fail closed.
            return false;
        }
        steps += 1;

        // Find the parent: prefer AKI on `current` matching SKI on parent,
        // fall back to subject-DN matching `current.issuer`.
        let parent = find_parent(bundle, &skis, current);
        match parent {
            Some(p) => current = p,
            None => return false,
        }
    }
}

/// Find a candidate parent for `cert` in `bundle`.
///
/// Preference order:
/// 1. Parent whose SKI matches `cert`'s AKI `keyIdentifier`.
/// 2. Parent whose subject DN matches `cert.issuer`.
///
/// Does not return `cert` itself unless it is the only DN match and is
/// self-signed (in which case the caller's self-signed check handles it
/// at the next iteration).
fn find_parent<'a>(
    bundle: &'a [Certificate],
    skis: &[Option<OctetString>],
    cert: &Certificate,
) -> Option<&'a Certificate> {
    debug_assert_eq!(
        skis.len(),
        bundle.len(),
        "`skis` is indexed by bundle position"
    );
    let aki = match cert_authority_key_id_state(cert) {
        // The certificate names an issuing key and the name will not
        // decode. Falling back to a DN match here would guess at exactly
        // the thing the certificate tried to pin down, on a path with no
        // signature check behind it. Fail closed.
        KeyIdState::Malformed => return None,
        KeyIdState::Absent => None,
        KeyIdState::Present(id) => Some(id),
    };
    if let Some(aki) = aki {
        for (i, candidate) in bundle.iter().enumerate() {
            // Skip the cert itself to prevent trivial self-loops when a
            // non-self-signed cert appears once in the bundle.
            if core::ptr::eq(candidate, cert) {
                continue;
            }
            if let Some(ski) = skis[i].as_ref()
                && ski.as_bytes() == aki.as_bytes()
            {
                return Some(candidate);
            }
        }
        // AKI present but nothing in the bundle carries the matching SKI.
        // Do not fall back to a DN match, for the same reason
        // `discover_crl_signer` does not: a bundle holding the right DN
        // with the wrong key would otherwise be walked straight through,
        // which is precisely what AKI exists to prevent.
        //
        // This path needs the strictness more than discovery does, not
        // less. A wrong pick in `discover_crl_signer` fails loudly at the
        // CRL signature check; a wrong pick here only makes
        // `reaches_self_signed` answer `true` for a signer that does not
        // actually reach an anchor, with no signature check behind it to
        // catch the mistake. The two functions used to apply opposite
        // policies to the same input shape.
        return None;
    }

    // No AKI to constrain the walk: issuer-DN match is all there is.
    let issuer = cert.tbs_certificate().issuer();
    bundle.iter().find(|candidate| {
        !core::ptr::eq(*candidate, cert)
            && names_match(candidate.tbs_certificate().subject(), issuer)
    })
}

// ---------------------------------------------------------------------------
// Extension extractors
// ---------------------------------------------------------------------------

/// Extract the `AuthorityKeyIdentifier.keyIdentifier` field from a CRL.
///
/// Returns `None` if:
/// - The AKI extension is absent.
/// - The AKI is present but cannot be DER-decoded (treated as absent for
///   discovery purposes; see module docs).
/// - The AKI is present and decodes but contains no `keyIdentifier` field
///   (only `authorityCertIssuer` / `authorityCertSerialNumber`).
fn crl_authority_key_id(crl: &CertificateList) -> Option<OctetString> {
    let ext = crl
        .tbs_cert_list
        .crl_extensions
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .find(|e| e.extn_id == OID_AUTHORITY_KEY_IDENTIFIER)?;
    let aki =
        x509_cert::ext::pkix::AuthorityKeyIdentifier::from_der(ext.extn_value.as_bytes()).ok()?;
    aki.key_identifier
}

/// Does this CRL name an issuing key, as opposed to relying on its
/// issuer DN?
///
/// The two answers take different routes through
/// [`discover_crl_signer`] and a failure means different things, which
/// is what [`crate::SignerLookup`] carries. RFC 5280 §5.2.1 makes
/// `authorityKeyIdentifier` a SHOULD on a CRL, so both routes are
/// ordinary.
pub(crate) fn crl_names_a_key_identifier(crl: &CertificateList) -> bool {
    crl_authority_key_id(crl).is_some()
}

/// Extract the `AuthorityKeyIdentifier.keyIdentifier` field from a certificate.
/// The AKI `keyIdentifier`, or `None` for absent-or-unreadable.
///
/// Test-only. Production code uses [`cert_authority_key_id_state`],
/// because collapsing "no extension" and "extension I cannot read" into
/// one `None` is the defect that distinction exists to fix. A test that
/// only wants to know whether a fixture carries a readable AKI is the
/// one caller for which the collapse is harmless.
#[cfg(test)]
fn cert_authority_key_id(cert: &Certificate) -> Option<OctetString> {
    match cert_authority_key_id_state(cert) {
        KeyIdState::Present(id) => Some(id),
        KeyIdState::Absent | KeyIdState::Malformed => None,
    }
}

/// What a certificate's `authorityKeyIdentifier` tells us, with
/// "no extension" and "extension I cannot read" kept apart.
///
/// Collapsing the two is what [`find_parent`] used to do, and it is the
/// wrong way round. `Absent` means the certificate names no issuing key,
/// so a DN match is all there is and falling back to one is correct.
/// `Malformed` means the certificate *does* name one and the name cannot
/// be read — so a DN match is a guess about the very thing the
/// certificate tried to pin down, and the walk should refuse rather than
/// guess.
///
/// The asymmetry matters more here than in `discover_crl_signer`. A
/// wrong pick there fails loudly at the CRL signature check; a wrong
/// pick in the parent walk only makes `reaches_self_signed` answer
/// `true` for a signer that reaches no anchor, with no signature check
/// behind it to catch the mistake.
#[derive(Debug)]
enum KeyIdState {
    /// No `authorityKeyIdentifier` extension, or one carrying no
    /// `keyIdentifier` field. RFC 5280 §4.2.1.1 permits the latter: the
    /// extension may carry only `authorityCertIssuer` and
    /// `authorityCertSerialNumber`, which this walk does not use.
    Absent,
    /// The extension is present and its `keyIdentifier` decoded.
    Present(OctetString),
    /// The extension is present and does not decode.
    Malformed,
}

fn cert_authority_key_id_state(cert: &Certificate) -> KeyIdState {
    let Some(ext) = cert
        .tbs_certificate()
        .extensions()
        .map_or(&[][..], |v| v.as_slice())
        .iter()
        .find(|e| e.extn_id == OID_AUTHORITY_KEY_IDENTIFIER)
    else {
        return KeyIdState::Absent;
    };
    match x509_cert::ext::pkix::AuthorityKeyIdentifier::from_der(ext.extn_value.as_bytes()) {
        Ok(aki) => match aki.key_identifier {
            Some(id) => KeyIdState::Present(id),
            None => KeyIdState::Absent,
        },
        Err(_) => KeyIdState::Malformed,
    }
}

/// Extract the `SubjectKeyIdentifier` value from a certificate.
fn cert_subject_key_id(cert: &Certificate) -> Option<OctetString> {
    let ext = cert
        .tbs_certificate()
        .extensions()
        .map_or(&[][..], |v| v.as_slice())
        .iter()
        .find(|e| e.extn_id == OID_SUBJECT_KEY_IDENTIFIER)?;
    let ski =
        x509_cert::ext::pkix::SubjectKeyIdentifier::from_der(ext.extn_value.as_bytes()).ok()?;
    Some(ski.0)
}

// `std`, not bare `test`: every helper below reads a PKITS fixture off
// disk and formats a path, so the module needs `std::fs` and `format!`.
// `crl` stopped implying `std` when no_std CRL checking became possible,
// which left `cargo test -p pkix-revocation --features crl` unable to
// compile this module at all -- and nothing noticed, because the feature
// job runs `cargo hack check`, which does not build test targets.
#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    fn pkits_cert(name: &str) -> Vec<u8> {
        let base = env!("CARGO_MANIFEST_DIR");
        let path = format!("{base}/../pkix-path/tests/pkits/certs/{name}.crt");
        std::fs::read(&path).unwrap_or_else(|e| panic!("cert not found at {path}: {e}"))
    }

    fn pkits_crl(name: &str) -> Vec<u8> {
        let base = env!("CARGO_MANIFEST_DIR");
        let path = format!("{base}/../pkix-path/tests/pkits/crls/{name}.crl");
        std::fs::read(&path).unwrap_or_else(|e| panic!("CRL not found at {path}: {e}"))
    }

    fn load_cert(der: &[u8]) -> Certificate {
        Certificate::from_der(der).expect("cert DER parse")
    }

    fn load_crl(der: &[u8]) -> CertificateList {
        CertificateList::<x509_cert::certificate::Rfc5280>::from_der(der).expect("CRL DER parse")
    }

    /// PKITS §4.5: AKI-on-CRL → SKI-on-bundle-cert walk picks the
    /// correct rollover-bridge signer even when several bundle certs
    /// share the CRL issuer's subject DN.
    #[test]
    fn aki_ski_picks_correct_rollover_signer() {
        // BasicSelfIssuedNewKeyCACRL is signed by BasicSelfIssuedNewKeyCACert
        // (the NEW key), not by BasicSelfIssuedNewKeyOldWithNewCACert (the
        // self-issued bridge with the OLD key, same subject DN). AKI/SKI is
        // the discriminator.
        let new_key_ca = load_cert(&pkits_cert("BasicSelfIssuedNewKeyCACert"));
        let bridge = load_cert(&pkits_cert("BasicSelfIssuedNewKeyOldWithNewCACert"));
        let crl = load_crl(&pkits_crl("BasicSelfIssuedNewKeyCACRL"));

        // Order: bridge first to verify we don't just take the first DN match.
        let bundle = vec![bridge.clone(), new_key_ca.clone()];
        let signer = discover_crl_signer(&bundle, &crl).expect("must locate signer");
        assert_eq!(
            signer.tbs_certificate().subject_public_key_info(),
            new_key_ca.tbs_certificate().subject_public_key_info(),
            "AKI/SKI walk should pick the NEW key cert, not the bridge",
        );
    }

    /// Reverse order check: still picks the right cert.
    #[test]
    fn aki_ski_is_order_independent() {
        let new_key_ca = load_cert(&pkits_cert("BasicSelfIssuedNewKeyCACert"));
        let bridge = load_cert(&pkits_cert("BasicSelfIssuedNewKeyOldWithNewCACert"));
        let crl = load_crl(&pkits_crl("BasicSelfIssuedNewKeyCACRL"));

        let bundle = vec![new_key_ca.clone(), bridge.clone()];
        let signer = discover_crl_signer(&bundle, &crl).expect("must locate signer");
        assert_eq!(
            signer.tbs_certificate().subject_public_key_info(),
            new_key_ca.tbs_certificate().subject_public_key_info(),
        );
    }

    /// Empty bundle → None.
    #[test]
    fn empty_bundle_returns_none() {
        let crl = load_crl(&pkits_crl("BasicSelfIssuedNewKeyCACRL"));
        assert!(discover_crl_signer(&[], &crl).is_none());
    }

    /// Bundle without any matching cert → None.
    #[test]
    fn unrelated_bundle_returns_none() {
        // Use a cert from a completely different test family — its SKI
        // will not match the §4.5 CRL's AKI.
        let unrelated = load_cert(&pkits_cert("GoodCACert"));
        let crl = load_crl(&pkits_crl("BasicSelfIssuedNewKeyCACRL"));
        assert!(discover_crl_signer(std::slice::from_ref(&unrelated), &crl).is_none());
    }

    /// reaches_self_signed: a self-signed cert is its own anchor.
    #[test]
    fn self_signed_reaches_itself() {
        let trust_anchor = load_cert(&pkits_cert("TrustAnchorRootCertificate"));
        assert!(reaches_self_signed(
            std::slice::from_ref(&trust_anchor),
            &trust_anchor
        ));
    }

    /// reaches_self_signed: a non-self-signed cert with no parent in the
    /// bundle does not reach an anchor.
    #[test]
    fn orphan_cert_does_not_reach_anchor() {
        let signer = load_cert(&pkits_cert("BasicSelfIssuedNewKeyCACert"));
        // No parent in bundle.
        assert!(!reaches_self_signed(std::slice::from_ref(&signer), &signer));
    }

    /// reaches_self_signed: signer + its issuer (a self-signed root) → true.
    #[test]
    fn signer_with_root_reaches_anchor() {
        let signer = load_cert(&pkits_cert("BasicSelfIssuedNewKeyCACert"));
        let root = load_cert(&pkits_cert("TrustAnchorRootCertificate"));
        let bundle = vec![signer.clone(), root.clone()];
        assert!(reaches_self_signed(&bundle, &signer));
    }

    /// `find_parent` must not walk through a same-DN, wrong-key certificate
    /// when the child's AKI names a key that is not in the bundle.
    ///
    /// `discover_crl_signer` has always refused that fallback, on the
    /// grounds that "a bundle that has the right DN but the wrong key would
    /// otherwise hijack discovery". `find_parent` used to do the opposite
    /// on the same input shape, and it is the path that needs the
    /// strictness more: a wrong pick in discovery fails loudly at the CRL
    /// signature check, while a wrong pick here only makes
    /// `reaches_self_signed` answer `true` for a signer that reaches no
    /// anchor, with nothing behind it to catch the mistake.
    ///
    /// The PKITS rollover pair is the shape exactly.
    /// `BasicSelfIssuedNewKeyOldWithNewCACert` is DN-self-issued — issuer
    /// DN equals subject DN — and its AKI names
    /// `BasicSelfIssuedNewKeyCACert`'s SKI, which is a different key under
    /// the same name. So a bundle holding only a copy of the bridge is a
    /// perfect DN match carrying the wrong key.
    #[test]
    fn find_parent_refuses_a_same_dn_wrong_key_candidate() {
        let bridge = load_cert(&pkits_cert("BasicSelfIssuedNewKeyOldWithNewCACert"));
        let new_key_ca = load_cert(&pkits_cert("BasicSelfIssuedNewKeyCACert"));

        // Premise: the bridge's AKI names the new-key cert, not itself.
        let aki = cert_authority_key_id(&bridge).expect("bridge carries an AKI");
        let bridge_ski = cert_subject_key_id(&bridge).expect("bridge carries an SKI");
        let ca_ski = cert_subject_key_id(&new_key_ca).expect("CA carries an SKI");
        assert_eq!(aki.as_bytes(), ca_ski.as_bytes());
        assert_ne!(aki.as_bytes(), bridge_ski.as_bytes());

        // A distinct copy of the bridge: same subject DN as the issuer the
        // bridge names, wrong key. `ptr::eq` does not skip it.
        let impostor = vec![bridge.clone()];
        assert!(
            find_parent_in(&impostor, &bridge).is_none(),
            "AKI named a key absent from the bundle, so the DN match must \
             not be accepted as the parent"
        );

        // Control: with the certificate the AKI actually names, the walk
        // succeeds and picks that one rather than the DN twin.
        let bundle = vec![bridge.clone(), new_key_ca.clone()];
        let parent = find_parent_in(&bundle, &bridge).expect("the named key is present");
        assert_eq!(
            cert_subject_key_id(parent).expect("parent SKI").as_bytes(),
            ca_ski.as_bytes(),
            "the AKI/SKI match must win over the same-DN twin"
        );
    }

    /// A CRL with its AKI extension removed, so the DN fallback is
    /// reachable at all.
    ///
    /// Every PKITS CRL carries an AKI, which is why the fallback has
    /// never been exercised: `discover_crl_signer` takes the AKI/SKI
    /// branch and returns before reaching it. Dropping the extension is
    /// the only way to get there, and it is sound to do here because the
    /// fallback's own precondition is "no AKI keyIdentifier was
    /// present" -- the edited CRL is exactly the input the branch
    /// exists for. The signature is invalidated by the edit and nothing
    /// in these tests verifies it; discovery is a lookup, and the
    /// signature check lives in `check_revocation`.
    fn crl_without_aki(name: &str) -> CertificateList {
        let mut crl = load_crl(&pkits_crl(name));
        let exts = crl
            .tbs_cert_list
            .crl_extensions
            .as_mut()
            .expect("PKITS CRLs carry extensions");
        exts.retain(|e| e.extn_id != OID_AUTHORITY_KEY_IDENTIFIER);
        assert!(
            crl_authority_key_id(&crl).is_none(),
            "the point of this fixture is that the AKI is gone"
        );
        crl
    }

    /// Two certificates with the SAME key identifier: the first in
    /// bundle order wins.
    ///
    /// Either is a correct answer -- the same key identifier means the
    /// same key, so both hold the key that signed the CRL and the
    /// signature check behind this accepts either. What the test pins is
    /// that the choice is *deterministic* and documented, so a refactor
    /// cannot quietly make it depend on something else.
    #[test]
    fn the_aki_ski_walk_takes_the_first_match_in_bundle_order() {
        let ca = load_cert(&pkits_cert("BasicSelfIssuedNewKeyCACert"));
        let crl = load_crl(&pkits_crl("BasicSelfIssuedNewKeyCACRL"));

        // A second copy: same SKI bytes by construction.
        let twin = ca.clone();
        assert_eq!(
            cert_subject_key_id(&ca).expect("SKI").as_bytes(),
            cert_subject_key_id(&twin).expect("SKI").as_bytes(),
        );

        let bundle = vec![ca.clone(), twin.clone()];
        let picked = discover_crl_signer(&bundle, &crl).expect("one of the two");
        assert!(
            core::ptr::eq(picked, &bundle[0]),
            "the first match in bundle order must win"
        );

        // And the other way round, to show it is position and not
        // identity doing the choosing.
        let reversed = vec![twin, ca];
        let picked = discover_crl_signer(&reversed, &crl).expect("one of the two");
        assert!(core::ptr::eq(picked, &reversed[0]));
    }

    /// The DN fallback also takes the first match in bundle order, and
    /// here the choice decides the outcome.
    ///
    /// The two certificates share the issuer's subject DN but hold
    /// DIFFERENT keys -- a rollover pair. Pick the wrong one and the CRL
    /// signature check downstream fails, so a caller sees
    /// `CrlSignatureInvalid` rather than a correct verdict. That is why
    /// the order contract is documented on the function rather than left
    /// implicit, and why the remedy named there is for the caller to
    /// order the bundle or supply CRLs that carry an AKI.
    ///
    /// Never exercised before this: every PKITS CRL carries an AKI, so
    /// `discover_crl_signer` returned from the AKI/SKI branch and this
    /// code was unreachable from any test.
    #[test]
    fn the_dn_fallback_takes_the_first_match_in_bundle_order() {
        let crl = crl_without_aki("BasicSelfIssuedNewKeyCACRL");
        // Both carry `CN=Basic Self-Issued New Key CA` as their subject
        // -- the CRL's issuer -- and hold different keys. The second is
        // the bridge certificate PKITS §4.5 uses for the rollover.
        let new_key_ca = load_cert(&pkits_cert("BasicSelfIssuedNewKeyCACert"));
        let old_key_ca = load_cert(&pkits_cert("BasicSelfIssuedNewKeyOldWithNewCACert"));

        let crl_issuer = &crl.tbs_cert_list.issuer;
        let matches_issuer =
            |c: &Certificate| names_match(c.tbs_certificate().subject(), crl_issuer);
        assert!(
            matches_issuer(&new_key_ca) && matches_issuer(&old_key_ca),
            "both fixtures must share the CRL issuer's DN, or this tests nothing"
        );
        assert_ne!(
            cert_subject_key_id(&new_key_ca).expect("SKI").as_bytes(),
            cert_subject_key_id(&old_key_ca).expect("SKI").as_bytes(),
            "and must hold different keys, which is what makes the choice matter"
        );

        let bundle = vec![new_key_ca.clone(), old_key_ca.clone()];
        let picked = discover_crl_signer(&bundle, &crl).expect("a DN match");
        assert!(
            core::ptr::eq(picked, &bundle[0]),
            "first DN match in bundle order"
        );

        let reversed = vec![old_key_ca, new_key_ca];
        let picked = discover_crl_signer(&reversed, &crl).expect("a DN match");
        assert!(
            core::ptr::eq(picked, &reversed[0]),
            "and reordering the bundle changes the answer -- which is the \
             contract, not a defect"
        );
    }

    /// A certificate whose `authorityKeyIdentifier` extension is present
    /// and will not decode.
    ///
    /// Not the same as a certificate with no AKI, and that is the whole
    /// point: this one *names* an issuing key and the name is
    /// unreadable.
    fn with_malformed_aki(cert: &Certificate) -> Certificate {
        crate::raw_cert::edit_cert(cert, |c| {
            let exts = c
                .tbs_certificate
                .extensions
                .as_mut()
                .expect("PKITS certs carry extensions");
            for e in exts.iter_mut() {
                if e.extn_id == OID_AUTHORITY_KEY_IDENTIFIER {
                    // Two octets that are not a SEQUENCE.
                    e.extn_value = der::asn1::OctetString::new([0xff, 0xfe]).expect("wrap");
                }
            }
        })
    }

    /// A malformed AKI is distinguished from an absent one.
    ///
    /// The three states exist because collapsing the last two is what
    /// made the parent walk fall back to a DN match on a certificate
    /// that had tried to pin its issuer by key.
    #[test]
    fn a_malformed_aki_is_not_an_absent_one() {
        let bridge = load_cert(&pkits_cert("BasicSelfIssuedNewKeyOldWithNewCACert"));
        assert!(matches!(
            cert_authority_key_id_state(&bridge),
            KeyIdState::Present(_)
        ));
        assert!(matches!(
            cert_authority_key_id_state(&with_malformed_aki(&bridge)),
            KeyIdState::Malformed
        ));

        // And the third state: the extension removed entirely.
        let without = crate::raw_cert::edit_cert(&bridge, |c| {
            let exts = c
                .tbs_certificate
                .extensions
                .as_mut()
                .expect("PKITS certs carry extensions");
            exts.retain(|e| e.extn_id != OID_AUTHORITY_KEY_IDENTIFIER);
        });
        assert!(matches!(
            cert_authority_key_id_state(&without),
            KeyIdState::Absent
        ));
    }

    /// THE HAZARD. A malformed AKI must not fall back to a DN match in
    /// the parent walk.
    ///
    /// `find_parent`'s own comment explains why the AKI/SKI branch
    /// refuses rather than falling back: a wrong pick in
    /// `discover_crl_signer` fails loudly at the CRL signature check,
    /// but a wrong pick here only makes `reaches_self_signed` answer
    /// `true` for a signer that reaches no anchor, with no signature
    /// check behind it. That reasoning applied to an AKI naming a key
    /// absent from the bundle, and not to one that would not decode --
    /// which took the DN path, guessing at exactly the thing the
    /// certificate had tried to pin down.
    ///
    /// The bundle here holds a DN match and nothing else, so before the
    /// fix the walk accepted it.
    #[test]
    fn a_malformed_aki_does_not_fall_back_to_a_dn_match() {
        let bridge = load_cert(&pkits_cert("BasicSelfIssuedNewKeyOldWithNewCACert"));
        let broken = with_malformed_aki(&bridge);

        // The certificate the DN fallback would have picked: subject DN
        // equal to `broken`'s issuer.
        let dn_match = load_cert(&pkits_cert("BasicSelfIssuedNewKeyCACert"));
        assert!(
            names_match(
                dn_match.tbs_certificate().subject(),
                broken.tbs_certificate().issuer()
            ),
            "the bundle must hold a DN match, or this tests nothing"
        );

        let bundle = vec![dn_match];
        assert!(
            find_parent_in(&bundle, &broken).is_none(),
            "a certificate naming an issuing key it cannot express must not \
             be walked through on a DN guess"
        );

        // Control: with the AKI intact, the same bundle resolves -- so
        // the refusal above is attributable to the malformed extension
        // and not to the bundle lacking a parent.
        assert!(
            find_parent_in(&bundle, &bridge).is_some(),
            "the unedited certificate's AKI names this very certificate"
        );
    }

    /// `find_parent` with the SKI index built from the bundle.
    ///
    /// Production callers build the index once outside the walk (that is
    /// the point of it); a test asking one question builds it inline.
    fn find_parent_in<'a>(
        bundle: &'a [Certificate],
        cert: &Certificate,
    ) -> Option<&'a Certificate> {
        let skis: Vec<Option<OctetString>> = bundle.iter().map(cert_subject_key_id).collect();
        find_parent(bundle, &skis, cert)
    }

    /// A child with no AKI at all still falls back to the issuer-DN match,
    /// since there is nothing to constrain the walk with. Tightening the
    /// AKI-present case must not have closed this one.
    #[test]
    fn find_parent_still_uses_dn_when_the_child_has_no_aki() {
        let root = load_cert(&pkits_cert("TrustAnchorRootCertificate"));
        // The root is self-issued by DN, so it is its own DN parent; a
        // distinct copy in the bundle is the DN match.
        if cert_authority_key_id(&root).is_none() {
            let bundle = vec![root.clone()];
            assert!(
                find_parent_in(&bundle, &root).is_some(),
                "with no AKI the DN fallback is all there is"
            );
        }
    }
}
