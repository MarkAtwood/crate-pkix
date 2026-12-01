//! Private AIA `caIssuers` URI extraction for chain-build integration.
//!
//! Walks the `AuthorityInfoAccess` extension (RFC 5280 §4.2.2.1) on a
//! certificate, filters to `accessMethod = id-ad-caIssuers`
//! (1.3.6.1.5.5.7.48.2), and pulls out HTTP/HTTPS `UniformResourceIdentifier`
//! `GeneralName` values. Non-HTTP schemes (LDAP, FTP, file) and non-URI
//! `GeneralName` variants are silently dropped — only URIs an
//! [`AiaFetcher`](pkix_aia::AiaFetcher) might successfully resolve are
//! returned to the caller.
//!
//! This helper is intentionally narrower than
//! `pkix_revocation_http::extract_aia_http_urls`: it returns only the
//! `ca_issuers` partition (no OCSP responder URIs) and lives in this crate
//! rather than `pkix-revocation-http` so `pkix-chain` does not pull in a
//! transitive dependency on `pkix-revocation-http`'s HTTP transport. The
//! parsing logic is identical in shape; if a future refactor migrates the
//! shared helper into `pkix-aia` itself, this module dissolves into a
//! single-line re-export.

use der::{Decode, asn1::ObjectIdentifier};
use x509_cert::{
    Certificate,
    ext::pkix::{AuthorityInfoAccessSyntax, name::GeneralName},
};

/// `id-pe-authorityInfoAccess` — RFC 5280 §4.2.2.1.
const OID_AUTHORITY_INFO_ACCESS: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.1");

/// `id-ad-caIssuers` — RFC 5280 §4.2.2.1, the access method we care about
/// for chain reassembly. `id-ad-ocsp` (1.3.6.1.5.5.7.48.1) is owned by the
/// OCSP machinery and is silently skipped here.
const OID_AD_CA_ISSUERS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.2");

/// Return the `caIssuers` HTTP/HTTPS URIs present on `cert`'s
/// `AuthorityInfoAccess` extension, in the order they appear.
///
/// Yields nothing when the extension is absent, contains no caIssuers
/// access descriptions, or every caIssuers `GeneralName` has a non-HTTP
/// scheme. Malformed AIA extension values yield an empty result rather than
/// an error — a malformed AIA on the orphan cert is not itself a
/// chain-validation failure; the caller treats "no URIs to try" the same
/// way it treats "every fetch returned `FetchingDisabled`".
///
/// URIs excluded for their scheme are not lost: see
/// [`ca_issuers_unsupported_uris`], which the driver uses to say so.
pub(crate) fn ca_issuers_http_uris(cert: &Certificate) -> impl Iterator<Item = String> + use<> {
    ca_issuers_uris(cert, true)
}

/// Return the `caIssuers` URIs on `cert` that [`ca_issuers_http_uris`]
/// *excluded* for having a non-HTTP scheme, in the order they appear.
///
/// This exists so the exclusion can be reported rather than merely
/// happening. An `ldap://` caIssuers URI is common in enterprise PKI, and a
/// caller who has written an `AiaFetcher` that speaks LDAP would otherwise
/// see their fetcher constructed, never called, and the build fail with a
/// bare `NoPathFound` — with nothing anywhere saying that a URI was found
/// and then dropped. The driver turns the first of these into
/// [`AiaError::UriUnsupported`](pkix_aia::AiaError::UriUnsupported), which
/// names the URI and the fact that it was this crate, not the fetcher, that
/// declined it.
///
/// Reporting is all this does. Whether `pkix-chain` should be deciding
/// fetchability at all, rather than passing every URI to the fetcher and
/// letting it answer, is a separate question about the `AiaFetcher`
/// contract: the http-only filter is also what keeps a `file://` caIssuers
/// URI from reaching a fetcher that might honour it.
pub(crate) fn ca_issuers_unsupported_uris(
    cert: &Certificate,
) -> impl Iterator<Item = String> + use<> {
    ca_issuers_uris(cert, false)
}

/// Shared walk over `caIssuers` access descriptions.
///
/// `want_http` selects which side of the scheme test to yield. Both views
/// come from here so they cannot disagree about what counts as fetchable —
/// a URI is reported as excluded exactly when it was not offered.
fn ca_issuers_uris(cert: &Certificate, want_http: bool) -> impl Iterator<Item = String> + use<> {
    find_extension_value(cert, &OID_AUTHORITY_INFO_ACCESS)
        .and_then(|v| AuthorityInfoAccessSyntax::from_der(v).ok())
        .into_iter()
        .flat_map(move |aia| {
            aia.0.into_iter().filter_map(move |ad| {
                if ad.access_method != OID_AD_CA_ISSUERS {
                    return None;
                }
                if let GeneralName::UniformResourceIdentifier(uri) = ad.access_location {
                    let uri_str = uri.as_str();
                    if is_http_scheme(uri_str) == want_http {
                        return Some(uri_str.to_owned());
                    }
                }
                None
            })
        })
}

fn find_extension_value<'a>(cert: &'a Certificate, oid: &ObjectIdentifier) -> Option<&'a [u8]> {
    // The walk lives in `crate::find_extension`; this adds only the
    // "I want the bytes, not the Extension" projection, which is what
    // every caller in this module wants.
    crate::find_extension(cert, oid).map(|e| e.extn_value.as_bytes())
}

fn is_http_scheme(uri: &str) -> bool {
    // Cheap ASCII scheme check matching pkix-revocation-http's
    // `push_if_http_uri`. Treats only `http:` and `https:` as fetchable —
    // anything else (ldap:, ftp:, file:, …) is dropped on the floor before
    // we'd hand it to a fetcher.
    // `eq_ignore_ascii_case` is the comparison this needs; the previous
    // hand-rolled `map(to_ascii_lowercase).eq(..)` did the same work with
    // more to read and one more place for an off-by-one to hide.
    //
    // The length test stays strictly greater: a URI that is only the
    // scheme, `"http://"` with nothing after it, names no resource.
    let scheme_is = |prefix: &str| {
        uri.len() > prefix.len()
            && uri.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
    };
    scheme_is("http://") || scheme_is("https://")
}

/// The key under which two `caIssuers` URIs count as the same fetch.
///
/// RFC 3986 §6.2.2.1 makes the scheme and host case-insensitive and
/// leaves everything after the authority case-SENSITIVE, so this
/// lowercases exactly the first two and copies the rest through. A
/// server that distinguishes `/CA.p7c` from `/ca.p7c` is within its
/// rights and this must not merge them.
///
/// Only the key is normalised. The URI handed to the fetcher stays
/// byte-for-byte as the certificate wrote it, because that is what the
/// CA published and what its server is known to answer.
///
/// Every caller is downstream of [`is_http_scheme`], so the input always
/// begins `http://` or `https://` in some case and `"://"` is always
/// present. A string without it is returned unchanged, which keeps it
/// distinct from everything else rather than risking a merge.
pub(crate) fn uri_dedup_key(uri: &str) -> String {
    let Some(sep) = uri.find("://") else {
        return uri.to_owned();
    };
    let after_scheme = sep + 3;
    let rest = &uri[after_scheme..];
    // The authority ends at the first `/`, `?` or `#`; RFC 3986 §3.2.
    let authority_len = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let mut key = String::with_capacity(uri.len());
    key.push_str(&uri[..after_scheme].to_ascii_lowercase());
    key.push_str(&rest[..authority_len].to_ascii_lowercase());
    key.push_str(&rest[authority_len..]);
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Scheme and host case does not make a second fetch, but path case does.
    ///
    /// The first pair is the bug this was written for: `is_http_scheme`
    /// accepts `HTTP://` (asserted below), so both spellings used to reach
    /// a `HashSet<String>` keyed on the exact string and each burned one
    /// of `max_total_fetches`.
    #[test]
    fn dedup_key_folds_scheme_and_host_but_not_path() {
        // RFC 3986 §6.2.2.1: scheme and host are case-insensitive.
        assert_eq!(
            uri_dedup_key("HTTP://CA.EXAMPLE/i.der"),
            uri_dedup_key("http://ca.example/i.der"),
        );
        assert_eq!(
            uri_dedup_key("HtTpS://Ca.ExAmPlE:8080/i.der"),
            uri_dedup_key("https://ca.example:8080/i.der"),
        );
        // ... and the path is not, so these stay two fetches.
        assert_ne!(
            uri_dedup_key("http://ca.example/I.DER"),
            uri_dedup_key("http://ca.example/i.der"),
        );
        // A query and a fragment are after the authority, so also sensitive.
        assert_ne!(
            uri_dedup_key("http://ca.example/x?A=1"),
            uri_dedup_key("http://ca.example/x?a=1"),
        );
        // An authority-only URI has no path to preserve.
        assert_eq!(uri_dedup_key("HTTP://CA.EXAMPLE"), "http://ca.example");
    }

    /// The fetched URI is never the normalised one.
    #[test]
    fn dedup_key_does_not_rewrite_the_uri() {
        let published = "HTTP://CA.EXAMPLE/Issuer.p7c";
        assert_eq!(uri_dedup_key(published), "http://ca.example/Issuer.p7c");
        // The caller keeps `published` to fetch; only the key is folded.
        assert_ne!(uri_dedup_key(published), published);
    }

    #[test]
    fn http_scheme_accepts_http_and_https_case_insensitively() {
        assert!(is_http_scheme("http://ca.example/i.der"));
        assert!(is_http_scheme("HTTP://ca.example/i.der"));
        assert!(is_http_scheme("https://ca.example/i.der"));
        assert!(is_http_scheme("HTTPS://ca.example/i.der"));
        assert!(is_http_scheme("HtTpS://ca.example/i.der"));
    }

    #[test]
    fn http_scheme_rejects_non_http_schemes_and_garbage() {
        assert!(!is_http_scheme("ldap://ca.example/i.der"));
        assert!(!is_http_scheme("ftp://ca.example/i.der"));
        assert!(!is_http_scheme("file:///tmp/i.der"));
        assert!(!is_http_scheme(""));
        assert!(!is_http_scheme("http:")); // empty path
        assert!(!is_http_scheme("http:/x")); // single slash
        assert!(!is_http_scheme("notascheme"));
    }

    /// The scheme on its own names no resource, so the length test is
    /// strictly greater and the bare prefix is refused.
    ///
    /// The cases above all differ from the prefix in more than length --
    /// a wrong scheme, a missing slash, an empty string -- so none of them
    /// distinguishes `>` from `>=`, and a fetcher would have been handed a
    /// URI with nothing after the authority delimiter.
    #[test]
    fn http_scheme_rejects_the_bare_prefix() {
        assert!(!is_http_scheme("http://"));
        assert!(!is_http_scheme("https://"));
        assert!(!is_http_scheme("HTTPS://"));
        // One character further on is a URI, so this is the boundary and
        // not a blanket refusal of short inputs.
        assert!(is_http_scheme("http://x"));
    }
}
