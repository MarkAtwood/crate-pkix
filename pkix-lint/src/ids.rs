//! Lint ids that have been retired, and the ids that replaced them.
//!
//! A lint id is not decoration. [`DeviationStore`] keys on it: an
//! operator who has accepted a finding writes that id into a deviation,
//! and the store matches it against the id the lint reports. So renaming
//! a lint is not a cosmetic change — without the table here, the rename
//! silently stops the operator's deviation from matching, their accepted
//! finding comes back as actionable, and nothing says why.
//!
//! [`canonical_lint_id`] closes that. [`DeviationStore`]'s lookups run
//! both sides of every comparison through it, so a deviation written
//! against a retired id keeps matching the lint that replaced it, and a
//! deviation written against the current id matches too.
//!
//! [`DeviationStore`]: crate::deviation::DeviationStore
//!
//! # This does not make renames free
//!
//! It makes them survivable. A retired id stays in the table
//! permanently, because the operator config that names it may outlive
//! anything in this workspace; the table only grows. Two further things
//! the mechanism cannot do:
//!
//! - It cannot tell an operator their id is stale. Nothing warns; the
//!   deviation simply keeps working. A tool that wants to rewrite config
//!   can walk [`RETIRED_LINT_IDS`] and do it.
//! - It cannot resolve a chain. The table maps a retired id to its
//!   replacement directly, and [`canonical_lint_id`] follows one hop
//!   only. If an id is retired twice, its first entry must be updated to
//!   point at the final id rather than at the intermediate one, and the
//!   test below enforces that.
//!
//! # Why CA/B Forum ids are in a `pkix-lint` table
//!
//! `cabf.br.tls.*` lints live in `pkix-lint-cabf`, which depends on this
//! crate. [`DeviationStore`] is here, so this is the only place that can
//! see every id a store might be asked about. The alternative —
//! a registration API each lint crate calls — buys nothing: the set of
//! retired ids is known at compile time and is small.

/// Every lint id this workspace has retired, paired with the id that
/// replaced it.
///
/// Sorted by retired id. Entries are permanent: removing one breaks the
/// operator config that the entry exists to keep working.
///
/// All of these were retired at once, under PKIX-9kag's follow-up
/// naming pass. Until then the ids had been coined one lint at a time
/// and had drifted into three inconsistencies — an extension named in
/// full where its siblings used the standard short name, a rule segment
/// written as a sentence where its siblings used a noun phrase, and one
/// id missing a segment altogether. Two of the eleven were not merely
/// inconsistent: `cabf.br.tls.rsa.min_key_size` named one requirement
/// after the lint had been widened to check two, and
/// `rfc5280.cert.signature_algorithm_match` had three segments where
/// every other id has four.
pub static RETIRED_LINT_IDS: &[(&str, &str)] = &[
    (
        "cabf.br.tls.aki.root_fields",
        "cabf.br.tls.aki.root_profile",
    ),
    (
        "cabf.br.tls.alg.sha1_prohibited",
        "cabf.br.tls.signature.sha1_prohibited",
    ),
    (
        "cabf.br.tls.rsa.min_key_size",
        "cabf.br.tls.spki.rsa_key_size",
    ),
    // Retired twice. PKIX-9kag renamed it to `rfc5280.cert.bc.leaf_not_ca`;
    // the citation audit then found RFC 5280 states no such rule and moved
    // the lint to `pkix-lint-cabf`. Points at the final id, not the
    // intermediate one, because `canonical_lint_id` resolves one hop.
    (
        "rfc5280.cert.bc.ca_false_for_leaf",
        "cabf.br.tls.bc.subscriber_ca_flag",
    ),
    (
        "rfc5280.cert.bc.leaf_not_ca",
        "cabf.br.tls.bc.subscriber_ca_flag",
    ),
    // Also retired twice, same audit. RFC 5280 §4.2.1.12 requires no EKU
    // purpose, so this aliases to the CA/B Forum lint that always carried
    // the real citation.
    (
        "rfc5280.cert.eku.server_auth",
        "cabf.br.tls.eku.server_auth",
    ),
    (
        "rfc5280.cert.eku.server_auth_required",
        "cabf.br.tls.eku.server_auth",
    ),
    (
        "rfc5280.cert.keyusage.keycertsign_requires_ca",
        "rfc5280.cert.ku.keycertsign_ca_only",
    ),
    // The ids said RFC 5280; every other spec field on both lints said
    // RFC 9608, which is the document that defines the extension and
    // states both rules.
    (
        "rfc5280.cert.no_rev_avail.encoding",
        "rfc9608.cert.no_rev_avail.encoding",
    ),
    (
        "rfc5280.cert.no_rev_avail.exclusive",
        "rfc9608.cert.no_rev_avail.exclusive",
    ),
    (
        "rfc5280.cert.signature_algorithm_match",
        "rfc5280.cert.signature.algorithm_match",
    ),
    // PKIX-vmur retired two documents, so the four ids below point past
    // the names they had under them. Each maps straight to its current
    // id rather than to the intermediate one it was renamed to in
    // PKIX-9vnx: `canonical_lint_id` resolves one hop, and the test
    // below refuses a chain.
    (
        "rfc6125.cert.san.dns_or_ip",
        "rfc9525.cert.san.identifier_required",
    ),
    (
        "rfc6125.cert.san.tls_server_dns_or_ip_required",
        "rfc9525.cert.san.identifier_required",
    ),
    // The equivalence rule these two named is in neither RFC 8398 nor
    // RFC 9598, and RFC 9598 section 5 says the two name forms "will
    // never match", so there is no successor that means the same thing.
    // They alias to the nearest real requirement on the same name form
    // -- a non-ASCII Local-part -- which is the `Error` verdict an
    // operator's recorded deviation was most likely suppressing.
    ("rfc8398.cert.san.mailbox", "rfc8550.cert.san.mailbox"),
    (
        "rfc8398.cert.san.mailbox_equivalence",
        "rfc9598.cert.san.mailbox_local_part",
    ),
    (
        "rfc8398.cert.san.smime_mailbox_equivalent",
        "rfc9598.cert.san.mailbox_local_part",
    ),
    (
        "rfc8398.cert.san.smime_mailbox_required",
        "rfc8550.cert.san.mailbox",
    ),
    (
        "rfc8551.cert.eku.email_protection_required",
        "rfc8551.cert.eku.email_protection",
    ),
    // The rule is RFC 8550 §3's -- "the email address SHOULD be in the
    // subjectAltName extension" -- which is what this lint's citation,
    // section id and URL all already named. The id had followed RFC 8398's
    // obsoletion by RFC 9598 instead, but 9598 defines the name form, not
    // the requirement to carry one.
    ("rfc9598.cert.san.mailbox", "rfc8550.cert.san.mailbox"),
];

/// Resolve `id` to the current id for the lint it names.
///
/// Returns `id` unchanged when it is not retired, which covers every
/// current id and every id this workspace has never shipped — an id
/// from another vendor's lint set passes through untouched rather than
/// being rejected, because a [`DeviationStore`] may legitimately hold
/// deviations for lints this workspace does not implement.
///
/// [`DeviationStore`]: crate::deviation::DeviationStore
///
/// # Examples
///
/// ```
/// use pkix_lint::ids::canonical_lint_id;
///
/// // A retired id resolves to its replacement.
/// assert_eq!(
///     canonical_lint_id("cabf.br.tls.rsa.min_key_size"),
///     "cabf.br.tls.spki.rsa_key_size"
/// );
///
/// // A current id, and an id from elsewhere, pass through.
/// assert_eq!(
///     canonical_lint_id("rfc5280.cert.nc.ca_only"),
///     "rfc5280.cert.nc.ca_only"
/// );
/// assert_eq!(canonical_lint_id("e_some_zlint_rule"), "e_some_zlint_rule");
/// ```
#[must_use]
pub fn canonical_lint_id(id: &str) -> &str {
    RETIRED_LINT_IDS
        .iter()
        .find(|(retired, _current)| *retired == id)
        .map_or(id, |(_retired, current)| current)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A retired id must not map to another retired id.
    ///
    /// [`canonical_lint_id`] follows one hop, so a two-hop chain would
    /// leave a deviation written against the oldest id resolving to an
    /// id no lint reports — the silent failure the table exists to
    /// prevent, reintroduced by the table itself. Retiring an id a
    /// second time means rewriting its first entry's target, not adding
    /// a second entry.
    #[test]
    fn no_retired_id_maps_to_another_retired_id() {
        for (retired, current) in RETIRED_LINT_IDS {
            assert_eq!(
                canonical_lint_id(current),
                *current,
                "{retired} maps to {current}, which is itself retired; \
                 point {retired} at the final id instead"
            );
        }
    }

    /// Sorted by retired id, and no id retired twice. Both so that a
    /// reader can find an entry and a merge cannot quietly produce two
    /// answers for one id.
    #[test]
    fn the_table_is_sorted_and_has_no_duplicates() {
        let retired: Vec<&str> = RETIRED_LINT_IDS.iter().map(|(r, _c)| *r).collect();
        let mut sorted = retired.clone();
        sorted.sort_unstable();
        assert_eq!(
            retired, sorted,
            "RETIRED_LINT_IDS must be sorted by retired id"
        );
        sorted.dedup();
        assert_eq!(sorted.len(), retired.len(), "an id is retired twice");
    }

    /// Nothing maps to itself. An entry whose two halves are equal is a
    /// copy-paste that makes the table look like it is doing something.
    #[test]
    fn nothing_maps_to_itself() {
        for (retired, current) in RETIRED_LINT_IDS {
            assert_ne!(retired, current);
        }
    }
}
