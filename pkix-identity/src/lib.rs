#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![warn(missing_docs, rust_2018_idioms)]

//! Cert-side identity matching: does this leaf certificate authorize this
//! name?
//!
//! This crate answers identity-binding questions for already-parsed
//! `x509-cert` [`Certificate`] values:
//!
//! - **DNS hostname** binding per RFC 6125 §6.4 (TLS server identity).
//! - **IP literal** binding (IPv4/IPv6 byte-equal SAN entry).
//! - **Mailbox** binding per RFC 5280 §4.2.1.6 and RFC 8398
//!   (S/MIME signer/recipient identity).
//!
//! It is pure: no chain context, no trust anchors, no revocation, no I/O.
//!
//! # Relationship to other workspace crates
//!
//! Identity matching is reused by several callers and split out so each
//! gets a focused dep:
//!
//! - [`pkix-chain`] composes path validation + identity matching in its
//!   `verify_tls_server` / `verify_smime_signer` wrappers.
//! - A trust-store adapter can use it to answer "what identities does
//!   this anchored cert claim?". [`pkix-truststore-system`] and
//!   [`pkix-truststore-pkcs11`] both ship, and neither depends on this
//!   crate today — they load anchors and leave identity to the caller.
//!   The bullet is here as a use this split makes available, not as an
//!   attribution.
//! - ACME / TLS-ALPN-01 implementations use it for leaf-cert identity
//!   checks without paying for a full chain validator.
//!
//! Precedent for splitting identity matching from chain validation:
//! `rustls-pki-types::ServerName` + `webpki::SubjectNameRef`.
//!
//! # Scope discipline
//!
//! **In scope.** Server name parsing (DNS hostname + IP literal),
//! mailbox parsing (RFC 5322 / RFC 8398 SmtpUTF8Mailbox via otherName),
//! `verify_dns_name`, `verify_mailbox`, IDN A-label/U-label normalization,
//! and the wildcard/case-folding/IP-compare helpers those need internally.
//!
//! **Out of scope.**
//!
//! - **Name constraints matching.** Different semantics — constraint
//!   subset check, not target match. Lives in `pkix-path` as
//!   `dns_name_matches_constraint` and stays there.
//! - **DN canonicalization (RFC 4518 string prep).** Already in
//!   `pkix-path`; not duplicated here.
//! - **CSR parsing.** Not a verifier concern.
//! - **Public Suffix List enforcement (eTLD blocking).** Deliberately not
//!   included: a wildcard SAN like `*.example.com` matches
//!   `host.example.com` per RFC 6125 §6.4.3, and a public-suffix wildcard
//!   like `*.co.uk` is not blocked either. Callers who need eTLD-aware
//!   blocking pull in their own PSL crate. `webpki` makes the same choice;
//!   this crate follows.
//! - Anything that requires chain context or trust-anchor knowledge.
//!
//! # Spec references
//!
//! - RFC 6125 §6.4 — Server identity matching
//! - RFC 5280 §4.2.1.6 — Subject Alternative Name extension
//! - RFC 8398 — Internationalized Email Addresses in X.509 Certificates
//! - UTS #46 (which implements IDNA 2008, RFC 5890–5894, with its own
//!   compatibility processing) — A-label / U-label conversion, via
//!   `idna::domain_to_ascii`. Non-transitional. Not the `beStrict`
//!   variant: see `normalize_dns_name` for why, and for how each of its
//!   permissive settings is tightened afterwards
//!
//! # Versioning
//!
//! `0.1.0` (PKIX-fmtv.21) shipped the public API surface with scaffold
//! bodies. PKIX-fmtv.11.1 and PKIX-fmtv.12.1 filled in all public
//! entry points: [`ServerName::dns_name`], [`ServerName::ip_address`],
//! [`MailboxName::parse`], [`verify_dns_name`], and [`verify_mailbox`].
//!
//! # Limitations
//!
//! Beyond the out-of-scope list above:
//!
//! - **No legacy `commonName` fallback.** RFC 6125 §6.4.4 deprecated
//!   `subject.CN` fallback; this crate matches against `dNSName` /
//!   `iPAddress` / `rfc822Name` / `SmtpUTF8Mailbox` SAN entries only.
//!   Certificates that omit a SAN are not bound to any identity by this
//!   crate.
//! - **IP-literal SAN matching is byte-exact.** IPv4 (4-byte) and IPv6
//!   (16-byte) `iPAddress` SAN entries match byte-for-byte against the
//!   parsed target. No CIDR / range matching; that is not a SAN-binding
//!   concern.
//!
//!   Byte-exact includes the IPv4-mapped form. `::ffff:192.0.2.1`
//!   parses, per RFC 4291 §2.2, and yields the 16-byte address — so it
//!   matches a 16-byte `iPAddress` SAN holding those bytes and does
//!   **not** match a 4-byte SAN holding `192.0.2.1`. An `iPAddress` SAN
//!   is raw octets (RFC 5280 §4.2.1.6), so a certificate asserting the
//!   IPv4 address asserts four of them, and treating the forms as
//!   interchangeable would let such a certificate authenticate a
//!   connection to an IPv6 address. A caller who wants both accepted
//!   asks twice.
//!
//! # Thread-safety and panic contract
//!
//! - All public types ([`ServerName`], [`MailboxName`], [`IdentityError`])
//!   are `Send + Sync`. Compile-time assertions enforce this.
//! - No public function panics on valid input. The only reachable panics
//!   are in `OID::new_unwrap` (const-evaluated at compile time, never at
//!   runtime).
//! - All errors are returned as [`IdentityError`] values — no `abort`,
//!   `exit`, or `process::exit` paths exist.
//!
//! [`pkix-chain`]: https://docs.rs/pkix-chain
//! [`pkix-truststore-system`]: https://docs.rs/pkix-truststore-system
//! [`pkix-truststore-pkcs11`]: https://docs.rs/pkix-truststore-pkcs11
//! [`Certificate`]: x509_cert::Certificate

extern crate alloc;

use alloc::borrow::Cow;
use alloc::vec::Vec;
pub use der::asn1::ObjectIdentifier;
pub use x509_cert::Certificate;

// --- Upstream types this crate's public API names ---------------------------
//
// Re-exported so a caller never declares `x509-cert` or `der` themselves, and
// so an upstream major bump is "update the pkix crates" rather than lockstep
// coordination across every direct dependency. These are re-exported rather
// than wrapped because a caller reads their fields: there is nothing to wrap
// them in that is not a reimplementation of x509-cert. Contrast `DerError`,
// which a caller only reads a message from and which is therefore opaque.
// AGENTS.md non-negotiable #9 has the rule.
pub use der::Decode;
use x509_cert::ext::pkix::{SubjectAltName, name::GeneralName};

// Compile-time Send + Sync assertions (crate-level contract).
const _: () = {
    fn _assert_send_sync<T: Send + Sync>() {}
    fn _assertions() {
        _assert_send_sync::<ServerName<'static>>();
        _assert_send_sync::<MailboxName<'static>>();
        _assert_send_sync::<IdentityError>();
    }
};

/// The OIDs this crate matches on.
///
/// # Why these are public
///
/// Companion code needs them and cannot derive them. A CT monitor
/// walking SAN extensions to extract identities, or a server logging
/// which SAN form it matched, otherwise writes the dotted strings out
/// again by hand -- and `id-on-SmtpUTF8Mailbox` is nine octets that
/// nobody remembers. A mistyped OID still type-checks and still
/// compiles; it just silently matches nothing, which is the exact
/// failure this crate exists to prevent.
///
/// An OID is a registry value rather than a design decision, so making
/// these public commits this crate to very little: these three numbers
/// are fixed by RFC 5280, RFC 8398 and X.520 and will not change.
pub mod oid {
    use super::ObjectIdentifier;

    /// `id-ce-subjectAltName`, the Subject Alternative Name extension
    /// (RFC 5280 §4.2.1.6): `2.5.29.17`.
    ///
    /// Read from x509-cert's `AssociatedOid` impl rather than written
    /// out again here, so it cannot drift from the OID carried by the
    /// type this crate actually decodes.
    pub const SUBJECT_ALT_NAME: ObjectIdentifier =
        <x509_cert::ext::pkix::SubjectAltName as der::oid::AssociatedOid>::OID;

    /// `id-on-SmtpUTF8Mailbox`, the internationalized email SAN form
    /// (RFC 8398 §3): `1.3.6.1.5.5.7.8.9`.
    ///
    /// Written out here because x509-cert's `ext::pkix` has no type for
    /// it; RFC 8398 §3 gives the arc as
    /// `id-on-SmtpUTF8Mailbox OBJECT IDENTIFIER ::= { id-on 9 }`.
    pub const SMTP_UTF8_MAILBOX: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.8.9");

    /// `id-at-commonName` (X.520; RFC 4519 §2.3): `2.5.4.3`.
    ///
    /// Needed by anything reproducing the deprecated CN fallback that
    /// [`crate::verify_dns_name_with_cn_fallback`] implements.
    pub const COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
}

// The matching code below uses these aliases, so there is exactly one
// definition of each OID in this crate and `oid` cannot describe a value
// the matcher does not use.
const OID_SUBJECT_ALT_NAME: ObjectIdentifier = oid::SUBJECT_ALT_NAME;

const OID_SMTP_UTF8_MAILBOX: ObjectIdentifier = oid::SMTP_UTF8_MAILBOX;

/// Maximum length of a DNS name (RFC 1035 §2.3.4: 255 octets including
/// length bytes, ≤ 253 characters as a dotted string).
const DNS_NAME_MAX_LEN: usize = 253;

/// Maximum length of a single DNS label (RFC 1035 §2.3.4: 63 octets).
const DNS_LABEL_MAX_LEN: usize = 63;

/// Parsed server identity: DNS hostname or IP literal.
///
/// Construct via [`ServerName::dns_name`] or [`ServerName::ip_address`].
/// DNS names are normalized at parse time (lower-case ASCII, IDN inputs
/// converted to A-label form); IP literals are normalized to their
/// canonical 4- or 16-byte representation.
///
/// The `'a` lifetime borrows from the caller's input only when no
/// normalization was required (pure-ASCII lower-case DNS name, IP literal
/// whose canonical encoding is independent of the textual form).
///
/// # As a map key
///
/// `Hash` and `Ord` are derived so that a `ServerName<'static>` can key
/// a cache — `HashMap` under `std`, `BTreeMap` without it. Both agree
/// with `Eq`, and because `Cow` compares and hashes its contents, a
/// borrowed and an owned name for the same host are equal and hash
/// alike: a lookup with a borrowed name finds an entry stored under an
/// owned one.
///
/// The `Ord` order is total and stable but carries no meaning — it is
/// derived, so it sorts DNS names before IP addresses and otherwise
/// lexicographically. Do not present it to anyone as a ranking.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct ServerName<'a> {
    repr: ServerNameRepr<'a>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
enum ServerNameRepr<'a> {
    /// Lower-cased, possibly A-label-converted DNS hostname.
    Dns(Cow<'a, str>),
    /// Canonical IPv4 (4 bytes) or IPv6 (16 bytes) octets.
    Ip(IpRepr),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
enum IpRepr {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl IpRepr {
    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::V4(b) => b,
            Self::V6(b) => b,
        }
    }
}

impl<'a> ServerName<'a> {
    /// Parse a DNS hostname.
    ///
    /// The input is validated and normalized:
    ///
    /// - Empty input, inputs longer than 253 octets, or labels longer
    ///   than 63 octets are rejected with [`IdentityError::MalformedInput`].
    /// - Pure-ASCII inputs are validated against the LDH (letter / digit /
    ///   hyphen) rule of RFC 1035 §2.3.1 (hyphens may not start or end a
    ///   label), **plus underscore**, and lower-cased. `_` is non-LDH
    ///   and accepted anyway: certificates are issued for names that
    ///   carry it, including the underscore-prefixed labels RFC 8552
    ///   registers. The same rule applies to SAN entries, so targets and
    ///   certificates are held to one standard.
    /// - Inputs containing non-ASCII code points are run through IDNA
    ///   2008 (RFC 5890) to produce the A-label form before storage.
    /// - A single trailing dot (absolute form) is accepted and stripped;
    ///   leading dots, embedded empty labels, and the bare string `"."` are
    ///   rejected.
    ///
    /// Every one of those reports [`IdentityError::MalformedInput`],
    /// deliberately. A caller does not branch on *which* rule a string
    /// broke -- the disposition is the same for all of them, reject the
    /// input -- so a variant per rule would be API surface nobody
    /// matches on. The rules are listed here because that is where a
    /// caller writing its own operator-facing diagnostic needs them.
    ///
    /// Bare wildcards (`"*.example.com"`) are **not** valid as a target
    /// identity — wildcards only make sense as SAN entries on a
    /// certificate. This function rejects any input containing `'*'`.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError::MalformedInput`] for empty, overlong, or
    /// non-LDH inputs (underscore excepted), and for inputs that fail
    /// UTS #46 conversion.
    pub fn dns_name(name: &'a str) -> Result<Self, IdentityError> {
        let normalized = normalize_dns_name(name)?;
        Ok(Self {
            repr: ServerNameRepr::Dns(normalized),
        })
    }

    /// Return the normalized DNS hostname if this is a DNS-typed identity,
    /// or `None` if it is an IP literal.
    pub fn as_dns_name(&self) -> Option<&str> {
        match &self.repr {
            ServerNameRepr::Dns(cow) => Some(cow.as_ref()),
            ServerNameRepr::Ip(_) => None,
        }
    }

    /// Return the canonical IP address bytes if this is an IP-typed identity,
    /// or `None` if it is a DNS hostname.
    ///
    /// IPv4 addresses return a 4-byte slice; IPv6 addresses return 16 bytes.
    pub fn as_ip_bytes(&self) -> Option<&[u8]> {
        match &self.repr {
            ServerNameRepr::Dns(_) => None,
            ServerNameRepr::Ip(ip) => Some(ip.as_bytes()),
        }
    }

    /// Convert this `ServerName` into an owned (`'static`) version.
    ///
    /// If the inner DNS name is borrowed, this allocates. IP-literal
    /// names are `Copy` and never allocate.
    pub fn into_owned(self) -> ServerName<'static> {
        ServerName {
            repr: match self.repr {
                ServerNameRepr::Dns(cow) => ServerNameRepr::Dns(Cow::Owned(cow.into_owned())),
                ServerNameRepr::Ip(ip) => ServerNameRepr::Ip(ip),
            },
        }
    }

    /// Clone this `ServerName` into an owned (`'static`) version without
    /// consuming `self`.
    #[must_use]
    pub fn to_owned(&self) -> ServerName<'static> {
        ServerName {
            repr: match &self.repr {
                ServerNameRepr::Dns(cow) => {
                    ServerNameRepr::Dns(Cow::Owned(cow.clone().into_owned()))
                }
                ServerNameRepr::Ip(ip) => ServerNameRepr::Ip(*ip),
            },
        }
    }

    /// Parse an IP address literal (IPv4 dotted-quad or IPv6, with or
    /// without surrounding brackets).
    ///
    /// IPv6 accepts all three textual forms of RFC 4291 §2.2, including
    /// the dotted-quad tail — `::ffff:192.0.2.1`, `64:ff9b::192.0.2.33`.
    /// Note what that does and does not imply for matching: the result
    /// is the 16-byte address, so a mapped literal matches a 16-byte
    /// `iPAddress` SAN and not a 4-byte one for the same IPv4 address.
    /// The crate-level Limitations section says why.
    ///
    /// IPv6 zone identifiers (the `%zone` suffix in RFC 6874) are not
    /// supported and cause [`IdentityError::MalformedInput`].
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError::MalformedInput`] for inputs that do not
    /// parse as IPv4 or IPv6.
    pub fn ip_address(ip: &'a str) -> Result<Self, IdentityError> {
        let trimmed = ip
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(ip);
        if trimmed.contains('%') {
            return Err(IdentityError::MalformedInput);
        }
        let parsed = parse_ip_literal(trimmed).ok_or(IdentityError::MalformedInput)?;
        Ok(Self {
            repr: ServerNameRepr::Ip(parsed),
        })
    }

    /// Parse a server identity from a string, trying IP literal first,
    /// then DNS hostname.
    ///
    /// This is a convenience wrapper: if the input parses as an IP address
    /// (via [`ServerName::ip_address`]) that form is used; otherwise it is
    /// treated as a DNS hostname (via [`ServerName::dns_name`]).
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError::MalformedInput`] if the input is valid as
    /// neither an IP literal nor a DNS hostname.
    pub fn parse(input: &'a str) -> Result<Self, IdentityError> {
        Self::ip_address(input).or_else(|_| Self::dns_name(input))
    }
}

impl core::str::FromStr for ServerName<'static> {
    type Err = IdentityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        ServerName::parse(s).map(ServerName::into_owned)
    }
}

impl core::fmt::Display for ServerName<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match &self.repr {
            ServerNameRepr::Dns(name) => f.write_str(name),
            ServerNameRepr::Ip(IpRepr::V4(b)) => {
                write!(f, "{}.{}.{}.{}", b[0], b[1], b[2], b[3])
            }
            ServerNameRepr::Ip(IpRepr::V6(b)) => {
                // Bracket-wrapped colon-hex per RFC 5952 §5 for use in URIs.
                write!(
                    f,
                    "[{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}]",
                    u16::from_be_bytes([b[0], b[1]]),
                    u16::from_be_bytes([b[2], b[3]]),
                    u16::from_be_bytes([b[4], b[5]]),
                    u16::from_be_bytes([b[6], b[7]]),
                    u16::from_be_bytes([b[8], b[9]]),
                    u16::from_be_bytes([b[10], b[11]]),
                    u16::from_be_bytes([b[12], b[13]]),
                    u16::from_be_bytes([b[14], b[15]]),
                )
            }
        }
    }
}

/// Construct a `ServerName` from an [`Ipv4Addr`](core::net::Ipv4Addr).
impl From<core::net::Ipv4Addr> for ServerName<'static> {
    fn from(addr: core::net::Ipv4Addr) -> Self {
        ServerName {
            repr: ServerNameRepr::Ip(IpRepr::V4(addr.octets())),
        }
    }
}

/// Construct a `ServerName` from an [`Ipv6Addr`](core::net::Ipv6Addr).
impl From<core::net::Ipv6Addr> for ServerName<'static> {
    fn from(addr: core::net::Ipv6Addr) -> Self {
        ServerName {
            repr: ServerNameRepr::Ip(IpRepr::V6(addr.octets())),
        }
    }
}

/// Construct a `ServerName` from an [`IpAddr`](core::net::IpAddr).
impl From<core::net::IpAddr> for ServerName<'static> {
    fn from(addr: core::net::IpAddr) -> Self {
        match addr {
            core::net::IpAddr::V4(v4) => v4.into(),
            core::net::IpAddr::V6(v6) => v6.into(),
        }
    }
}

/// Parsed RFC 5322 / RFC 8398 mailbox.
///
/// Construct via [`MailboxName::parse`]. Holds a split of the input
/// into local-part and domain plus a normalized A-label form of the
/// domain used to compare against `rfc822Name` SAN entries. The `'a`
/// lifetime borrows from the caller's input only when no allocation
/// was required.
/// # As a map key
///
/// `Hash` and `Ord` are derived for the same reason as on
/// [`ServerName`]: a `MailboxName<'static>` can key a cache, and a
/// borrowed name looks up an entry stored under an owned one. The
/// `Ord` order is total and stable but derived, so it compares
/// local-parts before domains — useful for a `BTreeMap`, meaningless
/// as a ranking.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct MailboxName<'a> {
    /// Original local-part. Case-preserving. May contain non-ASCII for
    /// RFC 8398 internationalized mailboxes.
    local: Cow<'a, str>,
    /// Domain in lowercase ASCII A-label form. Always allocated when
    /// case-folding or U-label → A-label conversion was required, or
    /// when the input came pre-lowercased. Used for both rfc822Name and
    /// SmtpUTF8Mailbox matching paths.
    domain_a_label: Cow<'a, str>,
    /// True if the local-part contains non-ASCII bytes — in that case
    /// the mailbox can only match an `otherName(SmtpUTF8Mailbox)` SAN
    /// entry, never an `rfc822Name` (which is IA5String, ASCII-only).
    is_internationalized: bool,
}

impl MailboxName<'_> {
    /// Return the local-part of the mailbox (the portion before `@`).
    ///
    /// Case is preserved exactly as supplied to [`MailboxName::parse`].
    ///
    /// # Not normalized, and RFC 6532 asks for NFC
    ///
    /// The bytes come back as supplied. RFC 6532 §3 says "normalization
    /// form NFC SHOULD be used" (and that NFKC SHOULD NOT be), which
    /// this crate does not do: it is `#![no_std]` and NFC needs Unicode
    /// decomposition tables, which is a dependency with a refresh story
    /// rather than a detail.
    ///
    /// Two consequences for a caller:
    ///
    /// - Two mailboxes that differ only by normalization form do not
    ///   match each other. That direction is safe — the result is
    ///   refusal, never a false match — and it also refuses a
    ///   certificate that legitimately names the mailbox. Enable the
    ///   `nfc` feature for the RFC 6532 §3 behaviour, which composes
    ///   both sides before comparing. The feature changes matching
    ///   only; this method returns the bytes as supplied in either
    ///   build, because a caller re-encoding a mailbox into a
    ///   certificate needs what was actually there.
    /// - A local-part may contain invisible characters that are legal
    ///   `atext` under RFC 6532 §3.2 (U+200B, U+200E, U+FEFF and the
    ///   rest of category Cf). A consumer rendering this string to a
    ///   person should normalize or annotate it; §4's security
    ///   considerations point at normalization for exactly that.
    pub fn local_part(&self) -> &str {
        self.local.as_ref()
    }

    /// Return the domain in lowercase ASCII A-label form.
    ///
    /// Non-ASCII (U-label) domains are converted to A-label form during
    /// parsing; this accessor always returns the A-label representation.
    pub fn domain(&self) -> &str {
        self.domain_a_label.as_ref()
    }

    /// Return `true` if the **local-part** contains non-ASCII bytes.
    ///
    /// An internationalized mailbox can only match `otherName(SmtpUTF8Mailbox)`
    /// SAN entries, never `rfc822Name` entries (which are IA5String, ASCII-only).
    /// Conversely an ASCII mailbox matches `rfc822Name` entries only
    /// (RFC 8398 §3).
    ///
    /// # The domain is not consulted, and must not be
    ///
    /// The name invites the RFC 6532 reading — "internationalized email
    /// address", the whole thing — and that is not what this reports.
    /// RFC 8398 §3 keys the SAN form on the local-part alone, in both
    /// directions and as a MUST:
    ///
    /// > When \[the address has\] a non-ASCII local-part, the address
    /// > MUST be stored in the SmtpUTF8Mailbox name form of otherName.
    ///
    /// > When the local-part is ASCII, rfc822Name subjectAltName MUST be
    /// > used instead of SmtpUTF8Mailbox.
    ///
    /// So an address with an ASCII local-part and an internationalized
    /// domain goes in `rfc822Name`, with the domain A-label-encoded —
    /// §6 states that case outright, that it "is encoded as rfc822Name
    /// despite also having Unicode present in the domain", and Table 1
    /// pairs it that way.
    ///
    /// Reading this as "the address has non-ASCII anywhere" would
    /// therefore send a caller looking for an `SmtpUTF8Mailbox` entry
    /// that a conforming CA must not have issued. What it answers is
    /// narrower and more useful: **which SAN form may carry this
    /// mailbox**.
    pub fn is_internationalized(&self) -> bool {
        self.is_internationalized
    }
}

impl MailboxName<'_> {
    /// Convert this `MailboxName` into an owned (`'static`) version.
    ///
    /// If either the local-part or the domain borrows from the input,
    /// this allocates.
    pub fn into_owned(self) -> MailboxName<'static> {
        MailboxName {
            local: Cow::Owned(self.local.into_owned()),
            domain_a_label: Cow::Owned(self.domain_a_label.into_owned()),
            is_internationalized: self.is_internationalized,
        }
    }

    /// Clone this `MailboxName` into an owned (`'static`) version.
    ///
    /// Equivalent to `.clone().into_owned()`.
    #[must_use]
    pub fn to_owned(&self) -> MailboxName<'static> {
        MailboxName {
            local: Cow::Owned(self.local.clone().into_owned()),
            domain_a_label: Cow::Owned(self.domain_a_label.clone().into_owned()),
            is_internationalized: self.is_internationalized,
        }
    }
}

impl<'a> MailboxName<'a> {
    /// Parse an RFC 5322 mailbox, optionally with an internationalized
    /// local-part (RFC 8398 SmtpUTF8Mailbox).
    ///
    /// Supported syntax is the pragmatic subset of `addr-spec` that
    /// real-world S/MIME certificates carry:
    ///
    /// - `local-part "@" domain` with exactly one `@`.
    /// - `local-part` non-empty, no `@`, no whitespace, no NUL.
    ///   ASCII local-parts must use `atext` characters (RFC 5322 §3.2.3:
    ///   letters / digits / `! # $ % & ' * + - / = ? ^ _ \` { | } ~ .`).
    ///   Non-ASCII local-parts are accepted as-is and flagged as
    ///   internationalized (RFC 6532).
    /// - `domain` validated against the same LDH+length rules as
    ///   [`ServerName::dns_name`], with U-label → A-label conversion
    ///   for non-ASCII inputs (idna 2008).
    ///
    /// Quoted local-parts (`"a b"@example.com`), comments, and folding
    /// whitespace are not supported; such inputs are rejected with
    /// [`IdentityError::MalformedInput`].
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError::MalformedInput`] for inputs that do not
    /// parse as a mailbox under the above rules.
    pub fn parse(mailbox: &'a str) -> Result<Self, IdentityError> {
        let (local_raw, domain_raw) = mailbox
            .rsplit_once('@')
            .ok_or(IdentityError::MalformedInput)?;
        if local_raw.is_empty() || domain_raw.is_empty() {
            return Err(IdentityError::MalformedInput);
        }
        // Local-part: no further `@`, no whitespace, no NUL.
        if local_raw.contains('@') {
            return Err(IdentityError::MalformedInput);
        }
        // Invisible non-ASCII characters are ACCEPTED here, and that is
        // RFC 6532 rather than an oversight. §3.2 extends the grammar
        // with `atext =/ UTF8-non-ascii`, and §3.1 defines that as
        // `UTF8-2 / UTF8-3 / UTF8-4` — any well-formed non-ASCII UTF-8,
        // with no exclusion of category Cf. So U+200B zero-width space,
        // U+200E LRM, U+2060 word joiner and U+FEFF are legal atext in
        // an SMTPUTF8 local-part, and refusing them would make this
        // crate stricter than the specification it implements.
        //
        // ASCII control characters are a different matter and ARE
        // refused, by `validate_ascii_local_part` below: a pure-ASCII
        // local-part is held to RFC 5322 atext, which admits none of
        // them. The permissive set is therefore exactly the non-ASCII
        // path.
        //
        // Why that is safe here: matching is byte comparison, so
        // `alice\u{200b}@example.com` never matches a SAN carrying
        // `alice@example.com`. The failure direction is refusal, not
        // acceptance — a confusable cannot be made to match something
        // it is not.
        //
        // What it does NOT make safe: showing a parsed mailbox to a
        // person. A consumer that renders one in a UI or a log carries
        // the confusable through, and RFC 6532 §4 points at
        // normalization for exactly this. See the normalization note on
        // `local_part`.
        for c in local_raw.chars() {
            if c.is_whitespace() || c == '\0' || c == '<' || c == '>' || c == ',' || c == '"' {
                return Err(IdentityError::MalformedInput);
            }
        }
        let is_internationalized = !local_raw.is_ascii();
        if !is_internationalized {
            validate_ascii_local_part(local_raw)?;
        }
        let domain_a_label = normalize_dns_name(domain_raw)?;
        let local: Cow<'_, str> = Cow::Borrowed(local_raw);
        Ok(Self {
            local,
            domain_a_label,
            is_internationalized,
        })
    }
}

impl core::str::FromStr for MailboxName<'static> {
    type Err = IdentityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        MailboxName::parse(s).map(MailboxName::into_owned)
    }
}

impl core::fmt::Display for MailboxName<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}@{}", self.local, self.domain_a_label)
    }
}

/// Validate an ASCII local-part against the `atext` rule of RFC 5322
/// §3.2.3 (extended with `.` as a separator per §3.2.3 "dot-atom").
fn validate_ascii_local_part(s: &str) -> Result<(), IdentityError> {
    if s.is_empty() {
        return Err(IdentityError::MalformedInput);
    }
    // RFC 5322 §3.2.3 dot-atom: at least one atext, separated by single
    // dots; cannot start or end with `.`, cannot have consecutive dots.
    if s.starts_with('.') || s.ends_with('.') || s.contains("..") {
        return Err(IdentityError::MalformedInput);
    }
    for &b in s.as_bytes() {
        let ok = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'/'
                    | b'='
                    | b'?'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'{'
                    | b'|'
                    | b'}'
                    | b'~'
                    | b'.'
            );
        if !ok {
            return Err(IdentityError::MalformedInput);
        }
    }
    Ok(())
}

/// Identity-binding errors.
///
/// This enum is `#[non_exhaustive]` so new variants can be added
/// without an API break.
///
/// # What is stable, and what is not
///
/// **The variant is the identity of the error.** Match on it, and with
/// the `serde` feature persist it: serde uses the variant name, so
/// `MissingSan` is what crosses the wire and what a stored verdict
/// means. A new variant is still a value an older consumer cannot
/// deserialize -- `#[non_exhaustive]` buys source compatibility, not
/// wire compatibility -- so code reading verdicts it did not write
/// should handle the unknown case.
///
/// **The [`Display`](core::fmt::Display) text is not part of the API
/// contract.** It is written for a person reading a log and may be
/// reworded, re-punctuated or have detail added in any release,
/// including a patch. Do not match on it, parse it, assert on it in a
/// test, or mirror it in user-facing copy that has to agree with this
/// crate. Nothing warns you when it changes, which is exactly why it
/// cannot be a promise: it would be a contract with no way to tell it
/// had been broken.
///
/// If a message is what you need to show, render it from the variant
/// in your own code. Then it is yours to keep stable, and it can say
/// the thing your users need rather than the thing a library can
/// safely say.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum IdentityError {
    /// Input string did not parse as the expected identity form.
    MalformedInput,
    /// The certificate's Subject Alternative Name extension was present
    /// but contained no entry matching the requested identity.
    NoMatchingSan,
    /// The certificate did not carry a Subject Alternative Name extension.
    MissingSan,
    /// The certificate's Subject Alternative Name extension was present
    /// but could not be parsed.
    MalformedSan,
    /// The certificate carried more than one Subject Alternative Name
    /// extension, which RFC 5280 §4.2 forbids.
    ///
    /// Rejected rather than resolved, for the reason `pkix-path` gives
    /// where it makes the same check: "accepting duplicates would let one
    /// certificate mean different things to different validators."
    /// Reading the first instance and reading the last are both
    /// defensible, which is precisely the problem — an attacker who knows
    /// two implementations disagree can put a benign name in one SAN and
    /// the target in the other, and have the certificate accepted by
    /// whichever side it needs.
    ///
    /// `pkix-path` already refuses such certificates during path
    /// validation, so a caller going through `pkix-chain` never reaches
    /// this. It exists for callers using this crate on its own, so that
    /// the two agree instead of forming a parser differential between
    /// sibling crates.
    DuplicateSan,
}

/// Human-readable text for a log or a message to a person.
///
/// Not stable across releases: see [`IdentityError`] on what is and is
/// not part of the contract.
impl core::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::MalformedInput => f.write_str("malformed identity input"),
            Self::NoMatchingSan => {
                f.write_str("no Subject Alternative Name entry matched the identity")
            }
            Self::DuplicateSan => f.write_str(
                "certificate carries more than one Subject Alternative Name extension \
                 (RFC 5280 §4.2 forbids duplicates)",
            ),
            Self::MissingSan => {
                f.write_str("certificate has no Subject Alternative Name extension")
            }
            Self::MalformedSan => {
                f.write_str("certificate Subject Alternative Name extension is malformed")
            }
        }
    }
}

impl core::error::Error for IdentityError {}

/// Which SAN entry satisfied a match, borrowed from the
/// [`CertIdentities`] it came from.
///
/// The `verify_*` functions answer "does this certificate claim this
/// identity" and nothing more. That is the right answer for a gate, and
/// the wrong one for everything downstream of it: a TLS validator
/// logging "certificate vended for example.com via the `*.example.com`
/// wildcard" had to walk the SAN again afterwards, and an audit trail
/// recording which entry bound the identity paid for a second parse to
/// learn what the first one already knew.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SanMatch<'a> {
    /// A `dNSName` equal to the target, case-insensitively.
    DnsExact(&'a str),
    /// A wildcard `dNSName` whose pattern covers the target. Carries the
    /// pattern as the certificate spells it — `*.example.com`, not the
    /// name it matched — because the pattern is what an operator needs
    /// to see to judge whether the binding is as narrow as they meant.
    DnsWildcard(&'a str),
    /// An `iPAddress`, as the raw 4 or 16 octets the certificate holds.
    IpAddress(&'a [u8]),
    /// An `rfc822Name`.
    Rfc822Name(&'a str),
    /// An `SmtpUTF8Mailbox` `otherName` (RFC 9598).
    SmtpUtf8Mailbox(&'a str),
}

/// A certificate's Subject Alternative Name, decoded once.
///
/// Every `verify_*` function calls `find_san` and so re-decodes the
/// extension: a verifier checking one certificate against N candidate
/// identities paid N decodes, and a truststore adapter asking "what
/// identities does this anchored certificate claim?" had no way to
/// enumerate them without asking one question at a time. AGENTS.md
/// non-negotiable #6 names batch validation and prevalidation as
/// supported use cases, and this is the seam they need.
///
/// The `verify_*` functions are now thin wrappers over this, so there is
/// one matching implementation rather than two that can drift.
///
/// ```ignore
/// let ids = CertIdentities::from_cert(&cert)?;
/// for candidate in candidates {
///     match ids.match_dns_name(&candidate) {
///         Ok(SanMatch::DnsWildcard(pattern)) => {
///             log::info!("{candidate} matched via {pattern}");
///         }
///         Ok(m) => log::info!("{candidate} matched {m:?}"),
///         Err(IdentityError::NoMatchingSan) => continue,
///         Err(e) => return Err(e),
///     }
/// }
/// ```
#[derive(Clone, Debug)]
pub struct CertIdentities {
    san: SubjectAltName,
}

impl CertIdentities {
    /// Decode the certificate's Subject Alternative Name.
    ///
    /// # Errors
    ///
    /// [`IdentityError::MissingSan`] when the extension is absent,
    /// [`IdentityError::DuplicateSan`] when it appears more than once,
    /// and [`IdentityError::MalformedSan`] when it does not decode —
    /// the same three the `verify_*` functions report, raised once here
    /// instead of once per question.
    pub fn from_cert(cert: &Certificate) -> Result<Self, IdentityError> {
        Ok(Self {
            san: find_san(cert)?,
        })
    }

    /// Every `dNSName` the certificate claims, in certificate order.
    ///
    /// Includes wildcard patterns verbatim. Nothing is normalised: a
    /// caller comparing these itself must apply the same rules
    /// [`Self::match_dns_name`] does, which is a reason to prefer that
    /// method over hand-rolling a comparison.
    pub fn dns_names(&self) -> impl Iterator<Item = &str> {
        self.san.0.iter().filter_map(|e| match e {
            GeneralName::DnsName(d) => Some(d.as_str()),
            _ => None,
        })
    }

    /// Every `iPAddress` the certificate claims, as raw octets.
    ///
    /// Four or sixteen bytes each (RFC 5280 §4.2.1.6). A SAN carrying
    /// any other length is yielded as-is rather than skipped: it is the
    /// certificate's content, and a caller auditing what a certificate
    /// claims should see a malformed claim rather than have it hidden.
    /// [`Self::match_dns_name`] will not match one, because no parsed
    /// target has that length.
    pub fn ip_addresses(&self) -> impl Iterator<Item = &[u8]> {
        self.san.0.iter().filter_map(|e| match e {
            GeneralName::IpAddress(ip) => Some(ip.as_bytes()),
            _ => None,
        })
    }

    /// Every `rfc822Name` the certificate claims.
    pub fn rfc822_names(&self) -> impl Iterator<Item = &str> {
        self.san.0.iter().filter_map(|e| match e {
            GeneralName::Rfc822Name(m) => Some(m.as_str()),
            _ => None,
        })
    }

    /// Match a server identity, reporting which entry bound it.
    ///
    /// Same rules as [`verify_dns_name`], which delegates here.
    ///
    /// # Errors
    ///
    /// [`IdentityError::NoMatchingSan`] when no entry matches.
    pub fn match_dns_name(&self, name: &ServerName<'_>) -> Result<SanMatch<'_>, IdentityError> {
        match &name.repr {
            ServerNameRepr::Dns(target) => {
                for entry in self.san.0.iter() {
                    if let GeneralName::DnsName(san_dns) = entry {
                        let pattern = san_dns.as_str();
                        if matches_dns_san(pattern, target.as_ref()) {
                            return Ok(if pattern.starts_with("*.") {
                                SanMatch::DnsWildcard(pattern)
                            } else {
                                SanMatch::DnsExact(pattern)
                            });
                        }
                    }
                }
            }
            ServerNameRepr::Ip(target) => {
                for entry in self.san.0.iter() {
                    if let GeneralName::IpAddress(san_ip) = entry
                        && san_ip.as_bytes() == target.as_bytes()
                    {
                        return Ok(SanMatch::IpAddress(san_ip.as_bytes()));
                    }
                }
            }
        }
        Err(IdentityError::NoMatchingSan)
    }

    /// Match a mailbox identity, reporting which entry bound it.
    ///
    /// Same rules as [`verify_mailbox`], which delegates here.
    ///
    /// # Errors
    ///
    /// [`IdentityError::NoMatchingSan`] when no entry matches.
    pub fn match_mailbox(&self, mailbox: &MailboxName<'_>) -> Result<SanMatch<'_>, IdentityError> {
        for entry in self.san.0.iter() {
            if !san_entry_matches_mailbox(entry, mailbox) {
                continue;
            }
            return Ok(match entry {
                GeneralName::Rfc822Name(m) => SanMatch::Rfc822Name(m.as_str()),
                // `san_entry_matches_mailbox` decoded the value to
                // compare it; it is a UTF8String by construction of
                // that match arm, so this cannot be the other arm.
                GeneralName::OtherName(other) => {
                    match der::asn1::Utf8StringRef::try_from(&other.value) {
                        Ok(s) => SanMatch::SmtpUtf8Mailbox(s.as_str()),
                        Err(_) => return Err(IdentityError::MalformedSan),
                    }
                }
                _ => return Err(IdentityError::NoMatchingSan),
            });
        }
        Err(IdentityError::NoMatchingSan)
    }
}

/// Verify that `cert` authorizes `name` per RFC 6125 §6.4.
///
/// Walks `cert`'s Subject Alternative Name extension. Returns `Ok(())`
/// if any SAN entry matches `name`; otherwise [`IdentityError::NoMatchingSan`]
/// or [`IdentityError::MissingSan`].
///
/// Matching rules:
///
/// - DNS-name targets are compared against `GeneralName::DnsName` entries
///   case-insensitively. SAN entries may contain a single leftmost
///   wildcard label per RFC 6125 §6.4.3 (`*.foo.com` matches `a.foo.com`
///   but not `a.b.foo.com` or bare `foo.com`).
/// - A SAN entry in absolute form (one trailing dot, `www.foo.com.`) is
///   treated as the same name as `www.foo.com`, just as the target's
///   trailing dot is stripped. `pkix-path` applies the same normalization
///   when it checks dNSName name constraints, so a trailing dot cannot
///   move a name out of an excluded subtree.
/// - IP-literal targets are compared against `GeneralName::IpAddress`
///   entries by byte-equal comparison of the canonical 4- or 16-octet
///   form.
///
/// Does **not** consult the certificate's Subject DN CN attribute — CN
/// fallback was deprecated by RFC 6125 §6.4.4 and is intentionally not
/// performed. A certificate that carries identity only in its CN is
/// rejected with [`IdentityError::MissingSan`].
///
/// SMTP DANE is the one exception, because RFC 7672 §3.2.3 still requires
/// CN fallback for MTA-to-MTA delivery. That rule lives in
/// [`verify_dns_name_with_cn_fallback`] and is never reached from here.
///
/// # Errors
///
/// - [`IdentityError::MissingSan`] — the certificate has no SAN
///   extension at all.
/// - [`IdentityError::MalformedSan`] — the SAN extension is present but
///   cannot be parsed as a valid `SubjectAltName` SEQUENCE.
/// - [`IdentityError::NoMatchingSan`] — the SAN extension is present and
///   well-formed, but no entry matches the requested identity.
pub fn verify_dns_name(cert: &Certificate, name: &ServerName<'_>) -> Result<(), IdentityError> {
    // Delegates so there is one matching implementation rather than two
    // that can drift. A caller who wants to know WHICH entry matched, or
    // who is asking about several identities and does not want to decode
    // the extension once per question, uses `CertIdentities` directly.
    CertIdentities::from_cert(cert)?
        .match_dns_name(name)
        .map(|_| ())
}

/// Verify that `cert` authorizes `name`, considering the Subject DN
/// `commonName` when — and only when — the certificate presents no DNS-ID.
///
/// This is RFC 7672 §3.2.3 matching, for SMTP DANE. **It is not for the Web
/// PKI**, where [`verify_dns_name`] is correct and CN fallback is deprecated.
///
/// # Why this exists when `verify_dns_name` refuses CN fallback
///
/// The two rules are both right, for different protocols. RFC 6125 §6.4.4
/// deprecated CN fallback for application-service identity generally, and
/// [`verify_dns_name`] implements that. RFC 7672 §3.2.3 — standards-track,
/// and current — keeps it for MTA-to-MTA SMTP:
///
/// > if the server certificate contains a Subject Alternative Name extension
/// > with at least one DNS-ID, then only the DNS-IDs are matched against the
/// > client's reference identifiers. The CN-ID is only considered when no
/// > DNS-IDs are present.
///
/// The reason is deployment, not principle: SMTP server certificates are
/// frequently old, self-managed and self-signed, and MTA-to-MTA delivery has
/// no user to prompt and no agreed CA set. A DANE-authenticated connection to
/// a server whose certificate carries its name only in the CN is still
/// authenticated — the TLSA record is what establishes trust — so refusing it
/// would reject working, secure configurations.
///
/// Exposed as a separate function rather than a flag on [`verify_dns_name`]
/// so that no caller gets CN fallback by default or by accident, and so the
/// Web PKI path cannot be loosened by passing an argument.
///
/// # A `dNSName` name constraint does not reach the CN
///
/// Composing this with RFC 5280 path validation leaves a gap, and a caller
/// doing so should know about it. RFC 5280 §4.2.1.10 applies `dNSName`
/// name constraints "only to the corresponding name type in
/// subjectAltName" — so a leaf with **no SAN** has nothing for such a
/// constraint to test, and path validation passes it. This function then
/// matches on the CN. The net effect is that an intermediate constrained
/// to one `dNSName` subtree can vouch for a name outside it, by issuing a
/// certificate that carries the name only in the CN.
///
/// Both halves are following their own specification: §4.2.1.10 is
/// explicit, and RFC 7672 §3.2.3 is explicit the other way. RFC 5280's own
/// answer for a CA is `directoryName` constraints, which it requires be
/// "applied to the subject field in the certificate (when the certificate
/// includes a non-empty subject field)" — a CA that constrained only
/// `dNSName` has not constrained the subject DN.
///
/// Nothing here can close it: this function is handed a certificate, not a
/// path, so it cannot know what constraints the path carried. A caller that
/// needs the constraint honoured against the CN has to refuse a no-SAN leaf
/// itself. PKIX-skxt.
///
/// # Matching
///
/// - **DNS-ID present** (any `dNSName` entry in the SAN): identical to
///   [`verify_dns_name`]. The CN is not consulted, even if the DNS-IDs all
///   fail to match.
/// - **No DNS-ID**: every `commonName` attribute in the subject DN is tried,
///   with the same wildcard rule — a single leftmost `*` label matching
///   exactly one label, which is what RFC 7672 §3.2.3 requires by default.
///   A DN may carry more than one CN; any match suffices.
/// - **IP-literal targets** delegate to [`verify_dns_name`] unchanged. RFC
///   7672's reference identifiers are domain names, so the CN-ID rule has
///   nothing to say about them.
///
/// A `commonName` whose value is not a `PrintableString`, `UTF8String` or
/// `IA5String` is skipped rather than treated as an error: the other
/// `DirectoryString` choices cannot carry a hostname that would match.
///
/// # Errors
///
/// - [`IdentityError::MissingSan`] — the certificate presents no identity at
///   all: no SAN DNS-ID and no usable `commonName`.
/// - [`IdentityError::MalformedSan`] — a SAN extension is present but cannot
///   be parsed.
/// - [`IdentityError::NoMatchingSan`] — an identity was presented, as DNS-IDs
///   or as a CN, but none matched `name`. The variant does not distinguish
///   which form was tried: to a caller both mean the server is not the one
///   named, and RFC 7672's logging requirements turn on whether the lookup
///   was secure rather than on which identifier form failed.
pub fn verify_dns_name_with_cn_fallback(
    cert: &Certificate,
    name: &ServerName<'_>,
) -> Result<(), IdentityError> {
    // IP literals: nothing in RFC 7672 §3.2.3 concerns them.
    let ServerNameRepr::Dns(target) = &name.repr else {
        return verify_dns_name(cert, name);
    };

    // A missing SAN is not an error here, unlike in verify_dns_name: it is
    // precisely the case the CN-ID rule exists for. A malformed one still is,
    // because we cannot then say whether a DNS-ID was present, and guessing
    // would decide between two different matching rules on corrupt input.
    let presents_dns_id = match find_san(cert) {
        Ok(san) => san
            .0
            .iter()
            .any(|entry| matches!(entry, GeneralName::DnsName(_))),
        Err(IdentityError::MissingSan) => false,
        Err(other) => return Err(other),
    };

    if presents_dns_id {
        // RFC 7672 §3.2.3: "only the DNS-IDs are matched". Delegating keeps
        // one implementation of the DNS-ID path rather than a second that
        // could drift from it.
        return verify_dns_name(cert, name);
    }

    // Name::iter flattens across RelativeDistinguishedNames, which is what we
    // want: a multi-valued RDN carrying a commonName is unusual but legal, and
    // RFC 7672 §3.2.3 does not care how the attribute is grouped.
    let mut saw_a_common_name = false;
    for ava in cert.tbs_certificate().subject().iter() {
        if ava.oid != OID_COMMON_NAME {
            continue;
        }
        let Some(cn) = directory_string_as_str(&ava.value) else {
            continue;
        };
        saw_a_common_name = true;
        if matches_dns_san(cn, target.as_ref()) {
            return Ok(());
        }
    }

    if saw_a_common_name {
        Err(IdentityError::NoMatchingSan)
    } else {
        Err(IdentityError::MissingSan)
    }
}

/// `id-at-commonName`, RFC 4519 §2.3.
const OID_COMMON_NAME: ObjectIdentifier = oid::COMMON_NAME;

/// The `DirectoryString` choices that can carry a hostname, as `&str`.
///
/// `TeletexString`, `UniversalString` and `BMPString` are the remaining
/// choices; none can hold a hostname that `matches_dns_san` would accept, so
/// returning `None` for them loses nothing and keeps this free of encoding
/// conversions.
fn directory_string_as_str(value: &der::Any) -> Option<&str> {
    if let Ok(s) = value.decode_as::<der::asn1::PrintableStringRef<'_>>() {
        return Some(s.as_str());
    }
    if let Ok(s) = value.decode_as::<der::asn1::Utf8StringRef<'_>>() {
        return Some(s.as_str());
    }
    if let Ok(s) = value.decode_as::<der::asn1::Ia5StringRef<'_>>() {
        return Some(s.as_str());
    }
    None
}

/// Verify that `cert` authorizes `mailbox` per RFC 5280 §4.2.1.6 and
/// RFC 8398.
///
/// Walks `cert`'s Subject Alternative Name extension for `rfc822Name`
/// (ASCII mailbox) and `otherName` with the SmtpUTF8Mailbox OID
/// `1.3.6.1.5.5.7.8.9` (internationalized mailbox). Returns `Ok(())` if
/// any entry matches `mailbox`; otherwise [`IdentityError::NoMatchingSan`]
/// or [`IdentityError::MissingSan`].
///
/// Matching rules:
///
/// - Local-part: byte-equal comparison. Per RFC 5321 §2.4 the case
///   sensitivity of the local-part is the receiving domain's decision;
///   we conservatively require exact case match. (`webpki` and
///   `pyca/cryptography` both make the same choice.)
/// - Domain: case-insensitive ASCII comparison. Targets and SAN entries
///   are both normalized to A-label form (idna 2008) before comparing.
///
/// An internationalized [`MailboxName`] (non-ASCII local-part) can only
/// match an `otherName(SmtpUTF8Mailbox)` SAN entry — `rfc822Name` is
/// IA5String and cannot carry non-ASCII bytes. An ASCII [`MailboxName`]
/// matches `rfc822Name` only. RFC 8398 §3 requires `SmtpUTF8Mailbox` to be
/// used only when the local-part contains non-ASCII characters (an ASCII
/// local-part MUST use `rfc822Name`), so the two SAN forms encode disjoint
/// identity spaces; a non-conformant `SmtpUTF8Mailbox` entry with an ASCII
/// local-part never matches. This also keeps mailbox binding aligned with
/// path validators that apply rfc822Name name constraints only to
/// `rfc822Name` entries.
///
/// # Errors
///
/// - [`IdentityError::MissingSan`] — the certificate has no SAN extension.
/// - [`IdentityError::MalformedSan`] — the SAN **extension** is present
///   but cannot be parsed. An individual malformed *entry* does not
///   produce this; see below.
/// - [`IdentityError::NoMatchingSan`] — the SAN extension is well-formed
///   but no entry matches.
///
/// # A malformed entry is skipped, not reported
///
/// Matching walks the entries and skips any it cannot decode, so a
/// certificate carrying one corrupt `SmtpUTF8Mailbox` alongside a good
/// one still matches on the good one. That is the intended behaviour:
/// one bad entry should not invalidate a certificate that also carries
/// a usable one.
///
/// It costs a distinction a caller may want. If the corrupt entry was
/// the only candidate, this returns [`NoMatchingSan`] and not
/// [`MalformedSan`] — so "there is no entry for this mailbox" and "the
/// entry for it does not decode" arrive as the same answer. A CA
/// debugging its own issuance wants those apart; a relying party
/// checking a mailbox does not, since both mean the same thing to it.
///
/// Distinguishing them means returning per-entry outcomes rather than a
/// single verdict, which is a larger API than this function.
///
/// [`NoMatchingSan`]: IdentityError::NoMatchingSan
/// [`MalformedSan`]: IdentityError::MalformedSan
pub fn verify_mailbox(cert: &Certificate, mailbox: &MailboxName<'_>) -> Result<(), IdentityError> {
    // See `verify_dns_name` on why this delegates.
    CertIdentities::from_cert(cert)?
        .match_mailbox(mailbox)
        .map(|_| ())
}

/// Returns true if `entry` is a mailbox-shaped SAN entry that matches
/// `target`. Non-mailbox SAN types (DnsName, IpAddress, …) always
/// return false.
fn san_entry_matches_mailbox(entry: &GeneralName, target: &MailboxName<'_>) -> bool {
    match entry {
        // The guard states RFC 8398 §3 -- an rfc822Name is for ASCII
        // local-parts -- but it decides nothing, and no test can show that
        // it does. `rfc822Name` is an IA5String, and `der` refuses any byte
        // above 0x7F when decoding one, so the SAN entry's local-part is
        // always ASCII; `is_internationalized` is `!local.is_ascii()`, so
        // the target's never is when it is set. `matches_rfc822_mailbox`
        // compares the two for equality, which cannot hold, and the arm
        // would return `false` exactly as the fallthrough does.
        //
        // Kept because it is the rule, not an optimisation: it says which
        // SAN type a target of this shape may match, and the next change to
        // `matches_rfc822_mailbox` -- comparing only domains, say -- would
        // need it. A mutation sweep reports the guard as a survivor for
        // this reason and not for a missing test.
        GeneralName::Rfc822Name(rfc822) if !target.is_internationalized => {
            matches_rfc822_mailbox(rfc822.as_str(), target)
        }
        // RFC 8398 §3: SmtpUTF8Mailbox is only for non-ASCII local-parts.
        // An ASCII target therefore never matches one, even if a CA issued a
        // non-conformant entry with an ASCII local-part.
        GeneralName::OtherName(other)
            if target.is_internationalized && other.type_id == OID_SMTP_UTF8_MAILBOX =>
        {
            match decode_utf8_string_any(&other.value) {
                Ok(utf8) => matches_smtp_utf8_mailbox(&utf8, target),
                // A malformed entry is SKIPPED, not reported. This
                // predicate returns bool and has nowhere to put an
                // error, and that is the right shape: a certificate
                // carrying ten good SmtpUTF8Mailbox entries and one
                // corrupt one should still match on a good one. The
                // extension-level decode is where `MalformedSan` comes
                // from.
                //
                // The cost is a diagnostic one, and it lands on the
                // caller: if the corrupt entry was the ONLY candidate,
                // the caller is told `NoMatchingSan`, not
                // `MalformedSan`. A CA debugging its own issuance
                // cannot tell "there is no entry for this mailbox" from
                // "the entry for it does not decode". See the note on
                // `verify_mailbox`.
                Err(_) => false,
            }
        }
        _ => false,
    }
}

/// Decode an [`der::Any`] that wraps a `UTF8String` into its contained
/// string. Used to extract the inner mailbox bytes from an
/// `otherName(SmtpUTF8Mailbox)` SAN entry.
fn decode_utf8_string_any(any: &der::Any) -> Result<alloc::string::String, IdentityError> {
    use der::asn1::Utf8StringRef;
    let s = Utf8StringRef::try_from(any).map_err(|_| IdentityError::MalformedSan)?;
    Ok(s.as_str().into())
}

/// Compare two mailbox local-parts.
///
/// RFC 6532 §3 says "normalization form NFC [UNF] SHOULD be used" for
/// internationalized mail, and that NFKC SHOULD NOT be. Without the
/// `nfc` feature this is a byte comparison, so a local-part written in
/// NFD does not match the same mailbox written in NFC. That fails
/// closed -- the answer is refusal, never a false match -- and it
/// refuses a certificate that legitimately names the mailbox, which is
/// its own kind of wrong.
///
/// With `nfc`, both sides are composed first. Only the comparison
/// changes: [`MailboxName::local_part`] still returns the bytes as
/// supplied, because a caller rendering a mailbox to a person, or
/// re-encoding one into a certificate, needs what was actually there.
///
/// The feature gates behaviour and not weight. `icu_normalizer` is
/// already in this crate's dependency graph, unconditionally, by way of
/// `idna` -> `idna_adapter`, so the Unicode tables are compiled in
/// either way. What the feature decides is whether two spellings of one
/// mailbox match, and that is a change to identity matching rather than
/// a size trade.
///
/// ASCII is unaffected in both builds: every ASCII string is already in
/// NFC, and `normalize` returns `Cow::Borrowed` for input that needs no
/// change, so the common path allocates nothing.
#[cfg(feature = "nfc")]
fn local_parts_match(san_local: &str, target_local: &str) -> bool {
    if san_local == target_local {
        return true;
    }
    // Both ASCII and unequal means unequal: NFC cannot change either.
    if san_local.is_ascii() && target_local.is_ascii() {
        return false;
    }
    let nfc = icu_normalizer::ComposingNormalizerBorrowed::new_nfc();
    nfc.normalize(san_local) == nfc.normalize(target_local)
}

/// Byte comparison of two local-parts. See the `nfc` variant above for
/// what RFC 6532 §3 asks for and what this does instead.
#[cfg(not(feature = "nfc"))]
fn local_parts_match(san_local: &str, target_local: &str) -> bool {
    san_local == target_local
}

fn matches_rfc822_mailbox(san_value: &str, target: &MailboxName<'_>) -> bool {
    // SAN entry must split into local@domain.
    let Some((san_local, san_domain)) = san_value.rsplit_once('@') else {
        return false;
    };
    if !local_parts_match(san_local, target.local.as_ref()) {
        return false;
    }
    // Domain: ASCII case-insensitive compare. The target's domain is
    // already lower-case A-label; the SAN may be mixed-case but is
    // always IA5String (ASCII) for rfc822Name.
    san_domain.eq_ignore_ascii_case(target.domain_a_label.as_ref())
}

fn matches_smtp_utf8_mailbox(san_value: &str, target: &MailboxName<'_>) -> bool {
    let Some((san_local, san_domain)) = san_value.rsplit_once('@') else {
        return false;
    };
    if !local_parts_match(san_local, target.local.as_ref()) {
        return false;
    }
    // The SAN's domain is encoded as U-labels per RFC 8398 §3. Convert
    // both to A-label before comparing.
    let Ok(san_domain_a) = idna::domain_to_ascii(san_domain) else {
        return false;
    };
    san_domain_a.eq_ignore_ascii_case(target.domain_a_label.as_ref())
}

// ---------------------------------------------------------------------------
// DNS name normalization
// ---------------------------------------------------------------------------

/// Normalize a DNS hostname target per RFC 6125 §6.4.
///
/// Pure-ASCII inputs are LDH-validated and lower-cased; non-ASCII
/// inputs are A-label-encoded via UTS #46, then held to the same
/// ASCII rules.
fn normalize_dns_name(name: &str) -> Result<Cow<'_, str>, IdentityError> {
    if name.is_empty() {
        return Err(IdentityError::MalformedInput);
    }
    if name.contains('*') {
        // Wildcards are only meaningful as SAN entries on a cert, not as
        // a target identity to match against. RFC 6125 §7.2.
        return Err(IdentityError::MalformedInput);
    }
    // Strip a single trailing dot (absolute form, RFC 1035 §5.1).
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    if trimmed.is_empty() {
        return Err(IdentityError::MalformedInput);
    }
    if trimmed.is_ascii() {
        validate_ascii_dns(trimmed)?;
        if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
            Ok(Cow::Owned(trimmed.to_ascii_lowercase()))
        } else {
            Ok(Cow::Borrowed(trimmed))
        }
    } else {
        // U-label to A-label, by UTS #46 -- NOT IDNA2008-strict, which
        // this comment used to claim. `idna::domain_to_ascii` is
        //
        //     Uts46::new().to_ascii(domain, AsciiDenyList::EMPTY,
        //                           Hyphens::Allow, DnsLength::Ignore)
        //
        // non-transitional, since idna 1.x dropped transitional
        // processing. Every one of those permissive settings is
        // deliberate and every one is tightened by the
        // `validate_ascii_dns` call below, which is why it runs on the
        // OUTPUT rather than the input:
        //
        //   DnsLength::Ignore      -> validate_ascii_dns enforces the
        //                             253-octet name and 63-octet label
        //                             limits itself
        //   AsciiDenyList::EMPTY   -> validate_ascii_label admits only
        //                             alphanumeric, '-' and '_', so the
        //                             WHATWG forbidden-domain code
        //                             points cannot survive
        //   Hyphens::Allow         -> validate_ascii_label rejects a
        //                             leading or trailing hyphen
        //
        // `domain_to_ascii_strict` is deliberately not used. idna's own
        // documentation warns that it "rejects various real-world names
        // including YouTube CDN nodes, some GitHub user pages,
        // pseudo-hosts used by various TXT record-based protocols" --
        // and a name-matching library that cannot express a name a CA
        // has already issued for is useless at the only job it has.
        let ascii = idna::domain_to_ascii(trimmed).map_err(|_| IdentityError::MalformedInput)?;
        validate_ascii_dns(&ascii)?;
        Ok(Cow::Owned(ascii))
    }
}

/// Validate an already-ASCII DNS name against RFC 1035 LDH rules and
/// length limits. The input must not contain a trailing dot.
fn validate_ascii_dns(name: &str) -> Result<(), IdentityError> {
    if name.len() > DNS_NAME_MAX_LEN {
        return Err(IdentityError::MalformedInput);
    }
    let mut label_start = 0usize;
    let bytes = name.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'.' {
            let label = &bytes[label_start..i];
            validate_ascii_label(label)?;
            label_start = i + 1;
        }
    }
    validate_ascii_label(&bytes[label_start..])
}

fn validate_ascii_label(label: &[u8]) -> Result<(), IdentityError> {
    if label.is_empty() || label.len() > DNS_LABEL_MAX_LEN {
        return Err(IdentityError::MalformedInput);
    }
    if label[0] == b'-' || label[label.len() - 1] == b'-' {
        return Err(IdentityError::MalformedInput);
    }
    for &b in label {
        if !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            // Underscore is non-LDH per RFC 1035 but widely tolerated;
            // RFC 6125 §6.4.2 does not require strict LDH rejection of
            // SAN entries on the matching path, but we apply the same
            // rule here for target normalization symmetry.
            //
            // So "LDH" as this crate's own documentation uses the word
            // means letter-digit-hyphen PLUS underscore, everywhere.
            // Saying LDH and accepting `_` reads as a contradiction
            // until someone finds this comment, which is the whole of
            // the problem: the rule is one rule, applied to targets and
            // to SAN entries alike, and it is deliberately looser than
            // RFC 1035 because `_` appears in names certificates are
            // issued for -- `_dmarc`, service labels, and the
            // underscore-prefixed names RFC 8552 registers.
            return Err(IdentityError::MalformedInput);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// DNS SAN matching (RFC 6125 §6.4.3)
// ---------------------------------------------------------------------------

/// Whether `pattern` matches `name` under RFC 6125 §6.4 DNS-ID rules.
///
/// `pattern` may carry a single wildcard as its entire left-most label, which
/// matches exactly one label: `*.example.com` matches `mail.example.com` but
/// not `example.com` or `a.b.example.com`. Comparison is ASCII
/// case-insensitive, and a trailing dot on the pattern is ignored.
///
/// Wildcards anywhere but the left-most label are not honoured, nor are
/// partial-label wildcards like `mail*.example.com`. A pattern whose wildcard
/// suffix has no further label separator — `*.com` — is refused, matching the
/// browsers' refusal to honour public-suffix-shaped wildcards. Full Public
/// Suffix List enforcement is out of scope; see the crate documentation.
///
/// # When to use this instead of [`verify_dns_name`]
///
/// [`verify_dns_name`] is the right entry point for binding a certificate to
/// an identity: it walks the SAN and applies these rules to each `dNSName`.
/// This function is the rule alone, for the cases where the patterns are not
/// in a certificate at all.
///
/// RFC 8461 §4.1 is the motivating one. An MTA-STS policy lists allowed MX
/// patterns as text, and requires "matching... identical to the rules given in
/// RFC 6125, with the restriction that the wildcard character '*' may only be
/// used to match the entire left-most label" — which is this function
/// exactly. Exposing it keeps one wildcard implementation in the workspace;
/// a second would be a divergence hazard, and a wildcard bug is a security
/// bug.
///
/// # Arguments
///
/// Order matters and is easy to reverse: `pattern` is the one that may contain
/// a wildcard, `name` is the concrete host being tested.
#[must_use]
pub fn dns_name_matches_pattern(pattern: &str, name: &str) -> bool {
    matches_dns_san(pattern, name)
}

/// Returns true if `san_entry` (the value of a DNS-typed SAN entry on a
/// certificate) matches `target` (the already-normalized reference
/// identity).
///
/// The `target` is the output of [`normalize_dns_name`]: ASCII, lower-
/// case, no trailing dot. `san_entry` is the raw SAN bytes — possibly
/// mixed-case, possibly with an absolute-form trailing dot — and is
/// lower-cased / trimmed in place during comparison.
fn matches_dns_san(san_entry: &str, target: &str) -> bool {
    let san = san_entry.strip_suffix('.').unwrap_or(san_entry);
    if san.is_empty() {
        return false;
    }

    if let Some(rest) = san.strip_prefix("*.") {
        // RFC 6125 §6.4.3 rule 1: single leftmost wildcard label only.
        // Reject embedded wildcards (`*.foo.*.com`) — `rest` must not
        // itself contain a `*`.
        if rest.contains('*') || rest.is_empty() {
            return false;
        }
        // Reject bare `*` (no remaining labels) and `*.<TLD>` style
        // single-label suffixes — we conservatively require the
        // wildcard suffix to itself contain at least one label
        // separator, matching webpki / browsers' refusal to honor
        // wildcards on public-suffix-shaped suffixes. (Public suffix
        // list enforcement proper is out of scope per the crate
        // rustdoc, but the structural check is universally safe.)
        if !rest.contains('.') {
            return false;
        }
        // Match `target` = `<one-label>.<rest>` case-insensitively.
        let Some((first, rest_of_target)) = target.split_once('.') else {
            return false;
        };
        if first.is_empty() {
            return false;
        }
        // The wildcard replaces exactly one label — that label must not
        // itself contain a dot (already true: split_once stopped at the
        // first dot) and must be non-empty (already true).
        rest_of_target.eq_ignore_ascii_case(rest)
    } else if san.contains('*') {
        // Wildcards appearing anywhere other than the leftmost label
        // are not honored.
        false
    } else {
        san.eq_ignore_ascii_case(target)
    }
}

// ---------------------------------------------------------------------------
// IP literal parsing
// ---------------------------------------------------------------------------

fn parse_ip_literal(s: &str) -> Option<IpRepr> {
    if s.is_empty() {
        return None;
    }
    if s.contains(':') {
        parse_ipv6(s).map(IpRepr::V6)
    } else {
        parse_ipv4(s).map(IpRepr::V4)
    }
}

fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut count = 0usize;
    for part in s.split('.') {
        if count == 4 {
            return None;
        }
        // Reject leading zeros (e.g. "01.02.03.04") to match
        // pyca/cryptography's IPv4Address strictness and avoid the
        // octal-vs-decimal ambiguity inet_aton has historically caused.
        // Digits only: `u32::from_str` would also accept a leading '+'.
        if part.is_empty()
            || (part.len() > 1 && part.starts_with('0'))
            || !part.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let value: u32 = part.parse().ok()?;
        if value > 255 {
            return None;
        }
        octets[count] = value as u8;
        count += 1;
    }
    (count == 4).then_some(octets)
}

fn parse_ipv6(s: &str) -> Option<[u8; 16]> {
    // Accepts RFC 4291 §2.2 form 3, `x:x:x:x:x:x:d.d.d.d`, including the
    // common `::ffff:192.0.2.1` mapped form. The dotted tail occupies
    // the last two groups and must be last; a dot anywhere else is
    // malformed.
    //
    // WHAT PARSING IT DOES NOT DO. The result is the 16-byte address,
    // so `::ffff:192.0.2.1` matches a 16-byte iPAddress SAN holding
    // those bytes and does NOT match a 4-byte SAN holding 192.0.2.1.
    // That is deliberate and fail-closed: an iPAddress SAN is raw
    // octets (RFC 5280 §4.2.1.6), a certificate asserting the IPv4
    // address asserts four of them, and treating the two as
    // interchangeable would let a certificate for an IPv4 address
    // authenticate a connection to an IPv6 one. RFC 6125 and RFC 9525
    // say nothing about the mapped form, so the narrow reading is the
    // safe one. `ip_addresses` reports what the certificate actually
    // carries, and a caller who wants both forms accepted can ask twice.
    let mut groups: Vec<u16> = Vec::with_capacity(8);
    let mut zero_run_at: Option<usize> = None;
    let mut iter = s.split(':').peekable();
    // Handle leading "::"
    if s.starts_with("::") {
        zero_run_at = Some(0);
        // Consume the two empty leading segments produced by split.
        let _ = iter.next();
        let _ = iter.next();
        if s == "::" {
            return Some([0u8; 16]);
        }
    } else if s.starts_with(':') {
        // Single leading colon without `::` is malformed.
        return None;
    }
    while let Some(part) = iter.next() {
        if part.is_empty() {
            if zero_run_at.is_some() {
                // A second empty segment is valid only as the trailing
                // artifact of a `::` at the very end (e.g. "fe80::" →
                // ["fe80", "", ""]). If there are more segments after
                // this one it is a genuine second "::" which is illegal.
                if iter.peek().is_none() {
                    break;
                }
                return None;
            }
            zero_run_at = Some(groups.len());
            // If we're at the trailing `::` (last component empty), peek
            // and stop.
            if iter.peek().is_none() {
                break;
            }
            continue;
        }
        // A dotted-quad tail (RFC 4291 §2.2 form 3). Only valid as the
        // final component: anything after it would be a group beyond
        // the 128th bit.
        if part.contains('.') {
            if iter.peek().is_some() {
                return None;
            }
            let quad = parse_ipv4(part)?;
            groups.push(u16::from_be_bytes([quad[0], quad[1]]));
            groups.push(u16::from_be_bytes([quad[2], quad[3]]));
            if groups.len() > 8 {
                return None;
            }
            break;
        }
        // Hex digits only: `u16::from_str_radix` would also accept a
        // leading '+'.
        if part.len() > 4 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let value = u16::from_str_radix(part, 16).ok()?;
        groups.push(value);
        if groups.len() > 8 {
            return None;
        }
    }
    let total = groups.len();
    let elided = 8usize.checked_sub(total)?;
    match zero_run_at {
        None => {
            if total != 8 {
                return None;
            }
            let mut out = [0u8; 16];
            for (i, g) in groups.iter().enumerate() {
                out[2 * i] = (g >> 8) as u8;
                out[2 * i + 1] = (g & 0xff) as u8;
            }
            Some(out)
        }
        Some(at) => {
            if total >= 8 {
                return None;
            }
            let mut out_groups = [0u16; 8];
            for (i, g) in groups[..at].iter().enumerate() {
                out_groups[i] = *g;
            }
            for (i, g) in groups[at..].iter().enumerate() {
                out_groups[at + elided + i] = *g;
            }
            let mut out = [0u8; 16];
            for (i, g) in out_groups.iter().enumerate() {
                out[2 * i] = (g >> 8) as u8;
                out[2 * i + 1] = (g & 0xff) as u8;
            }
            Some(out)
        }
    }
}

// ---------------------------------------------------------------------------
// SAN extension extraction
// ---------------------------------------------------------------------------

fn find_san(cert: &Certificate) -> Result<SubjectAltName, IdentityError> {
    let exts = cert
        .tbs_certificate()
        .extensions()
        .ok_or(IdentityError::MissingSan)?;
    // Counted rather than found: `find` would silently take the first of
    // several, and which instance a validator reads is exactly the thing
    // an attacker exploits when two implementations choose differently.
    // `pkix-path::check_duplicate_extensions` rejects these during path
    // validation; this keeps the standalone path in agreement.
    let mut found = exts.iter().filter(|e| e.extn_id == OID_SUBJECT_ALT_NAME);
    let ext = found.next().ok_or(IdentityError::MissingSan)?;
    if found.next().is_some() {
        return Err(IdentityError::DuplicateSan);
    }
    SubjectAltName::from_der(ext.extn_value.as_bytes()).map_err(|_| IdentityError::MalformedSan)
}

#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------
    // ServerName::dns_name
    // -----------------------------------------------------------------

    #[test]
    fn dns_name_accepts_simple() {
        let n = ServerName::dns_name("example.com").unwrap();
        match n.repr {
            ServerNameRepr::Dns(Cow::Borrowed(s)) => assert_eq!(s, "example.com"),
            _ => panic!("expected borrowed DNS name"),
        }
    }

    #[test]
    fn dns_name_lowercases_ascii() {
        let n = ServerName::dns_name("EXAMPLE.com").unwrap();
        match n.repr {
            ServerNameRepr::Dns(Cow::Owned(ref s)) => assert_eq!(s, "example.com"),
            _ => panic!("expected owned (lower-cased) DNS name"),
        }
    }

    #[test]
    fn dns_name_strips_trailing_dot() {
        let n = ServerName::dns_name("example.com.").unwrap();
        match n.repr {
            ServerNameRepr::Dns(Cow::Borrowed(s)) => assert_eq!(s, "example.com"),
            _ => panic!("expected borrowed DNS name without trailing dot"),
        }
    }

    #[test]
    fn dns_name_rejects_empty() {
        assert_eq!(
            ServerName::dns_name("").err(),
            Some(IdentityError::MalformedInput),
        );
        assert_eq!(
            ServerName::dns_name(".").err(),
            Some(IdentityError::MalformedInput),
        );
    }

    #[test]
    fn dns_name_rejects_leading_or_embedded_dot() {
        assert_eq!(
            ServerName::dns_name(".example.com").err(),
            Some(IdentityError::MalformedInput),
        );
        assert_eq!(
            ServerName::dns_name("foo..bar").err(),
            Some(IdentityError::MalformedInput),
        );
    }

    #[test]
    fn dns_name_rejects_wildcards() {
        // Wildcards belong on certs, not on target identities.
        assert_eq!(
            ServerName::dns_name("*.example.com").err(),
            Some(IdentityError::MalformedInput),
        );
        assert_eq!(
            ServerName::dns_name("*").err(),
            Some(IdentityError::MalformedInput),
        );
    }

    #[test]
    fn dns_name_rejects_hyphen_at_label_boundary() {
        assert_eq!(
            ServerName::dns_name("-bad.example.com").err(),
            Some(IdentityError::MalformedInput),
        );
        assert_eq!(
            ServerName::dns_name("bad-.example.com").err(),
            Some(IdentityError::MalformedInput),
        );
    }

    #[test]
    fn dns_name_rejects_overlong() {
        // 254 octets total (one over the limit).
        let long =
            "a".repeat(63) + "." + &"b".repeat(63) + "." + &"c".repeat(63) + "." + &"d".repeat(62);
        assert!(long.len() == 254);
        assert_eq!(
            ServerName::dns_name(&long).err(),
            Some(IdentityError::MalformedInput),
        );
        // Single label over 63 octets.
        let toolong_label = "x".repeat(64) + ".example.com";
        assert_eq!(
            ServerName::dns_name(&toolong_label).err(),
            Some(IdentityError::MalformedInput),
        );
    }

    #[test]
    fn dns_name_accepts_at_length_limit() {
        // 253 octets total (at the limit, RFC 1035 §2.3.4).
        // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253.
        let domain =
            "a".repeat(63) + "." + &"b".repeat(63) + "." + &"c".repeat(63) + "." + &"d".repeat(61);
        assert_eq!(domain.len(), 253);
        let n = ServerName::dns_name(&domain).unwrap();
        assert!(matches!(n.repr, ServerNameRepr::Dns(_)));
    }

    #[test]
    fn dns_name_idn_u_label_converted_to_a_label() {
        // bücher.example → xn--bcher-kva.example
        let n = ServerName::dns_name("bücher.example").unwrap();
        match n.repr {
            ServerNameRepr::Dns(Cow::Owned(ref s)) => assert_eq!(s, "xn--bcher-kva.example"),
            _ => panic!(
                "expected owned (A-label-converted) DNS name; got {:?}",
                n.repr
            ),
        }
    }

    // -----------------------------------------------------------------
    // ServerName::ip_address
    // -----------------------------------------------------------------

    /// RFC 4291 §2.2 form 3: `x:x:x:x:x:x:d.d.d.d`, including the
    /// `::ffff:` mapped form operators actually write in config.
    ///
    /// Oracle: `core::net::Ipv6Addr`, which accepts the same RFC 4291
    /// grammar. This crate is no_std -- which is why the parser is
    /// hand-rolled -- and `core::net` is available to compare against.
    #[test]
    fn ip_address_accepts_ipv4_in_ipv6() {
        for s in [
            "::ffff:192.0.2.1",
            "::192.0.2.1",
            "64:ff9b::192.0.2.33",
            "2001:db8:0:0:0:0:192.0.2.1",
            "2001:db8::192.0.2.1",
        ] {
            let ours =
                ServerName::ip_address(s).unwrap_or_else(|e| panic!("{s} should parse: {e:?}"));
            let theirs: core::net::Ipv6Addr = s.parse().expect("core::net parses it too");
            assert_eq!(
                ours.as_ip_bytes().expect("an IP ServerName"),
                &theirs.octets()[..],
                "{s}"
            );
        }
    }

    /// The dotted tail is only valid last, and only as a dotted quad.
    #[test]
    fn ip_address_rejects_a_misplaced_or_malformed_dotted_tail() {
        for s in [
            "::ffff:192.0.2.1:1", // a group after the tail
            "::192.0.2",          // three octets
            "::192.0.2.1.5",      // five
            "::1.2.3.256",        // out of range
            "::192.0.2.01",       // leading zero, per parse_ipv4
            "1.2.3.4::",          // tail first
            "::ffff:192.0.2.1:",  // trailing colon after the tail
        ] {
            assert!(ServerName::ip_address(s).is_err(), "{s} must not parse");
        }
    }

    /// A mapped address does NOT match a 4-byte iPAddress SAN for the
    /// same IPv4 address, and this is the deliberate part.
    ///
    /// An iPAddress SAN is raw octets (RFC 5280 §4.2.1.6), so a
    /// certificate asserting 192.0.2.1 asserts four of them. Treating
    /// the 16-byte mapped form as equivalent would let a certificate
    /// issued for an IPv4 address authenticate a connection to an IPv6
    /// one. RFC 6125 and RFC 9525 say nothing about the mapped form,
    /// so the narrow reading is the safe one.
    #[test]
    fn a_mapped_address_is_not_the_same_identity_as_its_ipv4_form() {
        let mapped = ServerName::ip_address("::ffff:192.0.2.1").expect("parses");
        let plain = ServerName::ip_address("192.0.2.1").expect("parses");
        assert_eq!(mapped.as_ip_bytes().expect("ip").len(), 16);
        assert_eq!(plain.as_ip_bytes().expect("ip").len(), 4);
        assert_ne!(
            mapped.as_ip_bytes().expect("ip"),
            plain.as_ip_bytes().expect("ip"),
            "the two forms are different byte strings and so different identities"
        );
    }

    #[test]
    fn ip_address_v4() {
        let n = ServerName::ip_address("192.0.2.1").unwrap();
        match n.repr {
            ServerNameRepr::Ip(IpRepr::V4([192, 0, 2, 1])) => {}
            _ => panic!("expected V4(192.0.2.1)"),
        }
    }

    #[test]
    fn ip_address_v4_rejects_octal_form() {
        assert!(ServerName::ip_address("192.000.2.01").is_err());
    }

    #[test]
    fn ip_address_v4_rejects_out_of_range() {
        assert!(ServerName::ip_address("256.0.0.1").is_err());
        assert!(ServerName::ip_address("1.2.3").is_err());
        assert!(ServerName::ip_address("1.2.3.4.5").is_err());
    }

    #[test]
    fn ip_address_v6() {
        let n = ServerName::ip_address("2001:db8::1").unwrap();
        let expected = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        match n.repr {
            ServerNameRepr::Ip(IpRepr::V6(bytes)) => assert_eq!(bytes, expected),
            _ => panic!("expected V6"),
        }
    }

    #[test]
    fn ip_address_v6_bracketed() {
        let n = ServerName::ip_address("[2001:db8::1]").unwrap();
        match n.repr {
            ServerNameRepr::Ip(IpRepr::V6(_)) => {}
            _ => panic!("expected V6 from bracketed form"),
        }
    }

    #[test]
    fn ip_address_v6_all_zero() {
        let n = ServerName::ip_address("::").unwrap();
        match n.repr {
            ServerNameRepr::Ip(IpRepr::V6(b)) => assert_eq!(b, [0u8; 16]),
            _ => panic!("expected V6 all-zero"),
        }
    }

    #[test]
    fn ip_address_v6_full() {
        let n = ServerName::ip_address("2001:db8:0:0:0:0:0:1").unwrap();
        let expected = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        match n.repr {
            ServerNameRepr::Ip(IpRepr::V6(b)) => assert_eq!(b, expected),
            _ => panic!("expected V6"),
        }
    }

    #[test]
    fn ip_address_v6_trailing_double_colon_fe80() {
        // "fe80::" = fe80:0:0:0:0:0:0:0
        let n = ServerName::ip_address("fe80::").unwrap();
        let expected = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        match n.repr {
            ServerNameRepr::Ip(IpRepr::V6(b)) => assert_eq!(b, expected),
            _ => panic!("expected V6 for fe80::"),
        }
    }

    #[test]
    fn ip_address_v6_trailing_double_colon_2001_db8() {
        // "2001:db8::" = 2001:db8:0:0:0:0:0:0
        let n = ServerName::ip_address("2001:db8::").unwrap();
        let expected = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        match n.repr {
            ServerNameRepr::Ip(IpRepr::V6(b)) => assert_eq!(b, expected),
            _ => panic!("expected V6 for 2001:db8::"),
        }
    }

    #[test]
    fn ip_address_v6_loopback() {
        // "::1" = 0:0:0:0:0:0:0:1
        let n = ServerName::ip_address("::1").unwrap();
        let expected = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        match n.repr {
            ServerNameRepr::Ip(IpRepr::V6(b)) => assert_eq!(b, expected),
            _ => panic!("expected V6 for ::1"),
        }
    }

    #[test]
    fn ip_address_rejects_zone_id() {
        assert!(ServerName::ip_address("fe80::1%eth0").is_err());
    }

    #[test]
    fn ip_address_rejects_malformed() {
        assert!(ServerName::ip_address("").is_err());
        assert!(ServerName::ip_address("not-an-ip").is_err());
        assert!(ServerName::ip_address("2001::db8::1").is_err()); // two `::`
        assert!(ServerName::ip_address("[2001:db8::1").is_err()); // missing ]
    }

    // -----------------------------------------------------------------
    // matches_dns_san pure-fn tests (RFC 6125 §6.4.3)
    // -----------------------------------------------------------------

    #[test]
    fn san_exact_match_case_insensitive() {
        assert!(matches_dns_san("Example.COM", "example.com"));
        assert!(matches_dns_san("example.com.", "example.com")); // SAN trailing dot tolerated
        assert!(!matches_dns_san("example.org", "example.com"));
    }

    #[test]
    fn san_wildcard_matches_single_label() {
        assert!(matches_dns_san("*.foo.com", "a.foo.com"));
        assert!(matches_dns_san("*.foo.com", "WWW.FOO.COM"));
        assert!(!matches_dns_san("*.foo.com", "a.b.foo.com"));
        assert!(!matches_dns_san("*.foo.com", "foo.com"));
    }

    #[test]
    fn san_wildcard_rejects_bare_asterisk() {
        assert!(!matches_dns_san("*", "anything.com"));
        assert!(!matches_dns_san("*.", "anything.com"));
    }

    #[test]
    fn san_wildcard_rejects_single_label_tld() {
        // Conservative structural rule (defense-in-depth against PSL gaps).
        assert!(!matches_dns_san("*.com", "anything.com"));
    }

    #[test]
    fn san_wildcard_rejects_embedded_wildcards() {
        assert!(!matches_dns_san("*.foo.*.com", "a.foo.b.com"));
        assert!(!matches_dns_san("foo.*.com", "foo.bar.com"));
        assert!(!matches_dns_san("f*o.example.com", "foo.example.com"));
        assert!(!matches_dns_san("*foo.example.com", "myfoo.example.com"));
    }

    // -----------------------------------------------------------------
    // IdentityError Display
    // -----------------------------------------------------------------

    #[test]
    fn identity_error_display_covers_all_variants() {
        for err in [
            IdentityError::MalformedInput,
            IdentityError::NoMatchingSan,
            IdentityError::MissingSan,
            IdentityError::MalformedSan,
        ] {
            let s = alloc::format!("{err}");
            assert!(!s.is_empty());
        }
    }

    // -----------------------------------------------------------------
    // MailboxName::parse
    // -----------------------------------------------------------------

    #[test]
    fn mailbox_parse_simple_ascii() {
        let m = MailboxName::parse("alice@example.com").unwrap();
        assert_eq!(m.local, "alice");
        assert_eq!(m.domain_a_label, "example.com");
        assert!(!m.is_internationalized);
    }

    #[test]
    fn mailbox_parse_lowercases_domain() {
        let m = MailboxName::parse("alice@Example.COM").unwrap();
        assert_eq!(m.local, "alice");
        assert_eq!(m.domain_a_label, "example.com");
    }

    #[test]
    fn mailbox_parse_preserves_local_case() {
        let m = MailboxName::parse("Alice@example.com").unwrap();
        assert_eq!(m.local, "Alice");
    }

    #[test]
    fn mailbox_parse_internationalized_local_part() {
        let m = MailboxName::parse("用户@example.com").unwrap();
        assert_eq!(m.local, "用户");
        assert_eq!(m.domain_a_label, "example.com");
        assert!(m.is_internationalized);
    }

    #[test]
    fn mailbox_parse_u_label_domain_normalizes_to_a_label() {
        let m = MailboxName::parse("user@bücher.example").unwrap();
        assert_eq!(m.domain_a_label, "xn--bcher-kva.example");
    }

    #[test]
    fn mailbox_parse_rejects_missing_at() {
        assert_eq!(
            MailboxName::parse("alice.example.com").err(),
            Some(IdentityError::MalformedInput),
        );
    }

    #[test]
    fn mailbox_parse_rejects_empty_parts() {
        assert_eq!(
            MailboxName::parse("@example.com").err(),
            Some(IdentityError::MalformedInput),
        );
        assert_eq!(
            MailboxName::parse("alice@").err(),
            Some(IdentityError::MalformedInput),
        );
        assert_eq!(
            MailboxName::parse("@").err(),
            Some(IdentityError::MalformedInput)
        );
    }

    #[test]
    fn mailbox_parse_rejects_whitespace_in_local() {
        assert_eq!(
            MailboxName::parse("a b@example.com").err(),
            Some(IdentityError::MalformedInput),
        );
    }

    #[test]
    fn mailbox_parse_rejects_quoted_local() {
        assert_eq!(
            MailboxName::parse("\"a b\"@example.com").err(),
            Some(IdentityError::MalformedInput),
        );
    }

    #[test]
    fn mailbox_parse_rejects_double_at() {
        assert_eq!(
            MailboxName::parse("a@b@example.com").err(),
            Some(IdentityError::MalformedInput),
        );
    }

    #[test]
    fn mailbox_parse_rejects_leading_or_double_dot_in_local() {
        assert_eq!(
            MailboxName::parse(".alice@example.com").err(),
            Some(IdentityError::MalformedInput),
        );
        assert_eq!(
            MailboxName::parse("alice.@example.com").err(),
            Some(IdentityError::MalformedInput),
        );
        assert_eq!(
            MailboxName::parse("ali..ce@example.com").err(),
            Some(IdentityError::MalformedInput),
        );
    }

    #[test]
    fn mailbox_parse_accepts_atext_specials() {
        // RFC 5322 §3.2.3 atext: !#$%&'*+-/=?^_`{|}~ are all legal.
        for ch in "!#$%&'*+-/=?^_`{|}~".chars() {
            let s = alloc::format!("a{ch}b@example.com");
            assert!(
                MailboxName::parse(&s).is_ok(),
                "should accept atext char {ch:?} in local-part"
            );
        }
    }

    #[test]
    fn mailbox_parse_rejects_bad_domain() {
        assert_eq!(
            MailboxName::parse("alice@-bad.com").err(),
            Some(IdentityError::MalformedInput),
        );
        assert_eq!(
            MailboxName::parse("alice@..").err(),
            Some(IdentityError::MalformedInput),
        );
    }

    #[test]
    fn mailbox_parse_rejects_forbidden_chars_in_internationalized_local() {
        // The character loop in `parse` and `validate_ascii_local_part`
        // overlap for ASCII input: every character the loop rejects is
        // also non-`atext`, so `mailbox_parse_rejects_whitespace_in_local`
        // and `mailbox_parse_rejects_quoted_local` prove nothing about the
        // loop -- the ASCII validator would refuse those inputs with the
        // loop deleted entirely.
        //
        // A non-ASCII local-part skips `validate_ascii_local_part`
        // (RFC 6531 permits UTF-8 there, and `atext` does not describe
        // it), so the loop is the only thing standing between these
        // characters and an accepted mailbox. `<`, `>`, `,` and `"` are
        // the RFC 5322 §3.2.3 specials that terminate an address in a
        // header field: accepting one inside a local-part would let a
        // certificate assert a mailbox that a header parser reads as
        // two.
        for ch in [' ', '\t', '\0', '<', '>', ',', '"'] {
            let s = alloc::format!("用户{ch}x@example.com");
            assert_eq!(
                MailboxName::parse(&s).err(),
                Some(IdentityError::MalformedInput),
                "should reject {ch:?} in a non-ASCII local-part"
            );
        }
        // The control: the same shape without a forbidden character is
        // accepted, so the loop is what the assertions above measure and
        // not some unrelated refusal of non-ASCII input.
        assert!(MailboxName::parse("用户x@example.com").is_ok());
    }

    // -----------------------------------------------------------------
    // The public accessors
    //
    // Every test above reads the private fields (`m.local`,
    // `m.domain_a_label`, `n.repr`) directly, so the accessors a
    // consumer actually calls were unexercised: `local_part` could
    // return the domain, `as_dns_name` could return `None` for every
    // DNS name, and nothing in the crate would notice.
    // -----------------------------------------------------------------

    #[test]
    fn mailbox_accessors_return_the_parsed_halves() {
        let m = MailboxName::parse("Alice.Smith@Example.COM").unwrap();
        assert_eq!(m.local_part(), "Alice.Smith");
        assert_eq!(m.domain(), "example.com");
        assert!(!m.is_internationalized());
    }

    #[test]
    fn mailbox_is_internationalized_follows_the_local_part_only() {
        // RFC 8398 §3 keys SmtpUTF8Mailbox off the local-part, so a
        // U-label domain with an ASCII local-part is not an
        // internationalized mailbox and must still match rfc822Name.
        assert!(
            MailboxName::parse("用户@example.com")
                .unwrap()
                .is_internationalized()
        );
        assert!(
            !MailboxName::parse("user@bücher.example")
                .unwrap()
                .is_internationalized()
        );
    }

    #[test]
    fn mailbox_display_is_local_at_domain() {
        let m = MailboxName::parse("Alice@Example.COM").unwrap();
        assert_eq!(alloc::format!("{m}"), "Alice@example.com");
    }

    #[test]
    fn server_name_accessors_discriminate_dns_from_ip() {
        let dns = ServerName::dns_name("Example.COM").unwrap();
        assert_eq!(dns.as_dns_name(), Some("example.com"));
        assert_eq!(dns.as_ip_bytes(), None);

        let v4 = ServerName::ip_address("192.0.2.1").unwrap();
        assert_eq!(v4.as_dns_name(), None);
        assert_eq!(v4.as_ip_bytes(), Some(&[192u8, 0, 2, 1][..]));

        let v6 = ServerName::ip_address("::1").unwrap();
        assert_eq!(v6.as_dns_name(), None);
        assert_eq!(
            v6.as_ip_bytes(),
            Some(&[0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1][..])
        );
    }

    #[test]
    fn server_name_display_renders_the_identity() {
        // A verification failure is reported against a name; an empty or
        // wrong rendering here corrupts every such message.
        assert_eq!(
            alloc::format!("{}", ServerName::dns_name("Example.COM").unwrap()),
            "example.com"
        );
        assert_eq!(
            alloc::format!("{}", ServerName::ip_address("192.0.2.1").unwrap()),
            "192.0.2.1"
        );
        // Uncompressed, deliberately: see the comment on the impl.
        assert_eq!(
            alloc::format!("{}", ServerName::ip_address("2001:db8::1").unwrap()),
            "[2001:db8:0:0:0:0:0:1]"
        );
    }

    // -----------------------------------------------------------------
    // Boundaries the existing cases miss
    // -----------------------------------------------------------------

    #[test]
    fn ip_address_v4_accepts_the_largest_octet() {
        // `ip_address_v4_rejects_out_of_range` uses 256, which an
        // off-by-one in the range check (`value >= 255`) also rejects.
        // Only 255 itself distinguishes the two.
        let n = ServerName::ip_address("255.255.255.255").unwrap();
        match n.repr {
            ServerNameRepr::Ip(IpRepr::V4(b)) => assert_eq!(b, [255, 255, 255, 255]),
            _ => panic!("expected V4"),
        }
    }

    #[test]
    fn ip_address_v6_places_every_group_after_the_elision() {
        // Every other `::` case here has at most one group following the
        // elision, so the loop that writes them runs at most once and the
        // index arithmetic (`at + elided + i`) is never exercised for
        // i > 0. Two trailing groups pin it: an error in that expression
        // writes the second group to the wrong position, which does not
        // fail to parse -- it parses as a different address.
        let n = ServerName::ip_address("2001:db8::1:2").unwrap();
        let expected = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2];
        match n.repr {
            ServerNameRepr::Ip(IpRepr::V6(b)) => assert_eq!(b, expected),
            _ => panic!("expected V6"),
        }
    }

    #[test]
    fn dns_name_accepts_underscore_labels() {
        // Underscore is non-LDH, and `validate_ascii_label` tolerates it
        // on purpose: `_dmarc`, `_domainkey` and SRV names are real
        // hostnames a caller will hand us. Nothing asserted that before,
        // so narrowing the accepted set to strict LDH was invisible.
        let n = ServerName::dns_name("_dmarc.example.com").unwrap();
        assert_eq!(n.as_dns_name(), Some("_dmarc.example.com"));
    }

    // -----------------------------------------------------------------
    // dns_name_matches_pattern (the public wildcard rule)
    //
    // Exported for RFC 8461 §4.1, where the patterns come from an
    // MTA-STS policy file rather than a certificate. No caller lives in
    // this crate, so the whole function could be replaced by `true` and
    // every test here still passed.
    // -----------------------------------------------------------------

    #[test]
    fn dns_name_matches_pattern_applies_the_wildcard_rule() {
        assert!(dns_name_matches_pattern("mx.example.com", "mx.example.com"));
        assert!(dns_name_matches_pattern("*.example.com", "mx.example.com"));

        // Left-most label only, and it must match exactly one label.
        assert!(!dns_name_matches_pattern("*.example.com", "example.com"));
        assert!(!dns_name_matches_pattern(
            "*.example.com",
            "a.mx.example.com"
        ));
        // Public-suffix-shaped wildcard.
        assert!(!dns_name_matches_pattern("*.com", "example.com"));
        // Embedded wildcard. The reference identity is caller-supplied
        // here -- unlike the certificate path, nothing has normalized it
        // -- so it can itself contain the `*` that a defeated
        // embedded-wildcard check would match against.
        assert!(!dns_name_matches_pattern("*.foo.*.com", "x.foo.*.com"));
    }

    // --- RFC 6532 §3 NFC comparison (PKIX-5avs) ------------------------
    //
    // The same mailbox can be spelled two ways. U+00E9 (é, one code
    // point) and U+0065 U+0301 (e + combining acute) are canonically
    // equivalent: NFC composes the second into the first. A certificate
    // issued with one spelling and a caller asking with the other name
    // the same person.
    //
    // RFC 6532 §3 says NFC SHOULD be used and NFKC SHOULD NOT. Both
    // halves are checked: canonical equivalence matches under the `nfc`
    // feature, compatibility equivalence never does.

    const COMPOSED_LOCAL: &str = "jos\u{00e9}";
    const DECOMPOSED_LOCAL: &str = "jose\u{0301}";

    /// Whatever the feature does to matching, the parsed value keeps the
    /// bytes it was given: a caller re-encoding a mailbox into a
    /// certificate, or showing one to a person, needs what was there.
    #[test]
    fn local_part_is_returned_as_supplied_in_either_build() {
        let a = MailboxName::parse("jos\u{00e9}@example.com").expect("composed");
        let b = MailboxName::parse("jose\u{0301}@example.com").expect("decomposed");
        assert_eq!(a.local_part(), COMPOSED_LOCAL);
        assert_eq!(b.local_part(), DECOMPOSED_LOCAL);
        assert_ne!(
            a.local_part(),
            b.local_part(),
            "the two spellings differ as bytes, which is the problem NFC solves"
        );
    }

    /// ASCII is already NFC, so it behaves identically either way and
    /// the fast path never reaches the normalizer.
    #[test]
    fn ascii_local_parts_compare_the_same_either_way() {
        assert!(local_parts_match("alice", "alice"));
        assert!(!local_parts_match("alice", "bob"));
        assert!(
            !local_parts_match("Alice", "alice"),
            "local-parts are case-sensitive"
        );
    }

    #[cfg(feature = "nfc")]
    #[test]
    fn canonically_equivalent_local_parts_match_under_nfc() {
        assert!(
            local_parts_match(COMPOSED_LOCAL, DECOMPOSED_LOCAL),
            "NFC should compose e + U+0301 into U+00E9"
        );
        assert!(
            local_parts_match(DECOMPOSED_LOCAL, COMPOSED_LOCAL),
            "and symmetrically"
        );
    }

    /// NFKC folds compatibility characters: U+FB00 (ﬀ) to "ff", U+FF41
    /// (fullwidth a) to "a". RFC 6532 §3 says SHOULD NOT, because it
    /// would make visually distinct mailboxes equal.
    #[cfg(feature = "nfc")]
    #[test]
    fn compatibility_equivalent_local_parts_stay_distinct() {
        assert!(
            !local_parts_match("o\u{FB00}ice", "office"),
            "the ff ligature is NFKC-equal to ff and must not match"
        );
        assert!(
            !local_parts_match("\u{FF41}lice", "alice"),
            "fullwidth a is NFKC-equal to a and must not match"
        );
    }

    /// The documented default. Refusal rather than a match: no false
    /// positive, and it does refuse a certificate that legitimately
    /// names the mailbox.
    #[cfg(not(feature = "nfc"))]
    #[test]
    fn canonically_equivalent_local_parts_do_not_match_without_nfc() {
        assert!(!local_parts_match(COMPOSED_LOCAL, DECOMPOSED_LOCAL));
    }
}
