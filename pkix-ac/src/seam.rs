//! The authorization seam: what this crate established, and nothing it decided.
//!
//! # The line
//!
//! `pkix-ac` already decided *parse all, interpret none*: RFC 5755 §4.4's
//! six attribute types parse, and none is interpreted, because deciding
//! what a `Clearance` permits is security policy belonging to the
//! application. It turns on a policy identifier the application owns, a
//! lattice it defines, and often a classification scheme no library
//! should encode.
//!
//! This module is that decision given a shape. [`AuthorizationInputs`]
//! carries the facts an authorization decision needs and **no API here
//! returns a verdict**. There is no `is_authorized`, no `permits`, no
//! `dominates`. A host reads the attributes, evaluates them against its
//! own policy, and reaches its own conclusion.
//!
//! ## What the seam supplies
//!
//! * the attribute OIDs and their raw values, uninterpreted
//! * the holder binding, as a fact already established
//! * the evaluation time
//!
//! ## What it deliberately does not supply
//!
//! * **no comparability assumption** between attribute values
//! * **no lattice**
//! * **no ordering**
//!
//! Those three are the temptation, and the reason to resist them is that
//! comparability is a property of the *scheme*, not of the type. ESS and
//! X.411 security labels really are lattice-ordered: `UNCLASSIFIED`
//! below `CONFIDENTIAL` below `SECRET`, dominance is meaningful, and
//! there is a subject-clearance concept. Traffic Light Protocol is not
//! that shape — its levels govern onward *sharing permission* rather
//! than subject clearance — and plenty of schemes have no
//! subject-clearance concept at all. A seam that handed back an ordering
//! would have decided that clearances compare, and a host whose scheme
//! does not could not un-decide it.
//!
//! So the rule is mechanical, and
//! `tests/seam_supplies_no_ordering.rs` pins it: **no type crossing this
//! seam implements `Ord` or `PartialOrd`.** `Eq` and `PartialEq` are
//! fine, because equality is scheme-independent — two attribute values
//! are the same octets or they are not. `PartialOrd` is excluded along
//! with `Ord` and that exclusion is the less obvious half: `PartialOrd`
//! does not claim a total order, it claims *a partial order exists and
//! some values are incomparable*, which still places comparability in
//! the type.
//!
//! # The identity line, which is the one that gets crossed by accident
//!
//! Holder binding is RFC 5755's job and this crate does it:
//! [`AttributeCertificate::matches_holder`] implements §4.2.2, and
//! `pkix-chain::verify_attribute_cert` refuses an AC issued to a
//! different holder. **Whether a clearance dominates a label is the
//! caller's, always. Who the holder is, is not.**
//!
//! The tempting failure is a policy module that also decides identity.
//! Once a host is evaluating predicates over attributes it is a short
//! step to having it decide which entity the attributes belong to — and
//! at that point the holder binding RFC 5755 specifies has been quietly
//! replaced by application code with no specification behind it.
//!
//! The seam is built so that mistake looks like one.
//! [`AuthorizationInputs`] cannot be constructed without a holder
//! certificate that already matched: [`AuthorizationInputs::establish`]
//! takes the holder's certificate and returns `None` if the binding does
//! not hold, so a host cannot obtain the attributes *at all* without the
//! binding having been checked first. [`HolderBinding`] then records
//! which of §4.2.2's three forms matched, which tells a host what was
//! verified without inviting them to re-decide it.
//!
//! The same confusion is prevented structurally elsewhere in RFC 5755,
//! which is the precedent for doing it here rather than warning about
//! it: §4.5 forbids an AC issuer from being a CA, and that is what stops
//! a PKI CA being reused as an attribute authority.
//!
//! # RFC 5755 §4.4's six attribute types
//!
//! All six are passed through uninterpreted. The crate decodes none of
//! them, and that is the same decision for each, for the same reason:
//!
//! | attribute | why it is not interpreted here |
//! |---|---|
//! | `Clearance` | a policy OID the application owns, over a classification scheme it defines |
//! | `Role` | role semantics are the deployment's; `roleName` is a `GeneralName` with no profile-wide meaning |
//! | `Group` | group membership means whatever the issuing authority's directory says |
//! | `ChargingIdentity` | an accounting identity, meaningful only to the billing system |
//! | `AccessIdentity` | an identity *for access control*, which is the host's decision surface |
//! | `ServiceAuthenticationInfo` | carries an authentication secret for a service; decoding it here would mean holding it |
//!
//! A host matches on the OID and decodes the values its deployment
//! understands.
//!
//! # Whether this seam is general, and how that was checked
//!
//! `PKIX-9x9a.3` asked for two implementations written against the
//! seam and then discarded — one lattice-ordered in the ESS/X.411
//! shape where dominance is meaningful, one in the TLP shape where
//! labels are opaque tags and nothing dominates anything. The second
//! was the one that mattered: a seam built while looking only at the
//! first would have an ordering baked in somewhere.
//!
//! Both were written and both are gone. What they found:
//!
//! * **Neither forced a change to the seam**, which the bead itself
//!   flagged as "a slightly suspicious" result. It is honest here only
//!   because [`values_for`](AuthorizationInputs::values_for) was added
//!   before they were written, so it was not *forced* by them so much
//!   as confirmed.
//! * **The lattice host put `Ord` on its own type**, not on anything
//!   from here — `Classification` was its vocabulary and the comparison
//!   was `got >= floor` over values it decoded itself. That is the
//!   design working: the ordering exists, in the host.
//! * **The TLP host never reached for an ordering**, because its policy
//!   was a set-membership test. It did not fight the types, which is
//!   `PKIX-9x9a.1`'s fourth acceptance criterion demonstrated rather
//!   than asserted.
//! * **Both used exactly one method.** That is the real finding, and it
//!   is the opposite of the worry. The fear was a seam shaped like one
//!   customer; what turned up is a seam slightly *wider* than either
//!   customer needed — [`holder_binding`](AuthorizationInputs::holder_binding)
//!   and [`evaluated_at_unix`](AuthorizationInputs::evaluated_at_unix)
//!   are audit facts rather than decision inputs, and they now say so.

use der::asn1::ObjectIdentifier;
use x509_cert::Certificate;

use crate::AttributeCertificate;
use crate::types::Attribute;

/// Which of RFC 5755 §4.2.2's three forms bound the AC to its holder.
///
/// A fact about what was checked, not a question. Deliberately carries
/// no ordering: the three forms are different, not ranked.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum HolderBinding {
    /// `baseCertificateID` — the holder's public-key certificate was
    /// named by issuer and serial number, and matched.
    BaseCertificateId,
    /// `entityName` — a `GeneralName` matched the holder certificate's
    /// subject or one of its `subjectAltName` entries.
    EntityName,
    /// `objectDigestInfo` — the holder was identified by a digest over
    /// an object rather than by name.
    ObjectDigestInfo,
}

/// The facts an authorization decision needs, and nothing more.
///
/// Constructible only via [`establish`](Self::establish), which requires
/// the holder binding to hold. See the [module docs](self) for the line
/// this type draws and why it supplies no ordering.
///
/// Carries no `Ord` or `PartialOrd`, by design.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorizationInputs<'a> {
    attributes: &'a [Attribute],
    binding: HolderBinding,
    evaluated_at_unix: u64,
}

impl<'a> AuthorizationInputs<'a> {
    /// Establish the inputs for `ac` against `holder_cert`.
    ///
    /// Returns `None` when the holder binding does not hold, so a host
    /// cannot reach the attributes without it having been checked. That
    /// is the identity line enforced by construction rather than by
    /// documentation — see the [module docs](self).
    ///
    /// This checks the *binding* only. It does not verify the AC's
    /// signature or profile: do that with
    /// [`AttributeCertificate::validate`] first. The two are separate
    /// because they fail for different reasons and a caller may hold a
    /// validated AC across several holder checks.
    #[must_use]
    pub fn establish(
        ac: &'a AttributeCertificate,
        holder_cert: &Certificate,
        evaluated_at_unix: u64,
    ) -> Option<Self> {
        if !ac.matches_holder(holder_cert) {
            return None;
        }
        let holder = &ac.inner().acinfo.holder;
        // Report the form that actually matched. `matches_holder` tries
        // `baseCertificateID` first and `entityName` second, so this
        // mirrors that order rather than the order of the ASN.1.
        let binding = if holder.base_certificate_id.is_some() {
            HolderBinding::BaseCertificateId
        } else if holder.entity_name.is_some() {
            HolderBinding::EntityName
        } else {
            HolderBinding::ObjectDigestInfo
        };
        Some(Self {
            attributes: ac.attributes(),
            binding,
            evaluated_at_unix,
        })
    }

    /// The attributes the AC asserts, uninterpreted.
    ///
    /// An OID and its raw values. The crate decodes none of RFC 5755
    /// §4.4's six types; match on the OID and decode what your
    /// deployment understands.
    #[must_use]
    pub const fn attributes(&self) -> &'a [Attribute] {
        self.attributes
    }

    /// Which §4.2.2 form bound the AC to the holder.
    ///
    /// An **audit fact, not a decision input.** `PKIX-9x9a.3`'s two
    /// throwaway implementations — one lattice-ordered, one with no
    /// comparability — both computed their verdict from
    /// [`values_for`](Self::values_for) alone, and neither consulted
    /// this. It is here so a host can record *what was verified*
    /// alongside the decision it reached, which matters when the record
    /// is read back after an incident. A host that branches on it is
    /// probably re-deciding identity; see the [module docs](self).
    #[must_use]
    pub const fn holder_binding(&self) -> HolderBinding {
        self.binding
    }

    /// The instant the host is evaluating as, in Unix seconds.
    ///
    /// Also an audit fact rather than a decision input, for the same
    /// reason: neither throwaway implementation used it. Validity
    /// windows are [`AttributeCertificate::validate`]'s job and are
    /// already enforced before a host reaches this type, so a host
    /// re-checking the clock here is duplicating a check rather than
    /// adding one.
    #[must_use]
    pub const fn evaluated_at_unix(&self) -> u64 {
        self.evaluated_at_unix
    }

    /// Every value carried under `oid`, uninterpreted.
    ///
    /// A convenience over walking [`attributes`](Self::attributes).
    /// Returns an empty iterator when the AC asserts nothing under that
    /// OID — which is *not* a statement that the holder lacks the
    /// attribute, only that this AC does not assert it. Whether absence
    /// denies anything is the host's policy.
    pub fn values_for(
        &self,
        oid: ObjectIdentifier,
    ) -> impl Iterator<Item = &'a der::Any> + use<'a> {
        self.attributes
            .iter()
            .filter(move |a| a.r#type == oid)
            .flat_map(|a| a.values.iter())
    }
}
