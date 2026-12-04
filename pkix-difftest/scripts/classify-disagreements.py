#!/usr/bin/env python3
"""Classify every recorded ground-truth disagreement, from the data.

`check-disagreements.py` asks whether each disagreement is accounted for.
This asks what it *is*, and answers from the baseline and the corpus
rather than from prose.

Three classes, as PKIX-hbzo.2 names them:

* **scope** -- the corpus tests a rule from a profile or a layer this
  workspace deliberately does not implement. The rationale must name the
  rule, so "out of scope" cannot become a shrug.
* **harness** -- the capability exists here but the harness does not
  drive it, or the harness cannot express the input the corpus states.
* **bug** -- a real defect here. Each gets its own bead.

Plus one the bead's trichotomy does not cover and which the data
demands: **corpus-expectation**, where the corpus asserts a failure that
no implementation produces and that no RFC 5280 6.1 step requires.
Calling that a policy choice would imply a choice was made.

## What is derived, and what is read

Derived, so it cannot drift: the dissent shape (`dissent.py`), and an
independent OpenSSL verdict for every entry, run twice -- once
permissively, once with `-x509_strict -purpose sslserver`. The pair is
the useful part. Permissive OpenSSL is the apples-to-apples comparison
against the harness's own permissive policy, and the difference between
the two runs localises an entry to profile strictness rather than to
path validation.

That probe exists because the harness itself cannot corroborate a limbo
run: OpenSSL and pyca abstain on any chain that states a peer name,
which is nearly every limbo testcase, so the recorded verdicts are
`pkix-path` alone until PKIX-rnsv wires their hostname checks. Rather
than classify 42 entries with no second opinion, this wires OpenSSL's
`-verify_hostname` / `-verify_ip` here.

Read individually, because 42 is readable: the group each entry belongs
to, below. Every rationale is a claim someone made and can be held to.

Writes `disagreement-classification.md`. `--check` compares instead, so
the committed counts cannot drift from the baseline they describe.
Needs `openssl` and the vendored corpus, so it is a local/on-demand
gate; CI's totality gate is `check-disagreements.py`, which needs
neither.

Usage:

    python3 -I pkix-difftest/scripts/classify-disagreements.py [baseline.json] [--check]
"""

from __future__ import annotations

import collections
import datetime
import json
import pathlib
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from dissent import dissent  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[2]
CORPUS = ROOT / "third_party" / "x509-limbo" / "limbo.json"
OUT = ROOT / "pkix-difftest" / "disagreement-classification.md"

#: What the lint layer actually reports, per certificate, for the entries
#: classified `scope`. Produced by
#: `pkix-difftest lint-limbo --ids <scope ids>` with `--features
#: lint-oracles`, and committed because regenerating it needs a release
#: build of the harness while this script otherwise needs only openssl
#: and the corpus. Absent, the coverage section says so rather than
#: claiming everything is covered.
LINT_COVERAGE = ROOT / "pkix-difftest" / "lint-coverage.json"

#: (class, headline, rationale, [entries]).
#:
#: Grouped rather than per-entry because the entries in a group share one
#: reason, and repeating it 9 times would make 9 claims out of one. A
#: group of one is still a group.
GROUPS: list[tuple[str, str, str, list[str]]] = [
    (
        "scope",
        "CABF BR CN/SAN consistency, which is a lint not a path check",
        """
        The corpus cites CABF BR 7.1.4.3: a `CN` holding a hostname MUST
        be "a character-for-character copy of the dNSName entry value
        from the subjectAltName extension". These leaves violate that --
        the `CN` differs from the SAN in letter case, in IPv4 or IPv6
        spelling, in punycode-vs-UTF-8 form, or is absent from the SAN
        altogether.

        In every one of them the subjectAltName *does* contain an exact
        match for the name being verified, so RFC 6125 identity matching
        succeeds on the SAN and RFC 5280 6.1 path validation has nothing
        to object to. Permissive OpenSSL accepts all nine. The rule is
        real but it is an issuance-profile rule, and this workspace puts
        those in `pkix-lint-cabf`, which has `cabf.br.tls.san.required`
        and its neighbours for exactly this.
        """,
        [
            "webpki::cn::case-mismatch",
            "webpki::cn::ipv4-hex-mismatch",
            "webpki::cn::ipv4-leading-zeros-mismatch",
            "webpki::cn::ipv6-non-rfc5952-mismatch",
            "webpki::cn::ipv6-uncompressed-mismatch",
            "webpki::cn::ipv6-uppercase-mismatch",
            "webpki::cn::not-in-san",
            "webpki::cn::punycode-not-in-san",
            "webpki::cn::utf8-vs-punycode-mismatch",
        ],
    ),
    (
        "scope",
        "CABF key-strength floor, which is a policy knob not a path check",
        """
        The corpus cites CABF 6.1.5: an RSA-1024 key, and a modulus whose
        bit length is not divisible by 8, are below the WebPKI floor. RFC
        5280 6.1 has no key-strength step; a verifier that enforces one
        is applying a policy on top. `pkix-path`'s oracle runs a
        permissive `ValidationPolicy` by deliberate choice, and
        permissive OpenSSL accepts both as well.
        """,
        [
            "webpki::forbidden-weak-rsa-key-in-root",
            "webpki::forbidden-rsa-not-divisible-by-8-in-root",
        ],
    ),
    (
        "scope",
        "RFC 5280 issuance conformance, which 6.1 has no step for",
        """
        Each of these is a real RFC 5280 "MUST" -- AKI MUST appear in
        certificates issued by a CA (4.2.1.1), SKI MUST appear in all
        conforming CA certificates (4.2.1.2), a SAN MUST be critical when
        the subject is empty (4.2.1.6) -- and each binds the *issuer* at
        issuance time. Section 6.1's path validation algorithm has no
        step that rejects a chain for any of them, so a validator that
        accepts is conformant to 6.1 while the certificate is not
        conformant to 4.2.

        That is a genuine gap in the standard rather than a disagreement
        about it, and the corpus resolves it the strict way. OpenSSL
        agrees with the corpus only under `-x509_strict`, and accepts all
        of these without it -- which is the cleanest available evidence
        that this is a profile switch and not a path-validation rule.
        Linting a certificate against 4.2 is `pkix-lint`'s job.
        """,
        [
            "rfc5280::aki::intermediate-missing-aki",
            "rfc5280::aki::leaf-missing-aki",
            "rfc5280::ski::intermediate-missing-ski",
            "rfc5280::ski::root-missing-ski",
            "rfc5280::san::noncritical-with-empty-subject",
            "rfc5280::san::underscore-dns",
            "rfc5280::nc::invalid-dnsname-leading-period",
            "webpki::san::san-critical-with-nonempty-subject",
        ],
    ),
    (
        "scope",
        "nameConstraints in an end-entity certificate, which 6.1 ignores",
        """
        RFC 5280 4.2.1.10 places nameConstraints in CA certificates, and
        6.1.3's name-constraint processing reads the extension only from
        certificates that issue others. An end-entity certificate
        carrying one is non-conforming, but there is no 6.1 step that
        rejects the chain for it: the extension simply never gets read.
        Both the critical and non-critical spellings are here, and
        permissive OpenSSL accepts both.
        """,
        [
            "rfc5280::nc::not-allowed-in-ee-critical",
            "rfc5280::nc::not-allowed-in-ee-noncritical",
        ],
    ),
    (
        "scope",
        "an EC key spelled with explicit domain parameters",
        """
        Both certificates convey their EC key as an X9.62
        SpecifiedECDomain -- field, coefficients, generator and order
        inline -- instead of a namedCurve OID. The corpus expects
        failure and cites CABF BR 7.1.3.1.2, "The parameters MUST use
        the namedCurve encoding", not RFC 5280: RFC 5480 2.1.1 permits
        both spellings. So this is a forum profile rule, and
        `pkix-path` reads specifiedCurve deliberately, recovering the
        curve from the parameters.

`cabf.br.tls.spki.ec_named_curve` owns it, and fires on both
        certificates of the chain. It did not when this entry was first
        classified: pkix-lint-cabf had no namedCurve check, so for this
        one requirement "out of scope" meant nothing checked it, and the
        framework-not-policy argument was an IOU rather than a division
        of labour. PKIX-mxj4 is that lint, written before the release
        went out rather than after, so the claim the other 32 entries
        make is true of all 33.

        The row is also newly RECORDED rather than newly created.
        `pkix-path` gained specifiedCurve support in 9f91e734 and
        COMPARISON.md was refreshed, but baseline-limbo.json was not
        regenerated, so the ledger never saw it. It surfaced when
        PKIX-mg8u forced a regeneration -- a committed baseline left
        unregenerated after a behaviour change is a recorded number
        standing in for a measurement nobody retook.
        """,
        [
            "webpki::explicit-curve",
        ],
    ),
    (
        "scope",
        "a nameConstraints extension with both subtree sets absent",
        """
        An intermediate whose `permittedSubtrees` and `excludedSubtrees`
        are both absent. Both fields are OPTIONAL, so the extension is
        well-formed; it just states no constraint, and 6.1.3
        name-constraint processing has nothing to apply. RFC 5280
        4.2.1.10 says a conforming CA MUST state at least one, which
        makes this a syntax rule -- `pkix-lint`'s
        `rfc5280.cert.nc.non_empty` -- rather than a path-validation one.
        Permissive OpenSSL accepts it.

        THIS GROUP USED TO HOLD A SECOND CASE, the sibling whose two
        subtree sets are present but EMPTY SEQUENCEs, on the reasoning
        that a set which permits nothing and excludes nothing is equally
        vacuous. That reasoning was wrong, and PKIX-mg8u retired it: an
        empty `permittedSubtrees` is not the same as an absent one.
        6.1.4(b) intersects the certificate's permitted set into the
        running state, and intersecting with the empty set leaves the
        empty set, after which 6.1.3(b) can admit no name at all. So the
        rejection follows from 6.1 processing and does not need the
        syntax check -- the chain fails because nothing is permitted,
        not because the DER is malformed. `pkix-path` now refuses it and
        agrees with the corpus; only the absent case remains here.
        """,
        [
            "webpki::nc::intermediate-permitted-excluded-subtrees-both-null",
        ],
    ),
    (
        "scope",
        "leaf keyUsage and basicConstraints, which are a WebPKI profile matter",
        """
        A leaf asserting `keyCertSign`, a CA certificate presented as the
        end entity, and a leaf with `basicConstraints` CA:TRUE. RFC 5280
        6.1.4 checks `basicConstraints` and `keyUsage` on certificates
        that *issue* others; it places no constraint on the end entity's
        own CA bit or keyCertSign. Rejecting these is the WebPKI
        profile's rule, and permissive OpenSSL accepts all three --
        `-purpose sslserver` is what makes it reject them.
        """,
        [
            "rfc5280::leaf-ku-keycertsign",
            "webpki::ca-as-leaf",
            "webpki::ee-basicconstraints-ca",
        ],
    ),
    (
        "scope",
        "authorityKeyIdentifier is a path-building hint, not a constraint",
        """
        Five roots carrying an AKI in various shapes -- all fields
        populated, only `authorityCertIssuer`, only
        `authorityCertSerialNumber`, no `keyIdentifier`, and a
        `keyIdentifier` that does not match the SKI -- plus one leaf with
        a malformed AIA.

        RFC 5280 4.2.1.1 describes AKI as a means "to identify the public
        key corresponding to the private key used to sign a
        certificate", and 6.1 never reads it: matching is by issuer name
        and signature. `pkix-path-builder` treats AKI the same way, as an
        ordering hint rather than a filter, so a wrong or absent AKI
        costs candidate ordering and not correctness. OpenSSL does filter
        on it, which is why it reports "unable to get issuer certificate"
        on four of these in both configurations -- the clearest case in
        this whole set of two implementations making different, defensible
        choices about the same optional extension. AIA likewise is a
        fetch hint; nothing in 6.1 reads it.
        """,
        [
            "webpki::aki::root-with-aki-all-fields",
            "webpki::aki::root-with-aki-authoritycertissuer",
            "webpki::aki::root-with-aki-authoritycertserialnumber",
            "webpki::aki::root-with-aki-missing-keyidentifier",
            "webpki::aki::root-with-aki-ski-mismatch",
            "webpki::malformed-aia",
        ],
    ),
    (
        "scope",
        "an empty extKeyUsage is an issuance defect, which is a lint not a path check",
        """
        This group was `harness` and held two entries. Both left, for
        different reasons, and nothing is wired-but-unreachable here any
        more.

        `rfc5280::eku::ee-wrong-eku` went first: that testcase states
        `extended_key_usage = ["serverAuth"]` against a leaf asserting
        only `clientAuth`, the harness now carries the purpose through
        as `Chain::required_leaf_ekus`, and the limbo oracle sets
        `pkix_path::ValidationPolicy::required_leaf_eku` from it, so the
        chain fails as the corpus says it should (PKIX-bnh7).

        `ee-eku-empty` was never the same defect and that wiring could
        not fix it. Its `extended_key_usage` is the empty list -- the
        testcase requires no purpose of the leaf -- so there is nothing
        for `required_leaf_eku` to enforce. What makes the chain invalid
        is the leaf's *own* extension: an `extKeyUsage` present but
        listing no usages, which RFC 5280 section 4.2.1.12 forbids by
        ASN.1, `ExtKeyUsageSyntax ::= SEQUENCE SIZE (1..MAX) OF
        KeyPurposeId`. That is an issuance defect, not a caller-policy
        question, so it belongs to the lint layer rather than to
        `validate_path`, which under RFC 5280 section 6.1 does not read
        EKU values at all.

        PKIX-0v36 asked the question this class used to turn on: does
        `rfc5280.cert.extensions.syntax` already report it, by the
        decoder refusing an empty SEQUENCE? Measured, it does not.
        `x509-cert` decodes `30 00` as `Ok` with zero usages and the
        syntax lint returns `Pass`, so nothing reported the certificate.
        `rfc5280.cert.eku.non_empty` now owns it, cited to section
        4.2.1.12's own ASN.1 -- one of the few lints whose document
        states the rule outright rather than implying it.
        """,
        [
            "rfc5280::eku::ee-eku-empty",
        ],
    ),
    (
        "harness",
        "the harness cannot express a multi-anchor trust store",
        """
        The only entry in the whole set where `pkix-path` is *stricter*
        than the corpus. The testcase ships two trusted roots that share
        the DN `CN = x509-limbo-root` with different keys, and its point
        is that a validator must explore the second branch when name
        constraints forbid the first:

            EE +-> ICA_B'  -> ICA_A (forbids ICA_B's SAN) -> RCA_A
               |-> ICA_B'' -> RCA_B (no constraints)

        `corpus/limbo.rs::try_build_chain` takes exactly one anchor --
        `anchor_idx = parsed.len() - 1`, the last positional block -- so
        the second root is never in the trust store and the valid branch
        is unreachable. `build_first_valid_path` then finds nothing, the
        `.ok()?` yields `None`, and the caller falls back to the
        testcase's positional ordering; validating *that* is what
        produces the recorded "signature invalid at chain index 3",
        which is a symptom of the fallback and not a judgement about the
        chain.

        Not a `pkix-path` bug: the builder does iterate candidates and
        retry on validation failure, and it was never given the
        alternative to retry with. Permissive OpenSSL, handed both roots
        in one `-CAfile`, also fails this chain -- with "excluded subtree
        violation", meaning it too declines to explore past the
        constrained branch. Fixing the harness needs a multi-anchor
        `try_build_chain`; until then this entry measures the harness.
        """,
        ["rfc5280::nc::nc-forbids-same-chain-ica"],
    ),
    (
        "corpus-expectation",
        "the corpus encodes the pre-RFC-10007 wording of step (f)",
        """
        `crl::issuer-no-keyusage-extension` ships a CA whose certificate
        carries no `keyUsage` extension at all, and expects the chain to
        validate. Its own description says why, quoting RFC 5280
        6.3.3(f):

            If a key usage extension is present in the CRL issuer's
            certificate, verify that the cRLSign bit is set.

        That sentence no longer stands. RFC 10007 (2026) section 4
        replaced it, because 4.2.1.3 had always required a CRL issuer to
        carry the extension while 6.3.3 only checked the bit when it
        happened to be there -- so a CA could violate 4.2.1.3 and have
        its CRLs accepted by a conforming implementation of 6.3.3. The
        amended step reads "if the version of the CRL issuer's
        certificate is version 3 (v3), then verify that the key usage
        extension is present and verify that the cRLSign bit is set."

        `pkix-revocation` implements the amended step (`PKIX-4ech`), and
        since `PKIX-1y95` it reaches the anchor-issued case these
        testcases are built on, so it returns
        `CrlSignerKeyUsageMissing` here.

        This is `corpus-expectation` rather than `bug` because the
        expectation is disputed on the record, not merely inconvenient:
        the corpus cites a superseded sentence verbatim, and the document
        that superseded it is a Proposed Standard updating the profile
        this workspace implements. RFC 10007 section 5 anticipates
        exactly this disagreement and answers it by telling CAs to fix
        the profile rather than by relaxing the check.

        Reported upstream as C2SP/x509-limbo#692, where the answer was
        "we should honor this, and not bother with a separate pre-10007
        case". So this entry is expected to go away on a corpus bump
        rather than to stand: when the testcase's expectation flips to
        FAILURE, `pkix-path` agrees and the disagreement disappears.
        Until then it stays classified here, because the gate records
        what the pinned corpus says and not what upstream intends.

        THE TRADE IS DELIBERATE AND WORTH SEEING. The same change made
        `crl::issuer-missing-crlsign` -- a CA asserting `keyCertSign`
        and withholding `cRLSign`, which the corpus expects rejected --
        agree, where it had been a `bug` entry. One disagreement left the
        set and one joined it; the composition changed and the count did
        not.
        """,
        ["crl::issuer-no-keyusage-extension"],
    ),
    (
        "corpus-expectation",
        "a duplicate revoked serial unrelated to the certificate",
        """
        `crl::structure::crl-duplicate-revoked-serial` ships a CRL listing
        one serial twice and expects the chain rejected. Its description
        cites a CA/Browser Forum servercert issue, not an RFC clause, and
        there is no RFC clause to cite: RFC 5280 5.1.2.6 does not forbid a
        duplicate entry.

        `PKIX-rhmc` refused the part of this that is a defect rather than a
        profile preference. Entry lookup returned the FIRST match, so a
        serial listed once with `removeFromCRL` and once with
        `keyCompromise` resolved by encoding order, and two CRLs holding
        the same entries in a different order gave different answers about
        the same certificate. That is now `Error::CrlDuplicateSerial`.

        It is scoped to the serial being asked about, which is why this
        entry remains. In this testcase the duplicated serial is
        `600D7D27...` while the leaf's is `78EB39BF...` -- the duplicate
        says nothing about the certificate under test, the leaf is not on
        the CRL at all, and its status is determined and clear. Refusing
        the whole CRL anyway would be enforcing a CA/Browser Forum CRL
        profile, which by AGENTS.md non-negotiable #5 is not
        `pkix-revocation`'s business: standards-body specifications are
        transcribed in-workspace and industry-forum policy shells out.

        Classified `corpus-expectation` and not `scope` deliberately.
        `scope` requires an owning lint that fires on the chain, and there
        is no CRL lint layer at all -- `pkix_lint::Scope` is `Certificate`
        and `Path`. Building one is a larger piece than this finding and
        is noted on `PKIX-rhmc` rather than smuggled in here.

        The two sibling cases agree as of `PKIX-rhmc`:
        `crl::crlnumber-missing` and `crl::crlnumber-critical`, both plain
        RFC 5280 5.2.3 violations, which this checker now refuses.
        """,
        ["crl::structure::crl-duplicate-revoked-serial"],
    ),
    (
        "scope",
        "extension criticality, which is an issuance rule and now has a lint",
        """
        RFC 5280 4.2.1.11: "Conforming CAs MUST mark this extension as
        critical." The ICA here marks `policyConstraints` non-critical and
        the corpus expects the chain rejected.

        Nothing in that changes what section 6.1 computes. The extension
        decodes, `pkix-path` reads `requireExplicitPolicy` and
        `inhibitPolicyMapping` out of it and processes policy exactly as
        it would have, and the criticality bit is a statement to a relying
        party about what to do if it *cannot* process the extension --
        which this one can. So the defect is in what the CA issued, and
        that is the lint layer's, consistent with the other entries in
        this group.

        It was classified `bug` when `PKIX-ady7.3` first lifted the
        has-policy-constraints filter, because `scope` requires an owning
        lint that fires and no lint checked criticality at all.
        `rfc5280.cert.extensions.syntax` carried `policyConstraints` in
        its seventeen-extension table and only checked that the value
        DECODES. `PKIX-0qb8` wrote the missing lint, and
        `lint-coverage.json` records `rfc5280.cert.extensions.criticality`
        firing on `intermediate0` of this very chain -- which is what
        moves this entry from `bug` to `scope` honestly rather than by
        reclassification.

        The lint covers the class rather than the instance: all ten
        criticality MUSTs in RFC 5280 section 4.2, four requiring critical
        (`basicConstraints` in a CA certificate, `nameConstraints`,
        `policyConstraints`, `inhibitAnyPolicy`) and six requiring
        non-critical (`authorityKeyIdentifier`, `subjectKeyIdentifier`,
        `subjectDirectoryAttributes`, `freshestCRL`,
        `authorityInfoAccess`, `subjectInfoAccess`). The six
        SHOULD-strength preferences in the same section are deliberately
        not in it -- see pkix-lint/divergences.md.
        """,
        ["rfc5280::pc::ica-noncritical-pc"],
    ),
]

#: For each `scope`-classified entry, the lint that would own the rule.
#:
#: Written out per entry rather than per group because the owner differs
#: inside a group: the two CA/B Forum key-floor entries both want
#: `cabf.br.tls.spki.rsa_key_size`, but one needs it to check the modulus
#: bit length is a multiple of 8 and the other only the 2048-bit floor.
#:
#: **An id here is not a claim that the lint exists.** That is the point:
#: `scope` says a rule belongs to the lint layer, and naming the owner is
#: what makes the claim checkable. `lint-coverage.json`, produced by
#: `pkix-difftest lint-limbo`, says which ids actually fire, and the
#: report below reconciles the two. Most of these do not exist, which is
#: the finding, not a gap in this table.
OWNING_LINT: dict[str, str] = {
    # RFC 5280 4.2.1.11: policyConstraints MUST be marked critical. One of
    # ten criticality MUSTs in section 4.2, all owned by one lint
    # (PKIX-0qb8).
    "rfc5280::pc::ica-noncritical-pc": "rfc5280.cert.extensions.criticality",
    # RFC 5280 4.2.1.12's own ASN.1: ExtKeyUsageSyntax ::= SEQUENCE SIZE
    # (1..MAX) OF KeyPurposeId, so a present-but-empty extKeyUsage is
    # non-conforming by construction. The lint exists (PKIX-0v36); the
    # decoder does not enforce the size constraint, measured.
    "rfc5280::eku::ee-eku-empty": "rfc5280.cert.eku.non_empty",
    # CA/B Forum BR 7.1.4.3: a CN holding a hostname must be a
    # character-for-character copy of a dNSName in the SAN.
    "webpki::cn::case-mismatch": "cabf.br.tls.cn.matches_san",
    "webpki::cn::ipv4-hex-mismatch": "cabf.br.tls.cn.matches_san",
    "webpki::cn::ipv4-leading-zeros-mismatch": "cabf.br.tls.cn.matches_san",
    "webpki::cn::ipv6-non-rfc5952-mismatch": "cabf.br.tls.cn.matches_san",
    "webpki::cn::ipv6-uncompressed-mismatch": "cabf.br.tls.cn.matches_san",
    "webpki::cn::ipv6-uppercase-mismatch": "cabf.br.tls.cn.matches_san",
    "webpki::cn::not-in-san": "cabf.br.tls.cn.matches_san",
    "webpki::cn::punycode-not-in-san": "cabf.br.tls.cn.matches_san",
    "webpki::cn::utf8-vs-punycode-mismatch": "cabf.br.tls.cn.matches_san",
    # CA/B Forum 6.1.5 key floor.
    # TLS BR 7.1.3.1.2: the parameters MUST use the namedCurve encoding.
    # The lint arrived under PKIX-mxj4, which existed because this entry
    # was classified as the lint layer's while no lint implemented the
    # rule -- the one scope entry that ever named no owner.
    "webpki::explicit-curve": "cabf.br.tls.spki.ec_named_curve",
    "webpki::forbidden-weak-rsa-key-in-root": "cabf.br.tls.spki.rsa_key_size",
    "webpki::forbidden-rsa-not-divisible-by-8-in-root": "cabf.br.tls.spki.rsa_key_size",
    # RFC 5280 4.2.1.1 / 4.2.1.2: AKI and SKI must appear.
    "rfc5280::aki::intermediate-missing-aki": "rfc5280.cert.aki.required",
    "rfc5280::aki::leaf-missing-aki": "rfc5280.cert.aki.required",
    "rfc5280::ski::intermediate-missing-ski": "rfc5280.cert.ski.required",
    "rfc5280::ski::root-missing-ski": "rfc5280.cert.ski.required",
    # RFC 5280 4.2.1.6 / CABF 7.1.2.7.12: SAN criticality and syntax.
    #
    # The criticality entry was filed against an `rfc5280.*` id in
    # PKIX-9kag's plan and is a CABF one. RFC 5280 4.2.1.6 states the
    # empty-subject half as a MUST and the other half as a SHOULD
    # ("conforming CAs SHOULD mark the subjectAltName extension as
    # non-critical"); CABF 7.1.2.7.12 states both as MUSTs, and the
    # testcase is a webpki:: one quoting CABF. An rfc5280 lint at Error
    # severity would be asserting a MUST the RFC does not contain.
    "rfc5280::san::noncritical-with-empty-subject": (
        "rfc5280.cert.san.required_when_subject_empty"
    ),
    "webpki::san::san-critical-with-nonempty-subject": "cabf.br.tls.san.criticality",
    "rfc5280::san::underscore-dns": "rfc5280.cert.san.dnsname_syntax",
    # RFC 5280 4.2.1.10: nameConstraints placement, syntax and shape.
    "rfc5280::nc::invalid-dnsname-leading-period": "rfc5280.cert.nc.dnsname_syntax",
    "rfc5280::nc::not-allowed-in-ee-critical": "rfc5280.cert.nc.ca_only",
    "rfc5280::nc::not-allowed-in-ee-noncritical": "rfc5280.cert.nc.ca_only",
    # The empty-SEQUENCE sibling is no longer here: `pkix-path` rejects
    # it under 6.1.4(b) and agrees with the corpus (PKIX-mg8u). The lint
    # still covers the shape; it is no longer the only thing that does.
    "webpki::nc::intermediate-permitted-excluded-subtrees-both-null": (
        "rfc5280.cert.nc.non_empty"
    ),
    # Leaf keyUsage and basicConstraints profile rules.
    #
    # PKIX-9kag's plan called this one `keyusage.leaf_no_keycertsign`.
    # RFC 5280 4.2.1.9 states the rule over cA, not over chain position
    # -- "If the cA boolean is not asserted, then the keyCertSign bit in
    # the key usage extension MUST NOT be asserted" -- and the cases
    # worth catching are the ones where position and cA disagree, so the
    # lint is named and scoped for the rule as written.
    "rfc5280::leaf-ku-keycertsign": "rfc5280.cert.ku.keycertsign_ca_only",
    # Both entries name "a leaf asserting cA". The citation audit found
    # RFC 5280 §4.2.1.9 states no such prohibition -- only what follows
    # when cA is *not* asserted -- so the owning lint is the forum's,
    # against BR §7.1.2.7.8.
    "webpki::ca-as-leaf": "cabf.br.tls.bc.subscriber_ca_flag",
    "webpki::ee-basicconstraints-ca": "cabf.br.tls.bc.subscriber_ca_flag",
    # AKI content, and AIA syntax.
    #
    # All five AKI entries are one CABF lint, not the `rfc5280.cert.aki.
    # fields` plus `rfc5280.cert.aki.matches_ski` split PKIX-9kag's plan
    # assumed, and the plan was wrong twice.
    #
    # Wrong about the spec: RFC 5280 4.2.1.1 marks all three AKI fields
    # OPTIONAL and adds no pairing rule, so authorityCertIssuer present
    # alone is RFC-legal and `root-with-aki-all-fields` -- both fields
    # present -- is RFC-legal too. What forbids them is CABF 7.1.2.1.3's
    # Root CA field table, which every one of the five descriptions
    # quotes.
    #
    # Wrong about reachability: the plan recorded `matches_ski` as out
    # of reach for a Scope::Certificate lint because it needs the
    # issuer's SKI. For a ROOT the issuer is the certificate itself, so
    # the SKI the BR points at is in the same certificate and the
    # comparison is an ordinary single-cert check. CABF 7.1.2.11.1 says
    # the same thing about non-roots and IS out of reach; that is the
    # one the lint declines.
    "webpki::aki::root-with-aki-all-fields": "cabf.br.tls.aki.root_profile",
    "webpki::aki::root-with-aki-authoritycertissuer": "cabf.br.tls.aki.root_profile",
    "webpki::aki::root-with-aki-authoritycertserialnumber": (
        "cabf.br.tls.aki.root_profile"
    ),
    "webpki::aki::root-with-aki-missing-keyidentifier": "cabf.br.tls.aki.root_profile",
    "webpki::aki::root-with-aki-ski-mismatch": "cabf.br.tls.aki.root_profile",
    # PKIX-64rb moved this one. The AIA value is the nine ASCII bytes of
    # the word "malformed", so what it violates is RFC 5280 4.2's
    # requirement that an extnValue be the DER encoding of the type its
    # extnID names -- not 4.2.2.1's SIZE (1..MAX), which you cannot
    # reach without decoding first. rfc5280.cert.aia.non_empty (named
    # aia.syntax until PKIX-64rb) now defers every decode to
    # rfc5280.cert.extensions.syntax, so the latter is the owner.
    "webpki::malformed-aia": "rfc5280.cert.extensions.syntax",
}

#: Every lint implemented in this workspace, as of PKIX-9kag. Written
#: out so the report can tell "no lint owns this rule" from "a lint owns
#: it and does not catch this case" -- a different problem with a
#: different fix. Enumerated from the `Lint::id` of each implementation
#: in `pkix-lint` and `pkix-lint-cabf`, not from
#: `pkix-lint/src/oscal/parse.rs`, which parses a control catalogue and
#: names four RFC 5280 lints (`rfc5280.aki.required`,
#: `rfc5280.ski.required`, `rfc5280.keyusage.required`,
#: `rfc5280.serial.unique`) that nothing implements. Note that
#: `rfc5280.cert.aki.required` below is NOT the first of those: the
#: implemented ids all take the <spec>.cert.<area>.<rule> shape, and a
#: grep against the OSCAL catalogue's names would read as coverage that
#: is not there.
#:
#: Eleven of these arrived under PKIX-9kag, which existed because
#: PKIX-x2gx measured 28 of the 32 scope-classified entries as owned by
#: a lint that did not exist. `rfc5280.cert.extensions.syntax` arrived
#: under PKIX-64rb, which settled what a lint reports when the
#: extension it reads does not decode: that one lint reports it, and
#: every other returns NotApplicable.
IMPLEMENTED_LINTS = frozenset(
    {
        "rfc5280.cert.aia.non_empty",
        "rfc5280.cert.aki.required",
        "rfc5280.cert.extensions.syntax",
        # The Warn half of the criticality split (PKIX-tl42): RFC 5280
        # §4.2's six SHOULD-strength preferences, where
        # `rfc5280.cert.extensions.criticality` carries the ten MUSTs.
        # It was missing from this set although it is implemented and
        # fires on every scope-classified entry; nothing depended on
        # that, because it owns no entry, but a set that claims to be
        # the implemented catalogue should hold it.
        "rfc5280.cert.extensions.criticality_preference",
        "rfc5280.cert.ku.keycertsign_ca_only",
        "rfc5280.cert.nc.ca_only",
        "rfc5280.cert.nc.dnsname_syntax",
        "rfc5280.cert.nc.non_empty",
        "rfc5280.cert.san.dnsname_syntax",
        "rfc5280.cert.san.required_when_subject_empty",
        "rfc5280.cert.serial_number.max_octets",
        "rfc5280.cert.signature.algorithm_match",
        "rfc5280.cert.ski.required",
        "cabf.br.tls.aki.root_profile",
        "cabf.br.tls.signature.sha1_prohibited",
        "cabf.br.tls.bc.ca_flag",
        # Was rfc5280.cert.bc.leaf_not_ca until the citation audit; the
        # rule is BR §7.1.2.7.8's. rfc5280.cert.eku.server_auth left the
        # set entirely -- RFC 5280 §4.2.1.12 requires no EKU purpose, and
        # cabf.br.tls.eku.server_auth below already carried the real rule.
        "cabf.br.tls.bc.subscriber_ca_flag",
        "cabf.br.tls.cn.matches_san",
        "cabf.br.tls.eku.server_auth",
        "cabf.br.tls.spki.ec_named_curve",
        "cabf.br.tls.spki.rsa_key_size",
        "cabf.br.tls.san.criticality",
        "cabf.br.tls.san.required",
        "cabf.br.tls.validity.max",
        "rfc6125.cert.san.dns_or_ip",
        "rfc8398.cert.san.mailbox_equivalence",
        "rfc8398.cert.san.mailbox",
        "rfc8551.cert.eku.email_protection",
    }
)

#: Lints that fire on so many certificates that their firing says nothing
#: about the rule an entry is about. `cabf.br.tls.validity.max` fires on
#: all 32, because x509-limbo mints certificates with validity windows far
#: past the CA/B Forum's 398-day cap; that is true of the corpus, not
#: evidence that anything here owns CN/SAN consistency. Excluded from the
#: coverage join rather than from the artefact, so the artefact stays a
#: faithful record of what fired.
UNIVERSAL_LINTS = frozenset({"cabf.br.tls.validity.max"})

#: The EKU-nesting rationale, shared by the six entries it fixed.
_EKU = (
    "Every path to the trusted root ran through a CA whose "
    "extendedKeyUsage is emailProtection, under a serverAuth leaf. "
    "required_leaf_eku was leaf-only and nothing constrained a CA's EKU, "
    "so the leaf's own correct EKU was enough to pass. Fixed in "
    "PKIX-etms by ValidationPolicy::enforce_ca_eku, on by default: the "
    "permitted purposes now narrow by intersection down the chain, "
    "seeded from the anchor's own EKU. BetterTLS states the reason "
    "itself, as requiredFeatures INVALID_REASON_BAD_EKU on all six. "
    "NOTE: tc5, tc12 and tc38 were classified `corpus-expectation` here "
    "before that landed -- the reasoning was that tc5's certificates "
    "hold nothing RFC 5280 6.1 rejects, which is true and was beside "
    "the point, since the corpus was never claiming a 6.1 violation. "
    "The strict-OpenSSL column said 'unsuitable certificate purpose' "
    "for all three and that was the signal, misread as generic profile "
    "strictness. Checking BetterTLS's own requiredFeatures, one file "
    "away in the vendored corpus, would have settled it."
)

#: Entries that were classified `bug` here and have since been fixed, so
#: they no longer disagree. Kept because a classification file that only
#: ever shows the current set cannot show that the exercise found
#: anything, and the one defect in 42 is the whole return on it.
FIXED: dict[str, str] = {
    "bettertls::pathbuilding::tc5": _EKU,
    "bettertls::pathbuilding::tc12": _EKU,
    "bettertls::pathbuilding::tc38": _EKU,
    "bettertls::pathbuilding::tc44": _EKU,
    "bettertls::pathbuilding::tc71": _EKU,
    "bettertls::pathbuilding::tc77": _EKU,
    "rfc5280::ca-empty-subject": (
        "RFC 5280 4.1.2.6: a CA:TRUE certificate with an empty subject "
        "SEQUENCE was accepted as an issuer and as a trust anchor. "
        "Permissive OpenSSL rejected it. Fixed in PKIX-5wak, which also "
        "removed a name-chaining bypass found while fixing it: "
        "`check_issuer_linkage` used to skip the 6.1.3(a)(4) DN "
        "comparison entirely when the working issuer had an empty subject "
        "and a critical SAN, so a leaf naming any issuer at all validated "
        "under an unnamed CA."
    ),
}

#: Entries nobody has read yet. Listed, not hidden: the gate counts them
#: against `unexamined_budget` in `disagreements.toml`, and the budget
#: can only ratchet down.
UNEXAMINED: dict[str, str] = {}


def _openssl(tc: dict, strict: bool) -> tuple[str, str]:
    """An independent OpenSSL verdict, with the peer identity wired."""
    with tempfile.TemporaryDirectory() as td:
        d = pathlib.Path(td)
        ca, un, leaf = d / "ca.pem", d / "un.pem", d / "leaf.pem"
        ca.write_text("".join(tc.get("trusted_certs") or []))
        un.write_text("".join(tc.get("untrusted_intermediates") or []))
        leaf.write_text(tc["peer_certificate"])
        cmd = ["openssl", "verify", "-CAfile", str(ca)]
        if strict:
            cmd += ["-purpose", "sslserver", "-x509_strict"]
        if tc.get("untrusted_intermediates"):
            cmd += ["-untrusted", str(un)]
        if tc.get("validation_time"):
            when = datetime.datetime.fromisoformat(tc["validation_time"])
            cmd += ["-attime", str(int(when.timestamp()))]
        peer = tc.get("expected_peer_name") or {}
        if peer.get("kind") == "DNS":
            cmd += ["-verify_hostname", peer["value"]]
        elif peer.get("kind") == "IP":
            cmd += ["-verify_ip", peer["value"]]
        cmd.append(str(leaf))
        r = subprocess.run(cmd, capture_output=True, text=True, check=False)
    note = next(
        (
            ln.strip()
            for ln in (r.stdout + r.stderr).splitlines()
            if ln.strip() and not ln.strip().endswith(": OK")
        ),
        "",
    )
    return ("pass" if r.returncode == 0 else "fail"), note


def main() -> int:
    argv = [a for a in sys.argv[1:] if a != "--check"]
    check = "--check" in sys.argv[1:]
    baseline_path = (
        pathlib.Path(argv[0])
        if argv
        else ROOT / "pkix-difftest" / "baseline-limbo.json"
    )
    for p in (baseline_path, CORPUS):
        if not p.is_file():
            print(f"classify-disagreements: {p} not found", file=sys.stderr)
            return 2

    base = json.loads(baseline_path.read_text())
    corpus = {t["id"]: t for t in json.loads(CORPUS.read_text())["testcases"]}
    entries = base.get("ground_truth_disagreements", [])
    names = [e["name"] for e in entries]

    assigned: dict[str, tuple[str, str]] = {}
    for cls, headline, _, members in GROUPS:
        for n in members:
            if n in assigned:
                print(f"classify-disagreements: {n} is in two groups", file=sys.stderr)
                return 2
            assigned[n] = (cls, headline)

    # A name here that no longer disagrees means the classification has
    # rotted into fiction; a disagreement with no name means it arrived
    # unexplained. Both are reported, and both are fatal outside --check,
    # where the drift message is the more useful one.
    stray = sorted((set(assigned) | set(UNEXAMINED)) - set(names))
    missing = sorted(set(names) - set(assigned) - set(UNEXAMINED))
    if stray or missing:
        for n in stray:
            print(f"classify-disagreements: {n} no longer disagrees", file=sys.stderr)
        for n in missing:
            print(f"classify-disagreements: {n} is unclassified", file=sys.stderr)
        if not check:
            return 2

    probe = {n: (_openssl(corpus[n], False), _openssl(corpus[n], True)) for n in names}
    md = render(baseline_path, entries, assigned, probe, corpus)

    if check:
        if not OUT.is_file():
            print(f"classify-disagreements: {OUT} missing", file=sys.stderr)
            return 2
        if OUT.read_text() == md:
            print(f"{OUT.relative_to(ROOT)}: no drift")
            return 0
        print(f"DRIFT in {OUT.relative_to(ROOT)}", file=sys.stderr)
        return 1

    OUT.write_text(md)
    print(f"wrote {OUT.relative_to(ROOT)}")
    per_class = collections.Counter(c for c, _ in assigned.values() if c)
    print(f"  entries              {len(entries)}")
    for cls, n in sorted(per_class.items()):
        print(f"  {cls:20s} {n}")
    print(f"  unexamined           {len([n for n in names if n in UNEXAMINED])}")
    return 0


def render(path, entries, assigned, probe, corpus) -> str:
    out: list[str] = []
    w = out.append
    rel = path.relative_to(ROOT) if ROOT in path.parents else path
    names = [e["name"] for e in entries]
    verdict = {e["name"]: e["verdicts"][0]["verdict"] for e in entries}

    w("# What the recorded ground-truth disagreements are\n")
    w(
        f"Generated by `scripts/classify-disagreements.py` from `{rel}`. Do\n"
        "not edit. PKIX-hbzo.2 was filed because an attribution in\n"
        "`baseline-limbo-analysis.md` was unverified at this scale; the\n"
        "counts here come from the baseline and the certificates.\n"
    )
    w(f"**{len(entries)} entries disagree with the corpus's own expected result.**\n")

    shapes = collections.Counter(dissent(e) for e in entries)
    w("## Who dissents\n")
    w(
        "Derived from the verdicts, never the reason strings: those move\n"
        "with OpenSSL and pyca releases, which is why `ci-diff-baseline.sh`\n"
        "strips them.\n"
    )
    for name, n in shapes.most_common():
        w(f"- `{name}` — {n}")
    w("")
    if shapes.get("uncorroborated"):
        w(
            "`uncorroborated` is the whole set, and that is a property of the\n"
            "harness rather than of these chains: OpenSSL and pyca abstain on\n"
            "any chain stating a peer name, which is 9,796 of x509-limbo's\n"
            "9,807 testcases, so a limbo run records one oracle until\n"
            "PKIX-rnsv wires their hostname checks. Agreement needs two\n"
            "parties. The OpenSSL column below is this script wiring\n"
            "`-verify_hostname` itself so the classification is not made on\n"
            "one opinion.\n"
        )

    w("## Every entry\n")
    w(
        "`ossl` is permissive OpenSSL — the apples-to-apples comparison\n"
        "against the harness's own permissive policy. `strict` adds\n"
        "`-x509_strict -purpose sslserver`. Where the two differ, the entry\n"
        "is about profile strictness rather than path validation.\n"
    )
    w("| entry | corpus | pkix-path | ossl | strict | class |")
    w("|---|---|---|---|---|---|")
    for n in sorted(names):
        cls = assigned.get(n, (None,))[0] or "**unexamined**"
        exp = corpus[n]["expected_result"].lower()
        (perm, _), (strict, _) = probe[n]
        w(f"| `{n}` | {exp} | {verdict[n]} | {perm} | {strict} | {cls} |")
    w("")

    agree = [n for n in names if probe[n][0][0] == verdict[n]]
    w(
        f"**Permissive OpenSSL reaches the same verdict as `pkix-path` on\n"
        f"{len(agree)} of {len(names)}.** Two independent implementations\n"
        "accepting what the corpus expects to fail is the strongest evidence\n"
        "available here that the entry is about which rules a path validator\n"
        "owns, not about getting path validation wrong.\n"
    )

    w("## The classification\n")
    w(
        "`scope` is the big one and it is a stated position, not a shrug:\n"
        "pkix-path's crate documentation carries it under \"Scope: what\n"
        "§6.1 asks, and what it does not\", and INTEROP.md §10 repeats it\n"
        "for an interop reader. That section also records the three cases\n"
        "where the line is drawn the other way, and the test for which side\n"
        "a defect falls on — which matters here, because two of those three\n"
        "were classified away as out-of-scope in this very file before\n"
        "anyone wrote the test down.\n"
    )
    per_class = collections.Counter(c for c, _ in assigned.values())
    for cls, n in sorted(per_class.items()):
        w(f"- **{cls}** — {n}")
    unex = [n for n in names if n in UNEXAMINED]
    if unex:
        w(f"- **unexamined** — {len(unex)}")
    w("")

    for cls, headline, rationale, members in GROUPS:
        live = [m for m in members if m in names]
        if not live:
            continue
        w(f"### {cls}: {headline}\n")
        w(f"{' '.join(rationale.split())}\n")
        for m in sorted(live):
            w(f"- `{m}`")
        w("")

    if unex:
        w("### unexamined\n")
        w(
            "Nobody has read these yet, and this file says so rather than\n"
            "rounding them off. `check-disagreements.py` counts them against\n"
            "`unexamined_budget` in `disagreements.toml`, which can only\n"
            "ratchet down.\n"
        )
        for n in sorted(unex):
            w(f"- `{n}` — {UNEXAMINED[n]}")
        w("")

    gone = {n: why for n, why in FIXED.items() if n not in names}
    if gone:
        w("## Fixed, and no longer disagreeing\n")
        w(
            f"{len(gone)} entry classified `bug` here has since been fixed. "
            "Recorded because a file that only shows the current set cannot "
            "show that the exercise found anything.\n"
        )
        for n, why in sorted(gone.items()):
            w(f"- `{n}` — {' '.join(why.split())}")
        w("")

    w("## Does the lint layer actually own them?\n")
    w(
        "`scope` says a rule belongs to `pkix-lint` or `pkix-lint-cabf`.\n"
        "That is checkable, and until PKIX-x2gx nobody had checked it. Each\n"
        "entry below names the lint that would own its rule — existing or\n"
        "not — and `lint-coverage.json` records which lints actually fire,\n"
        "per certificate, at each certificate's real position in the chain.\n"
    )
    w(
        "PKIX-x2gx measured 4 of 32. The answer the stance assumed was 32;\n"
        "27 entries named a rule no lint here implemented and 1 named a\n"
        "lint that existed and missed its case. PKIX-9kag wrote the\n"
        "missing ones: eight RFC 5280 lints, three CA/B Forum TLS BR\n"
        "lints, and one widening of `cabf.br.tls.spki.rsa_key_size` to the\n"
        "second bullet of BR 6.1.5. Three of the ids below are not the\n"
        "ones PKIX-9kag planned, because the plan had the owning\n"
        "document or the reachability wrong; `OWNING_LINT` in\n"
        "`classify-disagreements.py` records each correction next to the\n"
        "entry it applies to.\n"
    )
    if not LINT_COVERAGE.is_file():
        w(
            f"**`{LINT_COVERAGE.name}` is absent**, so coverage is unknown\n"
            "rather than clean. Regenerate it with `pkix-difftest lint-limbo`.\n"
        )
    else:
        fired_by_entry = {
            name: {
                f["id"]
                for cert in certs
                for f in cert.get("findings", [])
                if f["id"] not in UNIVERSAL_LINTS
            }
            for name, certs in json.loads(LINT_COVERAGE.read_text()).items()
        }
        scope_names = [
            n for cls, _h, _r, members in GROUPS if cls == "scope" for n in members
        ]
        rows, counts = [], collections.Counter()
        for n in sorted(scope_names):
            owner = OWNING_LINT.get(n)
            if owner and owner in fired_by_entry.get(n, set()):
                status = "fires"
            elif owner and owner in IMPLEMENTED_LINTS:
                status = "exists, misses this case"
            elif owner:
                status = "**no such lint**"
            else:
                status = "**no owner named**"
            counts[status] += 1
            rows.append((n, owner, status))
        w(
            f"**{counts['fires']} of {len(scope_names)} are covered.** "
            f"{counts['**no such lint**']} name a rule no lint in this "
            f"workspace implements, and {counts['exists, misses this case']} "
            "name one that exists and does not catch the case.\n"
        )
        w("| entry | owning lint | status |")
        w("|---|---|---|")
        for n, owner, status in sorted(rows, key=lambda r: (r[2] != "fires", r[0])):
            w(f"| `{n}` | {f'`{owner}`' if owner else '—'} | {status} |")
        w("")
        absent = sorted(
            {o for _n, o, st in rows if o and st == "**no such lint**"}
        )
        if absent:
            w(f"{len(absent)} lints would have to exist:\n")
            for m in absent:
                n_for = sum(1 for _n, o, _s in rows if o == m)
                w(f"- `{m}` — {n_for} " + ("entry" if n_for == 1 else "entries"))
            w("")
        widened = sorted(
            {o for _n, o, st in rows if o and st == "exists, misses this case"}
        )
        if widened:
            w("And these exist but would have to be widened:\n")
            for m in widened:
                w(f"- `{m}`")
            w("")
        w(
            "### The two ways to read 32 of 32, only one of which is this one\n"
        )
        w(
            "`cabf.br.tls.validity.max` fires on all 32 and is excluded from\n"
            "the join: x509-limbo mints certificates well past the CA/B\n"
            "Forum's 398-day cap, so its firing is a fact about the corpus\n"
            "rather than evidence that anything here owns the rule in\n"
            "question.\n"
        )
        w(
            "That exclusion still changes the number, and is more confusing now\n"
            "that the honest answer and the vacuous one are the same number.\n"
            "This section read 32 of 32 once before, on the join \"did any\n"
            "lint fire\", which was true of every entry the day it was\n"
            "written and would have stayed true if every lint named below\n"
            "had never been written. It reads 32 of 32 now because each\n"
            "entry's own owning lint fires on it, named per entry in\n"
            "`OWNING_LINT` and checked against `lint-coverage.json` — which\n"
            "records the whole finding set per certificate, so the claim can\n"
            "be re-derived rather than taken on faith. Remove the\n"
            "`UNIVERSAL_LINTS` guard and the number stops meaning the second\n"
            "thing without changing.\n"
        )

    w("## The CN-as-dNSName attribution, withdrawn\n")
    w(
        "`baseline-limbo-analysis.md` attributed the dominant signal in the\n"
        "old three-oracle baseline to a documented name-constraints policy\n"
        "choice: 2,166 entries where every oracle agreed and all differed\n"
        "from the corpus, dominated by `bettertls::nameconstraints`.\n"
    )
    w(
        "Two things were wrong with it, and the second retires it.\n\n"
        "**The premise was too narrow.** It said the leaf has \"**no SAN\n"
        "extension**, only a Subject DN with CN\". Checked against the\n"
        "certificates, that held for 396 of 660; the other 264 leaves do\n"
        "carry a subjectAltName, holding an `iPAddress` and no `dNSName`.\n"
        "The conclusion survived — a `dNSName` constraint has nothing to\n"
        "match either way, per RFC 5280 4.2.1.10 — but only once the\n"
        "premise was restated as \"presents no **dNSName** SAN\". With that\n"
        "correction it explained 660 of 664, the remaining four being\n"
        "`webpki::aki::*`, which the old wording swept in.\n\n"
        "**And the family no longer disagrees at all.** Those entries were\n"
        "comparisons in which OpenSSL and pyca answered \"is this path\n"
        "valid?\" while the corpus asked \"is this path valid for this\n"
        "name?\". Once `pkix-path` checked the stated peer identity, it\n"
        "rejects them itself — `bettertls::nameconstraints::tc8866` now\n"
        "fails with `identity \"127.0.0.1\" not presented by the leaf: no\n"
        "SAN` — and the whole family left the disagreement set. The 2,902\n"
        "figure went with it.\n"
    )
    return "\n".join(out)


if __name__ == "__main__":
    sys.exit(main())
