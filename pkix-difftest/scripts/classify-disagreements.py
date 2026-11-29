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
        "degenerate nameConstraints encodings with nothing to enforce",
        """
        An intermediate whose `permittedSubtrees` and `excludedSubtrees`
        are both empty SEQUENCEs, or both absent, constrains nothing.
        RFC 5280 4.2.1.10 requires at least one of the two to be present
        and non-empty, so these certificates are malformed; but a
        constraint set that excludes nothing and permits nothing is also
        vacuous, so 6.1.3 name-constraint processing has nothing to
        reject. Rejecting the encoding is a syntax check, which is
        `pkix-lint`'s job. Permissive OpenSSL accepts both.
        """,
        [
            "webpki::nc::intermediate-permitted-excluded-subtrees-both-empty-sequences",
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
        "harness",
        "EKU: the knob exists and the harness deliberately leaves it unset",
        """
        `pkix_path::ValidationPolicy::required_leaf_eku` implements
        exactly this check, including the rule that
        `anyExtendedKeyUsage` does not satisfy a specific OID. The limbo
        oracle does not set it, and `oracles/pkix_path.rs` says why:
        "Adding strictures (required SAN, EKU allowlists, RSA key floor)
        would make pkix-path stricter than every other oracle by
        construction -- every chain that fails an extra stricture would
        then be classified `StricterThanWild`, which is noise, not
        signal."

        So this is the harness's configuration showing through, not a
        missing capability. Permissive OpenSSL also accepts both and
        rejects both under `-purpose sslserver`, which is the same knob
        on the other side. Making the policy a CLI flag is PKIX-7nsf.5.
        """,
        [
            "rfc5280::eku::ee-eku-empty",
            "rfc5280::eku::ee-wrong-eku",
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
        "a BetterTLS expectation neither implementation reproduces",
        """
        Three `bettertls::pathbuilding` testcases expecting FAILURE that
        both `pkix-path` and permissive OpenSSL accept. `tc5` was read
        cert by cert: a leaf with CA:FALSE, `keyUsage` digitalSignature
        and `SAN: DNS:localhost`; an intermediate with CA:TRUE and
        `keyUsage` certSign; a self-signed root; all three inside their
        validity window at the pinned validation time; the verified name
        `localhost` matching the SAN exactly; no name constraints and no
        pathLenConstraint anywhere. There is nothing in the chain for RFC
        5280 6.1 to reject, and the corpus's own description is only
        "Testcase 5 from the BetterTLS pathbuilding suite", which cites
        no rule.

        BetterTLS's suite works by offering a *set* of certificates and
        asking whether a path can be built; an expectation of FAILURE
        depends on which certificates are reachable. The likeliest
        reading is that flattening that graph into one positional chain
        did not preserve the expectation. That is a reading, not a
        finding -- which is why the class is `corpus-expectation` and not
        `scope`: no choice was made here, and nobody has established
        that the corpus is wrong.
        """,
        [
            "bettertls::pathbuilding::tc5",
            "bettertls::pathbuilding::tc12",
            "bettertls::pathbuilding::tc38",
        ],
    ),
]

GROUPS.append(
    (
        "bug",
        "an emailProtection-only CA can issue a TLS server certificate",
        """
        BetterTLS states the intended rejection reason in its own
        metadata -- `requiredFeatures` `["BRANCHING",
        "INVALID_REASON_BAD_EKU"]`, `expected` `REJECT` -- and limbo
        copies it faithfully (`limbo/testcases/bettertls.py` maps
        `expected == "REJECT"` to `fails()`).

        Checked rather than taken on trust: enumerating every complete
        path to the trusted root in all three, with real signature
        verification, and reading the EKU of each CA along it gives 1, 5
        and 5 paths respectively and **not one of the eleven** is free of
        an `emailProtection`-only CA. So there is no acceptable path for a
        TLS server certificate in any of them and the corpus is right.

        tc44 is the minimal case. Two certificates share the subject
        `CN=ICA` *and* the same key -- genuine cross-certification, not a
        name collision -- one issued by an untrusted `Root1`, the other
        by the trusted root. The path through the trusted root is
        cryptographically valid, and that certificate's EKU is
        `emailProtection`. `openssl verify -purpose sslserver` rejects it
        at depth 1 with "unsuitable certificate purpose"; permissive
        OpenSSL fails these for an unrelated reason, because it picks the
        cross-signed sibling and declines to backtrack, which is why
        these three were the ones where it did not corroborate
        `pkix-path`.

        `required_leaf_eku` exists and pkix-profiles sets it -- WebPKI
        gets `serverAuth` -- but it is leaf-only, and the leaf's EKU is
        correct in all three. RFC 5280 §6.1.4 constrains an issuing
        certificate by basicConstraints, keyUsage, pathLenConstraint,
        name constraints and policies; EKU is not among them, and nothing
        else in the workspace constrains a CA's EKU either.

        Classified `bug` rather than `scope` because `scope` would be a
        claim that someone else here does it, and nobody does; and rather
        than `unimplemented`, which requires the stance to be on record
        in the crate's documentation and there is no such stance. §6.1
        genuinely has no EKU step -- the nesting rule is the WebPKI
        profile's -- but the consequence is cross-purpose CA confusion,
        which is what EKU on a CA exists to prevent. Filed as PKIX-etms.
        """,
        [
            "bettertls::pathbuilding::tc44",
            "bettertls::pathbuilding::tc71",
            "bettertls::pathbuilding::tc77",
        ],
    )
)

#: Entries that were classified `bug` here and have since been fixed, so
#: they no longer disagree. Kept because a classification file that only
#: ever shows the current set cannot show that the exercise found
#: anything, and the one defect in 42 is the whole return on it.
FIXED: dict[str, str] = {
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
