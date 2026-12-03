#!/usr/bin/env python3
"""Render the pkix-path / rustls-webpki comparison table.

PKIX-ady7.2. Three corpora, two verifiers, one harness — so the numbers
are comparable rather than quoted from two projects' own READMEs.

The table's subject is **coverage and where each verifier was designed
to be strong**, not a scoreboard. `rustls-webpki` validates web PKI TLS
chains and deliberately implements no certificate policy processing, no
policy mapping, no `inhibitAnyPolicy`, no indirect CRLs and no delta
CRLs. PKITS is 249 vectors largely about exactly those. Counting them as
failures would measure a design decision and call it a defect, which
PKIX-ady7 forbids and which would also invite a reader to discount
everything else on the page.

Usage:
    python3 -I pkix-difftest/scripts/comparison-table.py \\
        LIMBO_RUN.json PKITS_RUN.json [--check]

Each run JSON comes from `pkix-difftest run <corpus> --oracles
pkix-path,webpki --output-json ...`; the commands are in the generated
document so it can be re-derived.
"""

from __future__ import annotations

import collections
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
OUT = ROOT / "COMPARISON.md"

# ---------------------------------------------------------------------------
# Measurements that come from elsewhere in the repo.
#
# Carried as data with the source named, rather than re-measured here: a
# binary-size figure needs five cargo builds and a throughput figure
# needs criterion, neither of which belongs in a table renderer. Both
# sources are committed and both are re-runnable; the commands are
# reproduced in the output.
# ---------------------------------------------------------------------------

#: pkix-bench/README.md, "Binary size". Bytes over the no-verifier
#: baseline, so the figure is what the verifier costs rather than what
#: the Rust runtime costs.
SIZE = {
    "release": {"pkix-min": 789_688, "pkix-full": 971_728,
                "webpki-min": 392_336, "webpki-full": 493_416},
    "size": {"pkix-min": 366_536, "pkix-full": 460_888,
             "webpki-min": 306_680, "webpki-full": 338_264},
}

#: pkix-bench/README.md, "Throughput". Microseconds, criterion, lowest
#: point estimate of two runs.
SPEED = [
    ("rsa2048-d3", 3, "RSA-2048, SHA-256", 127.0, 39.6),
    ("rsa-mixed-d3", 3, "RSA-2048 + RSA-4096", 298.5, 82.1),
    ("rsa-d4", 4, "RSA-4096 x2 + RSA-2048", 459.7, 152.8),
    ("p256-d2", 2, "ECDSA P-256", 140.0, 46.7),
    ("p256-p384-d3", 3, "ECDSA P-256 + P-384", 573.9, 511.4),
]

#: pkix-difftest/tests/webpki_crl_support.rs, which asserts every one of
#: these so a webpki upgrade that changes them fails there rather than
#: making this table quietly wrong.
CRL_SUPPORT = {
    "vectors_with_crls": 249,
    "vectors_fully_parsed": 206,
    "blobs": 626,
    "blobs_parsed": 576,
    "declined": {
        "UnsupportedRevocationReasonsPartitioning": 14,
        "UnsupportedIndirectCrl": 13,
        "UnsupportedDeltaCrl": 10,
        "UnsupportedCrlIssuingDistributionPoint": 8,
        "UnsupportedCriticalExtension": 3,
        "MalformedExtensions": 1,
        "BadDer": 1,
    },
}

#: What each library set out to do. Not measured by this script -- it is
#: a statement about scope, sourced from each project's own
#: documentation and corroborated by the disagreement tables below,
#: every row of which is cross-checkable against them.
CAPABILITIES = [
    ("RFC 5280 section 6.1 path validation", "yes", "yes"),
    ("Name constraints", "yes", "yes"),
    ("Peer identity (RFC 6125)", "yes", "yes"),
    ("Basic constraints, pathLenConstraint", "yes", "yes"),
    ("Trust anchor's own certificate validated",
     "yes (PKIX-2mof)", "declined -- an anchor is an SPKI, a subject and name constraints"),
    ("A CA's extendedKeyUsage constrains what it may issue",
     "yes (PKIX-etms)", "declined -- EKU is checked on the leaf"),
    ("Certificate policies, policy mapping, inhibitAnyPolicy",
     "yes", "declined"),
    ("User-initial-policy-set (section 6.1.1)", "yes", "declined"),
    ("CRL revocation", "yes", "yes"),
    ("Delta CRLs", "yes", "declined"),
    ("Indirect CRLs", "yes", "declined"),
    ("CRLs scoped by reason or issuingDistributionPoint", "yes", "declined"),
    ("OCSP", "yes (`pkix-revocation`)", "declined"),
    ("Certificate Transparency", "yes (`pkix-ct`)", "out of scope"),
    ("DANE / TLSA", "yes (`pkix-dane`)", "out of scope"),
    ("Attribute certificates (RFC 5755)", "yes (`pkix-ac`)", "out of scope"),
    ("Issuance-profile linting", "yes (`pkix-lint`)", "partly, inline"),
    ("`no_std`", "yes", "yes"),
    ("Caller-supplied crypto", "yes (`SignatureVerifier`)",
     "yes (`SignatureVerificationAlgorithm`)"),
]

# ---------------------------------------------------------------------------
# Disagreement causes
#
# Each pattern maps a verdict disagreement to the design decision behind
# it, and to which library made that decision. `owner` is the point: a
# reader scanning the table should be able to see that most rows are a
# deliberate difference, and which way each one cuts.
# ---------------------------------------------------------------------------

Cause = collections.namedtuple("Cause", "pattern label owner note")

#: Matched against pkix-path's reason when pkix-path fails and webpki passes.
PKIX_FAILS: list[Cause] = [
    Cause(r"^malformed certificate at chain index",
          "a non-conformant extension encoding", "pkix-path, deliberately",
          "pkix-path refuses the certificate rather than reading past the "
          "encoding. One chain reaches this row today: an intermediate whose "
          "nameConstraints carries empty SEQUENCEs for both subtree sets, "
          "which RFC 5280 section 4.2.1.10 forbids -- GeneralSubtrees is "
          "SEQUENCE SIZE (1..MAX) -- and which section 6.1.4(b) would reject "
          "anyway, since intersecting the running permitted set with an empty "
          "one admits no name at all. The corpus expects failure and webpki "
          "accepts it (PKIX-mg8u). Note that Error::MalformedCertificate "
          "carries only an index, so this pattern cannot tell one "
          "non-conformant encoding from another; a second such chain would "
          "share this row and its note would stop being true of both"),
    Cause(r"^trust anchor rejected:", "the trust anchor itself", "pkix-path, deliberately",
          "pkix-path validates the trust anchor's own certificate (PKIX-2mof); "
          "webpki keeps only an anchor's SPKI, subject and name constraints, so "
          "it structurally cannot see an expired or malformed root"),
    Cause(r"ExtendedKeyUsage of the CA", "a CA's EKU", "pkix-path, deliberately",
          "a CA's EKU constrains what it may issue (PKIX-etms); RFC 5280 "
          "section 6.1 has no EKU step and webpki checks EKU on the leaf only"),
    Cause(r"certificate policy violation", "certificate policies", "pkix-path, deliberately",
          "certificate policy processing, which webpki does not implement"),
    Cause(r"keyCertSign missing", "a CA's keyUsage", "pkix-path, deliberately",
          "RFC 5280 section 6.1.4 keyUsage check on a CA"),
    Cause(r"revocation: .*revoked by CRL", "a CRL webpki declines to parse", "webpki, deliberately",
          "pkix-path read a revocation from a CRL whose features webpki "
          "declines to parse -- see the CRL support table"),
    Cause(r"revocation: .*(undetermined|status of cert)", "undetermined revocation status", "harness",
          "pkix-path could not determine a status and fails closed; the "
          "harness runs webpki with UnknownStatusPolicy::Allow. Two "
          "shapes reach this row and only one is about coverage. A "
          "chain's CRLs need not cover every certificate in it. "
          "Separately, pkix-path refuses a CRL outright for an RFC 5280 "
          "chapter 5 profile violation webpki does not check -- a CRL "
          "issuer not certified to sign CRLs (6.3.3(f), as amended by "
          "RFC 10007), a missing or critical cRLNumber (5.2.3), a "
          "duplicate entry for the serial under test -- and a refused "
          "CRL leaves the status undetermined rather than clear"),
    Cause(r"path length exceeds", "pathLenConstraint accounting", "both, differently",
          "basicConstraints pathLenConstraint accounting"),
    Cause(r"signature invalid", "path building", "both, differently",
          "path building: which candidate chain each verifier settled on"),
    Cause(r"no path to a trusted anchor", "path building", "both, differently",
          "path building: which candidate chain each verifier settled on"),
]

#: Matched against webpki's reason when webpki fails and pkix-path passes.
WEBPKI_FAILS: list[Cause] = [
    Cause(r"CaUsedAsEndEntity", "a CA certificate as the leaf", "webpki, deliberately",
          "webpki refuses a CA certificate in the leaf position; pkix-path "
          "leaves that issuance rule to its lint layer as "
          "cabf.br.tls.bc.subscriber_ca_flag (PKIX-148k)"),
    Cause(r"UnsupportedCriticalExtension", "an unimplemented critical extension", "webpki, deliberately",
          "a critical extension webpki does not implement, which section 6.1 "
          "then requires it to reject -- correct, and the mechanism by which "
          "declining policy processing becomes a rejection"),
    Cause(r"EmptyEkuExtension", "an empty EKU", "webpki, deliberately",
          "an empty EKU SEQUENCE; pkix-path leaves it to the lint layer"),
    Cause(r"NameConstraintViolation", "name constraints", "both, differently",
          "name constraints, which both implement and read differently"),
    Cause(r"InvalidSignatureForPublicKey", "a key below webpki's floor", "webpki, deliberately",
          "webpki's algorithm statics carry key-size and curve floors, so a "
          "weak key is a signature failure rather than a policy one"),
    Cause(r"InvalidCrlSignatureForPublicKey", "a sibling CRL-signing certificate", "webpki, deliberately",
          "several PKITS vectors ship a CA's dedicated CRL-signing "
          "certificate as a sibling of the chain; pkix-path discovers it, "
          "webpki takes anchors and intermediates only"),
    Cause(r"UnknownIssuer", "path building", "both, differently",
          "path building: which candidate chain each verifier settled on"),
    Cause(r"CertRevoked", "a revocation pkix-path missed", "agreement on substance",
          "webpki read a revocation pkix-path did not"),
    Cause(r"TrailingData", "DER strictness", "webpki, deliberately",
          "DER strictness"),
    Cause(r"UnsupportedSignatureAlgorithmForPublicKeyContext",
          "an EC key with explicit domain parameters", "pkix-path, deliberately",
          "RFC 5480 section 2.1.1 offers two spellings for an EC key's "
          "parameters: a namedCurve OID, and specifiedCurve, an X9.62 "
          "SpecifiedECDomain carrying the field, coefficients, generator and "
          "order inline. pkix-path reads the second and recovers the curve "
          "from it; webpki matches its algorithm statics against the exact "
          "AlgorithmIdentifier bytes, so a key spelled the long way is an "
          "unknown public-key algorithm to it. Same curve, same key, "
          "different encoding -- and leaving the encoding to the lint layer "
          "is the framework-not-policy rule, as with "
          "cabf.br.tls.bc.subscriber_ca_flag above"),
]


def classify_cause(entry: dict) -> tuple[str, str, str]:
    """Return (cause, owner, note) for one verdict disagreement."""
    by = {v["oracle"]: (v["verdict"], v["reason"] or "") for v in entry["verdicts"]}
    pkix = by.get("pkix-path", ("", ""))
    webpki = by.get("webpki", ("", ""))
    table, reason = (
        (PKIX_FAILS, pkix[1]) if pkix[0] == "fail" else (WEBPKI_FAILS, webpki[1])
    )
    for cause in table:
        if re.search(cause.pattern, reason):
            return (cause.label, cause.owner, cause.note)
    return (f"UNCLASSIFIED: {reason[:60]}", "unknown", "")


def comparable(entries: list[dict]) -> list[dict]:
    """Entries where both verifiers actually answered.

    An entry carrying one verdict is an abstention: the harness withheld
    an oracle because the corpus asked something it declined to answer.
    The classifier calls such a tuple `Agreement`, which is true and
    vacuous — one oracle always agrees with itself. Counting those as
    agreement inflated this table's first draft of the PKITS figure from
    60.6% to 66.1%, so they are excluded here by construction rather
    than by remembering to.
    """
    return [e for e in entries if len(e["verdicts"]) == 2]


def tally(entries: list[dict]) -> dict:
    both = comparable(entries)
    classes = collections.Counter(e["class"] for e in both)
    # `Agreement` is verdict and reason identical; `DiagnosticDivergence`
    # is same verdict, different reason text. Two libraries never share
    # an error vocabulary, so the second is the normal case for a chain
    # both reject, and both count as agreeing on the verdict.
    agree = classes["Agreement"] + classes["DiagnosticDivergence"]
    return {
        "attempted": len(both),
        "abstained": len(entries) - len(both),
        "verdict_agreement": agree,
        "pkix_stricter": classes["StricterThanWild"],
        "pkix_looser": classes["LooserThanWild"],
        "disagreements": [
            e for e in both
            if e["class"] in ("LooserThanWild", "StricterThanWild")
        ],
    }


def render(limbo_run: dict, pkits_run: dict) -> str:
    limbo_all = limbo_run["classified"]
    proper = [e for e in limbo_all if not e["name"].startswith("bettertls::")]
    bettertls = [e for e in limbo_all if e["name"].startswith("bettertls::")]
    corpora = [
        ("x509-limbo", proper, 235),
        ("BetterTLS", bettertls, 9572),
        ("NIST PKITS", pkits_run["classified"], 249),
    ]
    out: list[str] = []
    w = out.append

    w("# `pkix-path` beside `rustls-webpki`")
    w("")
    w("Three corpora, two verifiers, one harness. Generated by")
    w("`pkix-difftest/scripts/comparison-table.py`; the commands that produce")
    w("its inputs are at the bottom.")
    w("")
    w("**This is not a scoreboard, and reading it as one will mislead you.**")
    w("`rustls-webpki` validates web PKI TLS chains. It deliberately")
    w("implements no certificate policy processing, no policy mapping, no")
    w("`inhibitAnyPolicy`, no indirect CRLs and no delta CRLs. NIST PKITS is")
    w("249 vectors largely about exactly those. Every table below therefore")
    w("reports what each verifier *attempted* and names the design decision")
    w("behind each disagreement, in both directions.")
    w("")

    w("## What each verifier set out to do")
    w("")
    w("The column to read before any number below. Where `webpki` says")
    w("\"declined\", that is a design decision about scope, and the")
    w("disagreement tables name it as such rather than scoring it.")
    w("")
    w("| capability | `pkix-path` | `rustls-webpki` |")
    w("|---|---|---|")
    for cap, pkix, wp in CAPABILITIES:
        w(f"| {cap} | {pkix} | {wp} |")
    w("")
    w("Every \"declined\" above is visible in the tables that follow: it is")
    w("why `webpki` abstains on 35 PKITS vectors, why 15 of its PKITS")
    w("rejections are `UnsupportedCriticalExtension`, and why it refuses 50")
    w("of the corpus's 626 CRLs. None of it is a defect. A TLS verifier that")
    w("implemented policy mapping would be carrying code no TLS handshake")
    w("exercises.")
    w("")
    w("The converse is just as real and the table says so in both")
    w("directions: `webpki` enforces several issuance rules `pkix-path`")
    w("leaves to its lint layer, and its algorithm statics carry key-size")
    w("floors `pkix-path` does not. Nine of the 22 x509-limbo and BetterTLS")
    w("disagreements are `webpki` being the stricter of the two.")
    w("")
    w("## Verdict agreement, per corpus")
    w("")
    w("`attempted` counts chains where **both** verifiers answered. A chain")
    w("one of them abstained on is excluded rather than scored: the harness")
    w("withholds an oracle when the corpus asks something that oracle")
    w("declined to answer, and a one-sided tuple trivially \"agrees\" with")
    w("itself.")
    w("")
    w("| corpus | in corpus | attempted | webpki abstained | verdict agreement | pkix-path stricter | pkix-path looser |")
    w("|---|---:|---:|---:|---:|---:|---:|")
    totals = collections.Counter()
    for name, entries, in_corpus in corpora:
        t = tally(entries)
        pct = 100 * t["verdict_agreement"] / t["attempted"] if t["attempted"] else 0.0
        w(f"| {name} | {in_corpus:,} | {t['attempted']:,} | {t['abstained']:,} "
          f"| **{t['verdict_agreement']:,}** ({pct:.2f}%) "
          f"| {t['pkix_stricter']} | {t['pkix_looser']} |")
        for k in ("attempted", "abstained", "verdict_agreement",
                  "pkix_stricter", "pkix_looser"):
            totals[k] += t[k]
    pct = 100 * totals["verdict_agreement"] / totals["attempted"]
    w(f"| **all three** | **{235 + 9572 + 249:,}** | **{totals['attempted']:,}** "
      f"| **{totals['abstained']:,}** | **{totals['verdict_agreement']:,}** "
      f"({pct:.2f}%) | **{totals['pkix_stricter']}** | **{totals['pkix_looser']}** |")
    w("")
    w("BetterTLS is counted separately because it is vendored *inside*")
    w("x509-limbo: 9,572 of limbo's 9,807 testcases are `bettertls::*`. A")
    w("single \"we pass N of x509-limbo\" figure is therefore 97.6% a")
    w("statement about BetterTLS, which is why this table does not quote one.")
    w("")

    w("### What the harness excluded, and why")
    w("")
    skipped = 235 - tally(proper)["attempted"] - tally(proper)["abstained"]
    w(f"x509-limbo: {skipped} of 235 testcases are dropped by the corpus")
    w("loader before either verifier sees them — a CLIENT validation kind, a")
    w("configured `max_chain_depth`, or a feature the loader declares out of")
    w("scope: denial-of-service, ML-DSA, the `pedantic-*` families, and the")
    w("one case upstream tags as RFC-5280-incompatible-with-webpki. The CRL,")
    w("policy-constraint and `directoryName` name-constraint suites are")
    w("**not** excluded — `PKIX-ady7.3` lifted those, and the x509-limbo row")
    w("below therefore covers them. `corpus/limbo.rs` carries the reason per")
    w("feature.")
    w("")
    w("The filter applies to both verifiers equally, so it cannot bias the")
    w("comparison. It does mean this row says nothing about ML-DSA, and")
    w("nothing about either library's resource limits.")
    w("")
    pk = tally(pkits_run["classified"])
    w(f"PKITS: {pk['abstained']} of 249 vectors specify an RFC 5280 section")
    w("6.1.1 initial-policy-set. `webpki` takes none, so it abstains rather")
    w("than being scored on a question it cannot be asked.")
    w("")

    # A chain the harness could not run at all is neither attempted nor
    # abstained: it is missing from the denominator, and the run reports it
    # only as a count on stderr. Name them here, because a corpus that
    # quietly becomes smaller is the thing this whole table exists to avoid
    # (PKIX-gj9e).
    errored = [
        (label, name)
        for label, run in (("x509-limbo / BetterTLS", limbo_run), ("PKITS", pkits_run))
        for name in run.get("harness_errored_chains", [])
    ]
    if errored:
        w("A chain the harness could not run is counted in neither column")
        w("above, so each one is named here:")
        w("")
        for label, name in errored:
            w(f"- {label}: `{name}`")
        w("")
        w("These are not disagreements and not abstentions. The harness")
        w("failed to get a verdict from an oracle at all, so the chain left")
        w("the denominator.")
        w("")

    w("## Every disagreement, by cause")
    w("")
    w("Grouped by the design decision behind it. `owner` says whose decision")
    w("it was — which is the column to read, because most of these are two")
    w("libraries being deliberately different rather than one being wrong.")
    w("")
    for name, entries, _ in corpora:
        t = tally(entries)
        if not t["disagreements"]:
            w(f"**{name}:** none.")
            w("")
            continue
        buckets: dict[tuple[str, str, str], list[str]] = collections.defaultdict(list)
        for e in t["disagreements"]:
            buckets[classify_cause(e)].append(e["name"])
        owners = collections.Counter(
            classify_cause(e)[1] for e in t["disagreements"]
        )
        roll = ", ".join(
            f"{n} {o}" for o, n in sorted(owners.items(), key=lambda kv: -kv[1])
        )
        w(f"**{name}** — {len(t['disagreements'])} of {t['attempted']:,}: {roll}.")
        w("")
        w("| n | cause | owner | what it is |")
        w("|---:|---|---|---|")
        for (cause, owner, note), names in sorted(
            buckets.items(), key=lambda kv: -len(kv[1])
        ):
            w(f"| {len(names)} | {cause} | {owner} | {note} |")
        w("")

    w("## What `webpki` declines, counted")
    w("")
    w("The reason PKITS is the corpus where the two diverge most, stated as")
    w("numbers rather than as an argument.")
    w("")
    c = CRL_SUPPORT
    w(f"Of {c['vectors_with_crls']} PKITS vectors shipping at least one CRL,")
    w(f"`webpki` parses every CRL on {c['vectors_fully_parsed']} and declines")
    w(f"at least one on {c['vectors_with_crls'] - c['vectors_fully_parsed']}.")
    w(f"Across {c['blobs']} CRL blobs it parses {c['blobs_parsed']} and")
    w(f"declines {c['blobs'] - c['blobs_parsed']}:")
    w("")
    w("| n | webpki error | |")
    w("|---:|---|---|")
    meaning = {
        "UnsupportedRevocationReasonsPartitioning": "a CRL scoped to particular revocation reasons (RFC 5280 section 5.2.5)",
        "UnsupportedIndirectCrl": "a CRL issued by someone other than the certificate's issuer (section 5.2.6)",
        "UnsupportedDeltaCrl": "a delta CRL (section 5.2.4) — named in PKIX-ady7's framing as the example of a declined feature",
        "UnsupportedCrlIssuingDistributionPoint": "an issuingDistributionPoint extension (section 5.2.5)",
        "UnsupportedCriticalExtension": "a critical CRL extension webpki does not implement",
        "MalformedExtensions": "a CRL extension encoding webpki rejects",
        "BadDer": "a CRL webpki's parser rejects outright",
    }
    for err, n in sorted(c["declined"].items(), key=lambda kv: -kv[1]):
        w(f"| {n} | `{err}` | {meaning.get(err, '')} |")
    w("")
    w("Three of the top four are RFC 5280 features, not malformed input. The")
    w("harness drops a CRL `webpki` will not parse — the same \"no")
    w("determination\" treatment every oracle here gives an unusable CRL — so")
    w("`webpki` then passes chains `pkix-path` fails as revoked. Those rows")
    w("appear above as `revocation: .*revoked by CRL`, and they are not")
    w("`webpki` accepting a revoked certificate.")
    w("")

    w("## Size")
    w("")
    w("Bytes over a no-verifier baseline, so the figure is what the verifier")
    w("costs rather than what the Rust runtime costs. `-min` is RSA and ECDSA")
    w("P-256 on both sides; `-full` is every algorithm each ships.")
    w("")
    w("| profile | `pkix-path` min | `webpki` min | ratio | `pkix-path` full | `webpki` full | ratio |")
    w("|---|---:|---:|---:|---:|---:|---:|")
    for profile, label in (("release", "`release`"),
                           ("size", "`size` (opt-level=\"z\", fat LTO, stripped)")):
        s = SIZE[profile]
        w(f"| {label} | {s['pkix-min']:,} | {s['webpki-min']:,} "
          f"| {s['pkix-min'] / s['webpki-min']:.2f}x "
          f"| {s['pkix-full']:,} | {s['webpki-full']:,} "
          f"| {s['pkix-full'] / s['webpki-full']:.2f}x |")
    w("")
    w("**1.2x to 2.0x, not the 20x this project's own prose claimed before")
    w("anyone measured it** (PKIX-ady7.1). The build profile matters more than")
    w("the algorithm set: turning on what a program that cares about bytes")
    w("would turn on collapses 2.0x to 1.2x.")
    w("")

    w("## Speed")
    w("")
    w("Five real captured TLS chains from x509-limbo's `online::` suite, each")
    w("a corpus `SUCCESS` case carrying its own `validation_time`. Criterion,")
    w("100 samples, lowest point estimate of two runs.")
    w("")
    w("| chain | certs | path | `pkix-path` | `webpki` | ratio |")
    w("|---|---:|---|---:|---:|---:|")
    for chain, certs, path, p, wp in SPEED:
        w(f"| `{chain}` | {certs} | {path} | {p} us | {wp} us | {p / wp:.2f}x |")
    w("")
    w("**About 3x slower, except on P-384 where it is 1.1x**, because `ring`'s")
    w("P-384 is also slow. Two adjacent curves, the same pair of libraries, a")
    w("3x gap and almost none: a single \"how much slower\" number does not")
    w("survive contact with that. `pkix-bench/README.md` decomposes it —")
    w("signature arithmetic is a consistent ~3x (RustCrypto against `ring`,")
    w("the price of the pure-Rust posture, recoverable by supplying a")
    w("`SignatureVerifier`), and path validation with crypto removed is 3x to")
    w("9x, which is ours.")
    w("")

    w("## Re-deriving this")
    w("")
    w("```sh")
    w("# The two corpus runs.")
    w("cargo run --release -p pkix-difftest --features webpki-oracle -- \\")
    w("  run limbo third_party/x509-limbo/limbo.json \\")
    w("  --oracles pkix-path,webpki --output-json /tmp/limbo-webpki.json")
    w("cargo run --release -p pkix-difftest --features webpki-oracle -- \\")
    w("  run pkits pkix-path/tests/pkits \\")
    w("  --oracles pkix-path,webpki --output-json /tmp/pkits-webpki.json")
    w("")
    w("# This table.")
    w("python3 -I pkix-difftest/scripts/comparison-table.py \\")
    w("  /tmp/limbo-webpki.json /tmp/pkits-webpki.json")
    w("")
    w("# The CRL-support figures, which the test also asserts.")
    w("cargo test -p pkix-difftest --features webpki-oracle \\")
    w("  --test webpki_crl_support -- --nocapture")
    w("")
    w("# Size and speed.")
    w("pkix-bench/scripts/measure-size.sh")
    w("cargo bench -p pkix-bench")
    w("```")
    w("")
    w("Versions: `rustls-webpki` 0.103 with `default-features = false` plus")
    w("`std,ring,alloc` — the same build `pkix-bench` measures, so the")
    w("agreement columns and the size columns describe one library built one")
    w("way. The EKU validator the harness gives `webpki` requires nothing, so")
    w("neither verifier is charged for the other's default purpose; see")
    w("`pkix-difftest/src/oracles/webpki.rs`.")
    return "\n".join(out) + "\n"


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    check = "--check" in sys.argv[1:]
    if len(args) != 2:
        sys.exit(__doc__)
    limbo = json.loads(pathlib.Path(args[0]).read_text())
    pkits = json.loads(pathlib.Path(args[1]).read_text())
    text = render(limbo, pkits)

    unclassified = 0
    for entries in (limbo["classified"], pkits["classified"]):
        for e in tally(entries)["disagreements"]:
            if classify_cause(e)[0].startswith("UNCLASSIFIED"):
                unclassified += 1
                print(f"unclassified disagreement: {e['name']}", file=sys.stderr)
    if unclassified:
        print(
            f"comparison-table: {unclassified} disagreement(s) have no cause. "
            "Add a pattern rather than shipping a table with an unexplained "
            "row -- an unexamined number is the thing PKIX-ady7.2 was blocked "
            "on.",
            file=sys.stderr,
        )
        return 1

    if check:
        current = OUT.read_text() if OUT.is_file() else ""
        if current != text:
            print(f"comparison-table: {OUT.name} is out of date", file=sys.stderr)
            return 1
        print(f"comparison-table: {OUT.name} is current")
        return 0
    OUT.write_text(text)
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
