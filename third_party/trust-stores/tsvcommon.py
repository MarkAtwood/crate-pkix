"""Shared helpers for the vendored trust-store generators.

Each store under this directory is fetched from a different publisher in
a different format, so the generators have little in common -- but they
all end up writing the same TSV, and the fields derived from OpenSSL's
text rendering have to mean the same thing in every one of them or a
cross-store test compares the wrong things.

They did not. Four different implementations of the policy-OID scan
existed across the stores, carrying two distinct defects between them,
and committed data was wrong in both directions: `eu-eidas` recorded a
policy OID of `0` on twelve certificates, four of which assert no
policies at all, while `matter-paa` recorded an empty column for
certificates that do. Hence this module: the derivation lives in one
place, and a store that wants different semantics has to say so rather
than drift into them.

Importing this under `python3 -I` needs an explicit path insertion,
because isolated mode drops the script's own directory from `sys.path`:

    import pathlib, sys
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
    from tsvcommon import COLUMNS, policy_oids
"""

import re

#: The columns every store's TSV carries, in order. A store may append
#: further columns after these -- `eu-eidas` adds `territory` and
#: `service_type` -- but must not reorder, rename or omit one, because a
#: reader addresses them by name from the header row.
COLUMNS = [
    "index",
    "sha256",
    "depth",
    "not_before",
    "not_after",
    "sigalg",
    "policy_mappings",
    "policy_oids",
    "subject",
    "issuer",
]

# A policy OID, as OpenSSL prints it inside `X509v3 Certificate
# Policies`, on its own `Policy: <oid>` line.
#
# The OID must contain a dot. OpenSSL renders `policyConstraints` as
# `Require Explicit Policy:0` and `inhibitAnyPolicy` as `Inhibit Any
# Policy: 0`, and a pattern accepting bare digits captures those
# integers as though they were policies. That puts a `0` in the column
# for every certificate that constrains policy processing -- which is
# exactly the set whose real policies matter most, so the error lands
# where it does the most harm.
_DOTTED_OID = re.compile(r"^\s*Policy:\s*([0-9]+(?:\.[0-9]+)+)\s*$", re.M)

# `anyPolicy` has to be matched by name. OpenSSL prints it as `Policy:
# X509v3 Any Policy` rather than as 2.5.29.32.0, so a scan for dotted
# OIDs alone silently drops the one policy whose presence changes how
# RFC 5280 §6.1.3(d) intersects -- and drops it to an empty column,
# indistinguishable from a certificate that asserts no policies.
_ANY_POLICY = re.compile(r"^\s*Policy:\s*X509v3 Any Policy\s*$", re.M)

ANY_POLICY_OID = "2.5.29.32.0"


def policy_oids(cert_text: str) -> str:
    """The OIDs a certificate asserts in `certificatePolicies`.

    `cert_text` is `openssl x509 -text` output. Returns them sorted and
    `;`-separated, with `anyPolicy` as its OID, or the empty string when
    the certificate asserts no policies -- which is then a fact about
    the certificate rather than an artifact of the scan.

    Both patterns are line-anchored. `policyConstraints` and
    `inhibitAnyPolicy` render on their own lines too, so anchoring is
    what keeps their integer values out of the result even if OpenSSL
    changes its indentation.
    """
    oids = set(_DOTTED_OID.findall(cert_text))
    if _ANY_POLICY.search(cert_text):
        oids.add(ANY_POLICY_OID)
    return ";".join(sorted(oids))


def has_policy_mappings(cert_text: str) -> str:
    """`yes` or `no`, for the TSV's `policy_mappings` column."""
    return "yes" if "X509v3 Policy Mappings" in cert_text else "no"
