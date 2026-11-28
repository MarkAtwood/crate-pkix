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

# A dotted OID with no surrounding text, for deciding whether a
# `Policy:` value is an OID at all.
_BARE_OID = re.compile(r"[0-9]+(?:\.[0-9]+)+")

# id-ce-certificatePolicies.
_CERTIFICATE_POLICIES = "2.5.29.32"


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

    # Anything else on a `Policy:` line is a policy OID that OpenSSL
    # happens to have a name for, and naming it is the same silent drop
    # that anyPolicy was: `anyPolicy` is simply the name this scan knew
    # about. Russia's Head CA roots assert five CryptoPro signing-tool
    # classes that print as `Class of Signing Tool KC1` and friends, and
    # two eIDAS certificates put the id-qt-cps qualifier OID in the
    # policyIdentifier field, which prints as `Policy Qualifier CPS`.
    # Thirty policy assertions were being dropped before this raised.
    #
    # Raising rather than guessing, because OpenSSL's name table is
    # open-ended and the next unknown name is not predictable. A store
    # that trips this should move to `policy_oids_from_der`, which reads
    # the OIDs out of the certificate and has no name table at all.
    for line in cert_text.splitlines():
        stripped = line.strip()
        if not stripped.startswith("Policy:"):
            continue
        value = stripped[len("Policy:") :].strip()
        if value == "X509v3 Any Policy":
            continue
        if not _BARE_OID.fullmatch(value):
            raise ValueError(
                f"`Policy: {value}` is a policy OID OpenSSL printed by "
                "name; scraping the text output cannot recover it. Use "
                "policy_oids_from_der() for this store."
            )
    return ";".join(sorted(oids))


def has_policy_mappings(cert_text: str) -> str:
    """`yes` or `no`, for the TSV's `policy_mappings` column."""
    return "yes" if "X509v3 Policy Mappings" in cert_text else "no"


def _tlv(b: bytes, i: int) -> tuple[int, int, int]:
    """One DER tag-length-value header: `(tag, body_offset, length)`."""
    tag = b[i]
    i += 1
    n = b[i]
    i += 1
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(b[i : i + k], "big")
        i += k
    return tag, i, n


def _oid(b: bytes) -> str:
    """Decode an OBJECT IDENTIFIER's content octets to dotted form."""
    parts = [b[0] // 40, b[0] % 40]
    acc = 0
    for c in b[1:]:
        acc = (acc << 7) | (c & 0x7F)
        if not c & 0x80:
            parts.append(acc)
            acc = 0
    return ".".join(str(p) for p in parts)


def _extension(der: bytes, wanted: str) -> bytes | None:
    """The extnValue octets of one extension, or `None` if absent."""
    _, i, _ = _tlv(der, 0)
    tag, body, length = _tlv(der, i)
    end = body + length
    i = body
    while i < end:
        tag, body, length = _tlv(der, i)
        if tag == 0xA3:
            _, sb, sn = _tlv(der, body)
            k = sb
            while k < sb + sn:
                _, eb, en = _tlv(der, k)
                _, ob, on = _tlv(der, eb)
                oid = _oid(der[ob : ob + on])
                p = ob + on
                t, cb, cn = _tlv(der, p)
                if t == 0x01:  # the optional critical BOOLEAN
                    p = cb + cn
                    t, cb, cn = _tlv(der, p)
                if oid == wanted:
                    return der[cb : cb + cn]
                k = eb + en
            return None
        i = body + length
    return None


def policy_oids_from_der(der: bytes) -> str:
    """The OIDs a certificate asserts in `certificatePolicies`.

    Reads the extension out of the certificate instead of scraping
    `openssl x509 -text`, so it has no dependence on OpenSSL's OID name
    table. Prefer this to [`policy_oids`]: the text form cannot
    represent an OID OpenSSL has a name for, and which OIDs those are
    is a property of the OpenSSL build rather than of the certificate.

    Returns the OIDs sorted and `;`-separated, or the empty string when
    the certificate asserts no policies -- which is then a fact about
    the certificate and not an artifact of the scan. `anyPolicy` comes
    back as `2.5.29.32.0` like any other OID, because here it is one.

    Only the `policyIdentifier` of each `PolicyInformation` is taken;
    qualifiers are skipped. A certificate that puts a qualifier OID in
    the identifier position therefore reports that OID, which is what
    the certificate says rather than what it presumably meant.
    """
    value = _extension(der, _CERTIFICATE_POLICIES)
    if value is None:
        return ""
    tag, body, length = _tlv(value, 0)
    if tag != 0x30:
        raise ValueError("certificatePolicies is not a SEQUENCE")
    oids = set()
    i = body
    end = body + length
    while i < end:
        tag, pb, pn = _tlv(value, i)
        if tag != 0x30:
            raise ValueError("PolicyInformation is not a SEQUENCE")
        t, ob, on = _tlv(value, pb)
        if t != 0x06:
            raise ValueError("policyIdentifier is not an OBJECT IDENTIFIER")
        oids.add(_oid(value[ob : ob + on]))
        i = pb + pn
    return ";".join(sorted(oids))
