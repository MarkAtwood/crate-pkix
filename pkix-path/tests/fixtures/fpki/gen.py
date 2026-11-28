#!/usr/bin/env python3
"""Vendor a bounded slice of the US Federal PKI as a policy-processing corpus.

WHY THIS CORPUS

RFC 5280 §6.1 carries machinery that the public web PKI barely touches:
the four §6.1.1 initial inputs, the valid_policy_tree of §6.1.3(d),
policy mapping (§6.1.4(a)-(b)), policyConstraints and inhibitAnyPolicy.
Browser roots exercise almost none of it -- they are self-signed, they
assert one or two EKUs, and most carry no certificatePolicies at all.

The Federal PKI is the opposite, and is the PKI NIST wrote PKITS for.
Measured on the 13 CAs directly subordinate to Common Policy G2: all 13
carry certificatePolicies, policyConstraints and inhibitAnyPolicy, and 9
carry policyMappings. The Federal Bridge CA is a cross-certification hub
whose whole purpose is mapping one organisation's policy OIDs onto
another's.

So this corpus is the counterpart to PKITS: PKITS proves the algorithm
against vectors built to exercise it, and this proves it against
certificates that real CAs actually issued and real relying parties
actually validate.

WHAT IS COLLECTED, AND THE BOUND

Starting from Common Policy G2, this follows the `caRepository` URI in
each certificate's Subject Information Access extension -- the same
RFC 5280 §4.2.2.2 pointer `pkix-aia` follows -- to two levels:

  depth 1  the CAs Common Policy G2 issued certificates to
  depth 2  the CAs each of those issued certificates to

and stops. The bound is deliberate. The FPKI graph is a cross-certified
mesh, not a tree: the Federal Bridge cross-certifies other bridges and
other governments' PKIs, so following SIA without a depth limit is a web
crawl of indefinite size and duration. Two levels is enough to hold
complete paths through a bridge, which is where policy mapping happens,
and comes to about 70 certificates.

This collects CA certificates only. FPKI end-entity certificates are
issued to people and devices and are not published, so a path here ends
at a CA. That is a valid chain to validate -- §6.1 validates a sequence
of certificates, and nothing requires the last one to be an end entity
-- but it means this corpus cannot exercise §6.1.5 wrap-up against a
real leaf.

A VENDORED CORPUS OF REAL CERTIFICATES EXPIRES

Every certificate here has a real validity window, and some will fall
out of it while the fixture stays committed. A test that validates
against the system clock would therefore start failing on a date nobody
chose, for a reason unrelated to the code. So the TSV carries
`not_before` and `not_after` as Unix seconds, and a test pins its own
clock and partitions the corpus by what is in window at that clock. It
also carries `sigalg`, so a certificate signed with an algorithm this
workspace does not implement is distinguished from one that fails to
verify.

DETERMINISM

Output is sorted by (depth, SHA-256 fingerprint), never by fetch order,
so an unchanged FPKI produces a byte-identical file and `--check` can
treat any difference as real drift.

USAGE

  gen.py            fetch and rewrite the fixtures
  gen.py --check    fetch and compare against the committed fixtures,
                    exiting 1 on any difference and printing it

`--check` exists so the drift job and the generator cannot disagree
about where the data comes from. A certificate authority rotating a CA
is not a repository bug, so drift is a reviewed diff rather than a
failure to paper over: re-run without --check, read what moved, commit.
"""

import argparse
import base64
import hashlib
import pathlib
import re
import subprocess
import sys
import urllib.error
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
ROOT_URL = "http://repo.fpki.gov/fcpca/fcpcag2.crt"
MAX_DEPTH = 2
AGENT = "pkix-fixture-fetch"


def fetch(url: str) -> bytes | None:
    req = urllib.request.Request(url, headers={"User-Agent": AGENT})
    try:
        with urllib.request.urlopen(req, timeout=90) as r:
            return r.read()
    except (urllib.error.URLError, OSError) as e:
        print(f"  warn: {url}: {type(e).__name__}: {str(e)[:70]}", file=sys.stderr)
        return None


def openssl(args: list[str], data: bytes) -> bytes:
    r = subprocess.run(["openssl", *args], input=data, capture_output=True)
    if r.returncode != 0:
        raise RuntimeError(f"openssl {' '.join(args)}: {r.stderr.decode()[:200]}")
    return r.stdout


def p7_to_ders(blob: bytes) -> list[bytes]:
    """Split a PKCS#7 bundle into DER certificates via OpenSSL."""
    pem = openssl(["pkcs7", "-inform", "DER", "-print_certs"], blob).decode("utf-8", "replace")
    out = []
    for block in re.findall(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem, re.S
    ):
        b64 = "".join(l for l in block.splitlines() if not l.startswith("-----"))
        out.append(base64.b64decode(b64))
    return out


def text(der: bytes) -> str:
    return openssl(["x509", "-inform", "DER", "-noout", "-text"], der).decode("utf-8", "replace")


def field(der: bytes, flag: str) -> str:
    v = openssl(["x509", "-inform", "DER", "-noout", flag], der).decode("utf-8", "replace")
    return " ".join(v.split("=", 1)[1].split()) if "=" in v else ""


def policy_oids(t: str) -> str:
    """The OIDs a certificate asserts in `certificatePolicies`.

    An OID must contain a dot. OpenSSL renders `policyConstraints` as
    `Require Explicit Policy:0` and `inhibitAnyPolicy` as `Inhibit Any
    Policy: 0`, and a pattern that accepts bare digits captures those
    integers as though they were policies -- which puts a `0` in the
    column for every certificate that constrains policy processing,
    exactly the certificates whose real policies matter most.

    `anyPolicy` is handled separately because OpenSSL prints it by name
    rather than as 2.5.29.32.0, so matching dotted OIDs alone would drop
    the one policy whose presence changes how §6.1.3(d) intersects.
    """
    oids = set(re.findall(r"Policy:\s*([0-9]+(?:\.[0-9]+)+)", t))
    if re.search(r"Policy:\s*X509v3 Any Policy", t):
        oids.add("2.5.29.32.0")
    return ";".join(sorted(oids))


def validity_unix(der: bytes) -> tuple[int, int]:
    """notBefore and notAfter as Unix seconds, via OpenSSL's own parser."""
    import calendar
    import datetime

    out = openssl(["x509", "-inform", "DER", "-noout", "-dates"], der).decode()
    stamps = []
    for line in out.splitlines():
        _, _, value = line.partition("=")
        dt = datetime.datetime.strptime(value.strip(), "%b %d %H:%M:%S %Y %Z")
        stamps.append(calendar.timegm(dt.timetuple()))
    return stamps[0], stamps[1]


def sia_repos(t: str) -> list[str]:
    return re.findall(r"CA Repository - URI:(\S+)", t)


def to_pem(der: bytes) -> str:
    b = base64.b64encode(der).decode()
    body = "\n".join(b[i : i + 64] for i in range(0, len(b), 64))
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----"


def collect() -> tuple[bytes, list[dict]]:
    root = fetch(ROOT_URL)
    if root is None:
        raise SystemExit("error: the Common Policy G2 anchor could not be fetched")
    if root[:1] != b"\x30":
        raise SystemExit("error: the anchor is not DER")

    found: dict[str, dict] = {}
    frontier = [(root, 0)]
    seen_uris: set[str] = set()
    while frontier:
        nxt = []
        for der, depth in frontier:
            if depth >= MAX_DEPTH:
                continue
            for uri in sia_repos(text(der)):
                if uri in seen_uris:
                    continue
                seen_uris.add(uri)
                blob = fetch(uri)
                if blob is None:
                    continue
                for child in p7_to_ders(blob):
                    digest = hashlib.sha256(child).hexdigest()
                    if digest in found:
                        continue
                    t = text(child)
                    not_before, not_after = validity_unix(child)
                    sigalg = re.search(r"Signature Algorithm:\s*(\S+)", t)
                    found[digest] = {
                        "der": child,
                        "sha256": digest,
                        "depth": depth + 1,
                        "subject": field(child, "-subject"),
                        "issuer": field(child, "-issuer"),
                        "mappings": "yes" if "X509v3 Policy Mappings" in t else "no",
                        "policies": policy_oids(t),
                        "sia": ";".join(sia_repos(t)),
                        "not_before": not_before,
                        "not_after": not_after,
                        "sigalg": sigalg.group(1) if sigalg else "",
                    }
                    nxt.append((child, depth + 1))
        frontier = nxt

    certs = sorted(found.values(), key=lambda c: (c["depth"], c["sha256"]))
    return root, certs


def render(certs: list[dict]) -> tuple[str, str]:
    pem = "\n".join(to_pem(c["der"]) for c in certs) + "\n"
    cols = [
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
    lines = ["\t".join(cols)]
    for i, c in enumerate(certs):
        lines.append(
            "\t".join(
                [
                    str(i),
                    c["sha256"],
                    str(c["depth"]),
                    str(c["not_before"]),
                    str(c["not_after"]),
                    c["sigalg"],
                    c["mappings"],
                    c["policies"],
                    c["subject"],
                    c["issuer"],
                ]
            )
        )
    return pem, "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="compare against the committed fixtures")
    args = ap.parse_args()

    root, certs = collect()
    pem, tsv = render(certs)
    files = {
        "fcpcag2.der": root,
        "fpki-cas.pem": pem.encode(),
        "fpki-cas.tsv": tsv.encode(),
    }

    if args.check:
        drifted = []
        for name, want in files.items():
            path = HERE / name
            if not path.exists():
                drifted.append(f"{name}: not committed")
            elif path.read_bytes() != want:
                drifted.append(f"{name}: differs from the published data")
        if drifted:
            print("FPKI data has drifted from the committed fixtures:", file=sys.stderr)
            for d in drifted:
                print(f"  {d}", file=sys.stderr)
            print(
                "\nRe-run this script without --check, read the fpki-cas.tsv diff,\n"
                "and commit it. A CA rotation is a reviewed change, not a failure.",
                file=sys.stderr,
            )
            return 1
        print(f"FPKI matches the committed fixtures ({len(certs)} CA certificates)")
        return 0

    for name, data in files.items():
        (HERE / name).write_bytes(data)
    by_depth: dict[int, int] = {}
    for c in certs:
        by_depth[c["depth"]] = by_depth.get(c["depth"], 0) + 1
    mapped = sum(1 for c in certs if c["mappings"] == "yes")
    print(f"{len(certs)} CA certificates: " + ", ".join(f"depth {d}: {n}" for d, n in sorted(by_depth.items())))
    print(f"{mapped} of {len(certs)} carry policyMappings")
    return 0


if __name__ == "__main__":
    sys.exit(main())
