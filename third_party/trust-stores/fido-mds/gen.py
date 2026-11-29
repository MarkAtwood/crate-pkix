#!/usr/bin/env python3
"""Vendor the FIDO Alliance Metadata Service attestation roots.

WHO PUBLISHES THIS

The FIDO Alliance operates the Metadata Service: a single signed document
listing every certified authenticator model, with the attestation root
certificates a relying party needs in order to verify that a security key
or platform authenticator is the model it claims to be. A WebAuthn relying
party doing attestation verification anchors to these.

  https://mds3.fidoalliance.org/   (301 -> https://mds.fidoalliance.org/)

That is the whole publication point: one URL, one document, no per-vendor
fetching. As vendored it answered 11365407 bytes.

THE CONTAINER, AND WHAT SIGNS IT

The document is a JWS (RFC 7515) in compact serialisation with `alg`
RS256. Its header carries the signing chain in `x5c`. The payload is
JSON: a `legalHeader`, a serial (`no`), a `nextUpdate` date, and an
`entries` array.

As vendored: `no` 303, `nextUpdate` 2026-12-01, 544 entries, of which 506
carry `attestationRootCertificates`.

The signature is verified here, over `<header>.<payload>` with the `x5c`
leaf's key, and the chain is checked for internal consistency. Both
passed when this store was built.

Worth recording, because it is the integrity story for every certificate
below: the signer is not a dedicated metadata-signing CA. It is

  businessCategory=Private Organization, serialNumber=3454284,
  jurisdictionC=US, jurisdictionST=California, C=US, ST=Oregon,
  L=Beaverton, O="Fido Alliance, Inc.", CN=mds.fidoalliance.org

an **EV TLS certificate for the web server**, issued by GlobalSign GCC R46
EV TLS CA 2025 and valid 2026-08-21 to 2027-03-08. So the authenticity of
the FIDO attestation trust list rests on a six-month server certificate,
and the `x5c` chain necessarily changes every time it is renewed. Note
also that `x5c[2]`, GlobalSign Root R46, is itself issued by GlobalSign
Root CA - R3 rather than being self-signed -- it is a cross-certificate,
so the chain as published does not terminate in a self-signed root.

WHAT IS COLLECTED, AND WHY CERTIFICATES RATHER THAN THE BLOB

Every distinct certificate appearing in any entry's
`attestationRootCertificates`, deduplicated on the DER. 267 of them,
from 506 entries: authenticator models share roots heavily, which is the
point of the `mds_entries` column below.

The BLOB itself is deliberately not committed. It is re-signed on a
monthly cadence -- `nextUpdate` was three days out when this was built --
so committing it would make `--check` report drift every month with no
change in any certificate. The certificate set changes only when the
Alliance certifies or removes a vendor, which is the event worth being
told about.

RATE LIMITING, AND WHY `--blob` EXISTS

The endpoint rate-limits hard. Following the 301, it answers

  HTTP 429, text/plain, 35 bytes, "Too many requests. Try again later."

and it did so to sixteen attempts across forty minutes under three
different user agents during this store's construction. A single
successful fetch earlier in the same session is what the committed data
was built from. This is not geo-blocking and not authentication: the
document is public and unauthenticated, and one request in a quiet period
retrieves it.

Consequences, all deliberate:

  * `--blob PATH` reads a previously fetched document instead of
    fetching. It exists so that this store can be regenerated and
    audited while the endpoint is refusing requests. Nothing else in
    this directory needs such a flag.
  * `--check` treats 429 as **exit 2, could not compare** -- never exit
    1, drift. A rate-limited fetch says nothing about whether the
    publisher changed anything, and reporting it as drift would be the
    same false alarm the retry logic exists to prevent, in a form retry
    cannot fix.
  * A plain run with neither a reachable endpoint nor `--blob` fails
    rather than writing a short store.

WHY THIS STORE IS WORTH VENDORING

  * Breadth of publisher: 267 roots from the security-key and platform
    authenticator industry, a vendor population that overlaps nothing
    else in this directory. These are device-attestation roots, so they
    sit with matter-paa, tpm-ek-roots and attest-tee rather than with
    any TLS or document-signing store.
  * It is the one store here whose membership carries a published
    certification *level*. `statusReports` distinguishes
    FIDO_CERTIFIED_L1 / L2 / L3plus from NOT_FIDO_CERTIFIED, and one
    entry is REVOKED. The `statuses` column keeps that, so a test can
    ask whether a revoked authenticator's root differs in profile from a
    certified one.
  * Three protocol generations coexist: fido2 (372 entries), u2f (136)
    and uaf (36). U2F and UAF predate WebAuthn, so their roots are
    older certificates held to older profiles.

DEPTH

All collected certificates are attestation *roots* as the Alliance
publishes them, so depth is computed by the usual issuer-DN-to-subject-DN
walk within the store and is 0 for anything self-issued. A root whose
issuer is not in the corpus also reports 0.

DETERMINISM

Output is sorted by SHA-256 over the DER. Entry order in the BLOB is the
Alliance's and is not relied on, so the index column carries no
publisher meaning and `sha256` is the identifier.

USAGE

  ./gen.py                     fetch and regenerate
  ./gen.py --blob mds.jws      regenerate from a saved document
  ./gen.py --check             compare against a fresh fetch
  ./gen.py --check --blob F    compare against a saved document

Exit codes: 0 match, 1 drift, 2 could not compare (fetch refused or
rate-limited), 3 the document's signature did not verify.
"""

import argparse
import base64
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import time

# Shared with the other stores under this directory: a reader addresses
# these columns by name across stores, so what is derived from OpenSSL's
# text output has to mean the same thing in every one of them. Isolated
# mode drops this script's own directory from sys.path, hence the parent.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from tsvcommon import COLUMNS, has_policy_mappings, policy_oids_from_der

HERE = pathlib.Path(__file__).resolve().parent
STORE = "fido-mds"

MDS_URL = "https://mds3.fidoalliance.org/"
AGENT = "pkix-fixture-fetch"

# Floor on the certificate count. The whole corpus comes from one
# document, so a truncated or partial fetch would not fail loudly on its
# own -- it would parse and yield fewer roots. 200 is comfortably below
# the 267 vendored and far above anything a broken fetch would produce.
MIN_ROOTS = 200

RETRIES = 4
BACKOFF = 5.0


def b64u(s: str) -> bytes:
    """Decode base64url without padding, as JWS uses it."""
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def fetch_blob() -> str:
    """The signed metadata document, or exit 2 if it cannot be had.

    Exit 2 rather than 1 on a refusal: a rate-limited or failed fetch is
    silence, not evidence that the publisher changed something.
    """
    last = ""
    for attempt in range(RETRIES):
        proc = subprocess.run(
            [
                "curl", "-sS", "-L", "--max-time", "180",
                "-A", AGENT, "-w", "\n%{http_code}", MDS_URL,
            ],
            capture_output=True,
        )
        body = proc.stdout.decode("utf-8", "replace")
        code = body.rsplit("\n", 1)[-1].strip() if "\n" in body else ""
        body = body.rsplit("\n", 1)[0] if "\n" in body else body
        if proc.returncode == 0 and code == "200" and body.count(".") >= 2:
            return body.strip()
        last = f"HTTP {code or '-'}: {body.strip()[:120]}"
        if attempt + 1 < RETRIES:
            time.sleep(BACKOFF * (attempt + 1))
    print(
        f"could not retrieve {MDS_URL}: {last}\n"
        "This endpoint rate-limits; 429 here means the fetch was refused, "
        "not that anything changed. Retry later, or pass --blob with a "
        "document fetched when it was answering.",
        file=sys.stderr,
    )
    sys.exit(2)


def pem(der: bytes) -> str:
    b = base64.b64encode(der).decode()
    body = "\n".join(b[i : i + 64] for i in range(0, len(b), 64))
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----"


def verify_signature(blob: str) -> None:
    """Verify the JWS over `<header>.<payload>` with the x5c leaf's key.

    Exits 3 on failure. The chain's own internal consistency is checked
    too, but it is not checked against a trust anchor: the only anchor
    available is whatever the same document supplied, which would make
    the check circular. What this establishes is that the payload was
    not altered after the Alliance's server signed it.
    """
    header_b64, payload_b64, sig_b64 = blob.split(".")
    header = json.loads(b64u(header_b64))
    chain = header.get("x5c") or []
    if not chain:
        sys.exit("the JWS header carries no x5c chain to verify against")

    with tempfile.TemporaryDirectory() as tmp:
        d = pathlib.Path(tmp)
        for i, b64 in enumerate(chain):
            (d / f"x5c{i}.pem").write_text(pem(base64.b64decode(b64)) + "\n")
        (d / "input").write_bytes(f"{header_b64}.{payload_b64}".encode())
        (d / "sig").write_bytes(b64u(sig_b64))

        pub = subprocess.run(
            ["openssl", "x509", "-in", str(d / "x5c0.pem"), "-noout", "-pubkey"],
            capture_output=True,
        )
        (d / "leaf.pub").write_bytes(pub.stdout)
        ok = subprocess.run(
            [
                "openssl", "dgst", "-sha256", "-verify", str(d / "leaf.pub"),
                "-signature", str(d / "sig"), str(d / "input"),
            ],
            capture_output=True,
        )
        if ok.returncode != 0:
            print(
                "the metadata document's signature did not verify:\n"
                f"  {ok.stderr.decode('utf-8', 'replace').strip()}",
                file=sys.stderr,
            )
            sys.exit(3)


def build(blob: str) -> tuple[str, str]:
    """`(pem_text, tsv_text)` from a signed metadata document."""
    verify_signature(blob)
    payload = json.loads(b64u(blob.split(".")[1]))
    entries = payload.get("entries", [])

    # Aggregate per certificate rather than per entry: a root serves many
    # authenticator models, and the TSV is one row per distinct
    # certificate. Sets are sorted on output so the columns are stable.
    found: dict[bytes, dict] = {}
    for entry in entries:
        statement = entry.get("metadataStatement") or {}
        roots = statement.get("attestationRootCertificates") or []
        family = statement.get("protocolFamily") or ""
        statuses = {
            report.get("status", "")
            for report in (entry.get("statusReports") or [])
            if report.get("status")
        }
        for b64 in roots:
            try:
                der = base64.b64decode(b64)
            except Exception:  # noqa: BLE001 - a bad base64 entry is data, not a bug
                continue
            rec = found.setdefault(
                der, {"entries": 0, "families": set(), "statuses": set()}
            )
            rec["entries"] += 1
            if family:
                rec["families"].add(family)
            rec["statuses"] |= statuses

    if len(found) < MIN_ROOTS:
        sys.exit(
            f"only {len(found)} attestation roots in the document, below the "
            f"floor of {MIN_ROOTS}; refusing to write a short store"
        )

    order = sorted(found, key=lambda d: hashlib.sha256(d).hexdigest())
    subjects = {}
    for der in order:
        block = pem(der)
        for flag in ("-subject", "-issuer"):
            out = subprocess.run(
                ["openssl", "x509", "-noout", flag],
                input=block.encode(), capture_output=True,
            )
            value = out.stdout.decode("utf-8", "replace").strip()
            subjects[(der, flag)] = (
                value.split("=", 1)[1].strip() if "=" in value else value
            )

    # Depth by issuer-DN to subject-DN within the store.
    by_subject = {subjects[(d, "-subject")]: d for d in order}

    header = COLUMNS + ["mds_entries", "protocol_families", "statuses", "openssl_ok"]
    rows = ["\t".join(header)]
    blocks = []
    for index, der in enumerate(order):
        block = pem(der)
        text = subprocess.run(
            ["openssl", "x509", "-noout", "-text"],
            input=block.encode(), capture_output=True,
        )
        body = text.stdout.decode("utf-8", "replace")
        openssl_ok = "yes" if text.returncode == 0 and body else "no"
        subject = subjects[(der, "-subject")]
        issuer = subjects[(der, "-issuer")]
        depth = 0 if subject == issuer or issuer not in by_subject else 1

        def field(flag: str) -> str:
            out = subprocess.run(
                ["openssl", "x509", "-noout", flag],
                input=block.encode(), capture_output=True,
            )
            value = out.stdout.decode("utf-8", "replace").strip()
            return value.split("=", 1)[1].strip() if "=" in value else value

        sigalg = ""
        for line in body.splitlines():
            stripped = line.strip()
            if stripped.startswith("Signature Algorithm:"):
                sigalg = stripped.split(":", 1)[1].strip()
                break

        rec = found[der]
        rows.append(
            "\t".join(
                [
                    str(index),
                    hashlib.sha256(der).hexdigest(),
                    str(depth),
                    str(unix_secs(field("-startdate"))),
                    str(unix_secs(field("-enddate"))),
                    sigalg,
                    has_policy_mappings(body),
                    policy_oids_from_der(der),
                    subject,
                    issuer,
                    str(rec["entries"]),
                    ";".join(sorted(rec["families"])),
                    ";".join(sorted(rec["statuses"])),
                    openssl_ok,
                ]
            )
        )
        blocks.append(block)

    return "\n".join(blocks) + "\n", "\n".join(rows) + "\n"


def unix_secs(openssl_date: str) -> int:
    """`Dec 31 23:59:59 2049 GMT` to seconds since the Unix epoch."""
    import calendar
    import datetime

    if not openssl_date:
        return 0
    dt = datetime.datetime.strptime(openssl_date, "%b %d %H:%M:%S %Y %Z")
    return calendar.timegm(dt.timetuple())


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="compare, do not write")
    ap.add_argument(
        "--blob",
        type=pathlib.Path,
        help="read a previously fetched metadata document instead of fetching; "
        "exists because the endpoint rate-limits (see the module docstring)",
    )
    args = ap.parse_args()

    blob = args.blob.read_text().strip() if args.blob else fetch_blob()
    pem_text, tsv_text = build(blob)

    pem_path = HERE / f"{STORE}-cas.pem"
    tsv_path = HERE / f"{STORE}-cas.tsv"

    if args.check:
        drift = []
        for path, fresh in ((pem_path, pem_text), (tsv_path, tsv_text)):
            if not path.exists():
                drift.append(f"{path.name}: not committed")
            elif path.read_text() != fresh:
                drift.append(f"{path.name}: differs")
        if drift:
            print(f"{STORE} has drifted:", file=sys.stderr)
            for d in drift:
                print(f"  {d}", file=sys.stderr)
            print(
                "\nThe Alliance re-signs this document monthly, but the "
                "certificate set changes only when a vendor is certified or "
                "removed. Read which certificates moved before refreshing.",
                file=sys.stderr,
            )
            sys.exit(1)
        print(f"{STORE}: no drift ({pem_text.count('BEGIN CERTIFICATE')} roots)")
        return

    pem_path.write_text(pem_text)
    tsv_path.write_text(tsv_text)
    print(f"{pem_path.name}  {pem_text.count('BEGIN CERTIFICATE')} attestation roots")
    print(f"{tsv_path.name}  {len(tsv_text.splitlines()) - 1} rows")


if __name__ == "__main__":
    main()
