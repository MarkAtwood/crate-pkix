#!/usr/bin/env bash
# Fixtures for the trust anchor validity window check in `validate_path`.
#
# Three self-signed CAs share the subject DN `CN=PKIX anchor validity CA` and
# hold different keys. Two of them are the shape a CA presents to the world
# during a root key rollover, when the old and the new root sit side by side
# in a trust store. The third is an RFC 5280 §3.2 name collision: an
# unrelated CA that happens to have chosen the same name, which is what makes
# "pick the anchor by name" insufficient.
# RFC 5280 §6.1 never examines the anchor, so an expired root there is nobody's
# error to report; pkix-path reports it, and must still let the live root of
# the same name match. That is what these fixtures exercise.
#
# All three certificates carry FIXED validity dates via `openssl ca`, which is
# the only OpenSSL 3.0 entry point that can set them (`req -x509` and
# `x509 -req` have no -not_before). Regeneration must not move them: the tests
# pin clocks on both sides of each window, and a notBefore of "whenever this
# was last run" would break them in a later year.
#
#   root-old.der        2020-01-01 .. 2025-01-01  expired at the 2027 clock
#   root-new.der        2026-01-01 .. 2036-01-01  live at the 2027 clock
#   root-unrelated.der  2026-01-01 .. 2036-01-01  live, same DN, signed
#                                                 nothing in this directory
#   leaf.der            2026-01-01 .. 2036-01-01  issued by root-new
#
# Requires nothing but openssl 3.x and bash. DER only.
set -euo pipefail
cd "$(dirname "$0")"

WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
export WORK
mkdir -p "$WORK/newcerts"; : > "$WORK/index.txt"; echo 01 > "$WORK/serial"

# unique_subject = no is required here: the two roots share a subject DN, and
# the `openssl ca` database would otherwise refuse the second one.
cat > "$WORK/ca.cnf" <<'CNF'
[req]
distinguished_name = dn
prompt             = no
[dn]
CN = PKIX anchor validity CA

[ca]
default_ca = CA_default
[CA_default]
dir              = $ENV::WORK
database         = $ENV::WORK/index.txt
new_certs_dir    = $ENV::WORK/newcerts
serial           = $ENV::WORK/serial
certificate      = $ENV::WORK/ca.pem
private_key      = $ENV::WORK/ca.key
default_md       = sha256
policy           = policy_any
email_in_dn      = no
rand_serial      = no
unique_subject   = no
copy_extensions  = none
[policy_any]
commonName = supplied

# Both roots need these or `TrustAnchor::from_cert` refuses them for a
# structural reason (AnchorDefect::NotCa, KeyCertSignMissing) and the
# validity window never gets looked at.
[ca_ext]
basicConstraints = critical,CA:TRUE
keyUsage         = critical,keyCertSign

[leaf_ext]
basicConstraints = critical,CA:FALSE
keyUsage         = critical,digitalSignature
subjectAltName   = DNS:leaf.anchor-validity.example
CNF

# The retired root: same DN as the live one below, its own key, a window
# that has closed by the time the tests look at it.
openssl ecparam -name prime256v1 -genkey -noout -out "$WORK/old.key"
openssl req -new -key "$WORK/old.key" -config "$WORK/ca.cnf" -out "$WORK/old.csr"
openssl ca -batch -config "$WORK/ca.cnf" -selfsign -keyfile "$WORK/old.key" \
  -in "$WORK/old.csr" -extensions ca_ext \
  -startdate 20200101000000Z -enddate 20250101000000Z \
  -out "$WORK/old.pem" >/dev/null 2>&1
openssl x509 -in "$WORK/old.pem" -out root-old.der -outform DER

# The live root. A different key under the same DN is the whole point: an
# anchor cannot be selected by name alone.
openssl ecparam -name prime256v1 -genkey -noout -out "$WORK/new.key"
openssl req -new -key "$WORK/new.key" -config "$WORK/ca.cnf" -out "$WORK/new.csr"
openssl ca -batch -config "$WORK/ca.cnf" -selfsign -keyfile "$WORK/new.key" \
  -in "$WORK/new.csr" -extensions ca_ext \
  -startdate 20260101000000Z -enddate 20360101000000Z \
  -out "$WORK/new.pem" >/dev/null 2>&1
openssl x509 -in "$WORK/new.pem" -out root-new.der -outform DER

# The name collision. Same DN again, a third key, and a window that is open
# at the test clock -- so `validate_path` reaches it, tries the leaf's
# signature against its key, and fails. That failure is more specific than
# `NoTrustedPath`, which is what makes an expired root sitting beside it go
# unreported: see
# `an_expired_anchor_is_not_reported_when_another_anchor_fails_more_specifically`.
openssl ecparam -name prime256v1 -genkey -noout -out "$WORK/unrelated.key"
openssl req -new -key "$WORK/unrelated.key" -config "$WORK/ca.cnf" \
  -out "$WORK/unrelated.csr"
openssl ca -batch -config "$WORK/ca.cnf" -selfsign -keyfile "$WORK/unrelated.key" \
  -in "$WORK/unrelated.csr" -extensions ca_ext \
  -startdate 20260101000000Z -enddate 20360101000000Z \
  -out "$WORK/unrelated.pem" >/dev/null 2>&1
openssl x509 -in "$WORK/unrelated.pem" -out root-unrelated.der -outform DER

# The leaf, issued by the live root: `openssl ca` reads the issuer from the
# `certificate`/`private_key` pair in CA_default, so put root-new there.
cp "$WORK/new.pem" "$WORK/ca.pem"
cp "$WORK/new.key" "$WORK/ca.key"

cat > "$WORK/leaf.cnf" <<'CNF'
[req]
distinguished_name = dn
prompt             = no
[dn]
CN = leaf.anchor-validity.example
CNF
openssl ecparam -name prime256v1 -genkey -noout -out "$WORK/leaf.key"
openssl req -new -key "$WORK/leaf.key" -config "$WORK/leaf.cnf" -out "$WORK/leaf.csr"
openssl ca -batch -config "$WORK/ca.cnf" -in "$WORK/leaf.csr" \
  -extensions leaf_ext \
  -startdate 20260101000000Z -enddate 20360101000000Z \
  -out "$WORK/leaf.pem" >/dev/null 2>&1
openssl x509 -in "$WORK/leaf.pem" -out leaf.der -outform DER

for f in root-old.der root-new.der root-unrelated.der leaf.der; do
  echo "== $f"
  openssl x509 -in "$f" -inform DER -noout -subject -issuer -dates | sed 's/^/  /'
  echo -n "  pubkey sha256: "
  openssl x509 -in "$f" -inform DER -noout -pubkey \
    | openssl pkey -pubin -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1
  openssl x509 -in "$f" -inform DER -noout -text \
    | grep -A1 -E 'Basic Constraints|Key Usage|Subject Alternative Name' | sed 's/^/  /'
done
