#!/usr/bin/env bash
#
# Binary size for a minimal verifier build of pkix-path and of
# rustls-webpki, with the floor subtracted.
#
# Five targets, each a program that validates one real chain and exits
# with the verdict, built from the same scaffolding:
#
#   baseline     no verifier at all
#   pkix-min     pkix-path with RSA and ECDSA P-256
#   pkix-full    pkix-path with every RustCrypto backend it ships,
#                which is what a plain dependency activates
#   webpki-min   rustls-webpki/ring over RSA PKCS#1 and ECDSA P-256
#   webpki-full  rustls-webpki/ring over ALL_VERIFICATION_ALGS
#
# Absolute size is mostly the Rust runtime, so the column that answers
# "what does the verifier cost" is the delta against the baseline. Both
# are printed; neither is useful without the other.
#
# `-p pkix-bench` matters: feature unification is per selected package, so
# building the whole workspace would hand pkix-path every backend some
# other member asked for and make the two pkix rows identical.
#
# Run from the repository root:
#
#     pkix-bench/scripts/measure-size.sh
#
set -euo pipefail

cd "$(dirname "$0")/../.."

PROFILES=("release" "size")

targets=(
  "baseline:size-baseline:size-baseline"
  "pkix-min:size-pkix-path:pkix-min"
  "pkix-full:size-pkix-path:pkix-full"
  "webpki-min:size-webpki:webpki-min"
  "webpki-full:size-webpki:webpki-full"
)

echo "rustc: $(rustc --version)"
echo "host:  $(rustc -vV | sed -n 's/^host: //p')"
echo

for profile in "${PROFILES[@]}"; do
  echo "## profile = $profile"
  echo
  printf '%-12s %12s %14s\n' "target" "bytes" "over baseline"
  printf '%-12s %12s %14s\n' "------------" "------------" "--------------"

  baseline=""
  for spec in "${targets[@]}"; do
    IFS=: read -r label bin feature <<<"$spec"

    cargo build -q -p pkix-bench --profile "$profile" \
      --bin "$bin" --no-default-features --features "$feature"

    # `release` lands in target/release; every other profile lands in
    # target/<profile>.
    out="target/$profile/$bin"
    bytes=$(stat -c %s "$out")

    # Keep each build's artefact: the next one overwrites the same path
    # when two labels share a bin name.
    cp "$out" "target/$profile/measured-$label"

    if [ -z "$baseline" ]; then
      baseline=$bytes
      printf '%-12s %12s %14s\n' "$label" "$bytes" "--"
    else
      printf '%-12s %12s %14s\n' "$label" "$bytes" "+$((bytes - baseline))"
    fi
  done
  echo
done
