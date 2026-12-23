#!/usr/bin/env bash
# sign-mldsa.sh with throwaway keys over the vectors' signed manifest
# (build.yml): what it makes holds, and what it must refuse is refused.
# SIGTOOL: build-sigtool.sh's program. Run from the root of a checkout.
set -euo pipefail
: "${SIGTOOL:?SIGTOOL is not set}"
v=testdata/vectors/basic
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/dist"
cp "$v"/expected/manifest.json* "$tmp/dist/"
for name in a b; do "$SIGTOOL" keygen -seed "$tmp/$name.seed" -pub "$tmp/$name.pub" > /dev/null; done

run() { # step, seed, public key
  MLDSA_SEED="$(cat "$2")" LISTS_PUB="$v/keys/TEST-ONLY-lists.pub" MLDSA_PUB="$3" .github/scripts/sign-mldsa.sh "$1" "$tmp/dist"
}
refused() { # what it says, then run's arguments
  local want="$1" out
  shift
  if out="$(run "$@" 2>&1)"; then echo "not refused: $want"; exit 1; fi
  grep -Fq -- "$want" <<< "$out" || { printf '%s\n' "$out"; echo "refused, but not with: $want"; exit 1; }
}

a="$tmp/a.seed" b="$tmp/b.seed"
refused "0 ML-DSA-65 signatures" verify "$a" "$tmp/a.pub"
refused "is not the seed of" sign "$b" "$tmp/a.pub"
refused "is not set" sign /dev/null "$tmp/a.pub"
refused "is not there" sign "$a" "$tmp/none.pub"
refused "0 ML-DSA-65 signatures" verify "$a" "$tmp/a.pub"

run sign "$a" "$tmp/a.pub"
run verify "$a" "$tmp/a.pub"
sig="$tmp/dist/manifest.json.$(base64 -d < "$tmp/a.pub" | sha256sum | cut -c1-16).mldsa65"
[ -f "$sig" ] || { echo "$sig is not the file's name"; exit 1; }
refused "is not pinned" verify "$a" "$tmp/b.pub"
mv "$sig" "$tmp/dist/manifest.json.0123456789abcdef.mldsa65"
refused "no reader would find it" verify "$a" "$tmp/a.pub"
mv "$tmp/dist/manifest.json.0123456789abcdef.mldsa65" "$sig"
printf ' ' >> "$tmp/dist/manifest.json"
if run verify "$a" "$tmp/a.pub" > /dev/null 2>&1; then echo "a changed manifest was taken"; exit 1; fi
echo "sign-mldsa: ok"
