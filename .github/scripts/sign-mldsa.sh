#!/usr/bin/env bash
# The second signature of manifest.json, ML-DSA-65 beside minisign's
# (hybrid-sig-v1, docs/FORMAT.md §2):
#
#   sign-mldsa.sh sign DIR    makes DIR/manifest.json.<key ID>.mldsa65
#   sign-mldsa.sh verify DIR  that file is there, alone, under the pinned
#                             key's ID, and both signatures hold
#
# Environment:
#   SIGTOOL     build-sigtool.sh's program
#   LISTS_PUB   the minisign public key (default keys/lists.pub)
#   MLDSA_PUB   the ML-DSA-65 one paired with it (default keys/lists.mldsa65.pub)
#   MLDSA_SEED  (sign) the seed file sigtool keygen wrote, whole
set -euo pipefail
step="${1:-}" dir="${2:-}"
: "${SIGTOOL:?SIGTOOL is not set}"
LISTS_PUB="${LISTS_PUB:-keys/lists.pub}" MLDSA_PUB="${MLDSA_PUB:-keys/lists.mldsa65.pub}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

die() { echo "sign-mldsa: $*" >&2; exit 1; }

[ -f "$dir/manifest.json" ] || die "usage: sign-mldsa.sh sign|verify DIR, with DIR/manifest.json"
# No "no key, no signature": a reader that pins a key would take a version
# without the file for one of before it, and nobody would hear of it.
[ -f "$MLDSA_PUB" ] || die "$MLDSA_PUB is not there: nothing says which ML-DSA-65 key the readers pin"
minisig="$dir/manifest.json.$("$here/minisign-keyid.sh" "$LISTS_PUB").minisig"

check() { "$SIGTOOL" verify -minisign-pub "$LISTS_PUB" -pub "$MLDSA_PUB" -require -minisig "$minisig" -mldsa65 "$1" "$dir/manifest.json"; }

# the ID in the file's second line, which the signature covers
key_id() {
  local id
  id="$(sed -n '2s/^key: //p' "$1")"
  [[ "$id" =~ ^[0-9a-f]{16}$ ]] || die "$1 names no key ID"
  printf '%s' "$id"
}

case "$step" in
  sign)
    [ -n "${MLDSA_SEED:-}" ] || die "LISTS_MLDSA_SEED is not set in lists-release: nothing signed"
    umask 077
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    printf '%s\n' "$MLDSA_SEED" > "$tmp/seed"
    unset MLDSA_SEED
    "$SIGTOOL" sign -seed "$tmp/seed" -minisig "$minisig" -o "$tmp/sig" "$dir/manifest.json"
    # against the pinned key before it is one of the version's files
    check "$tmp/sig" || die "LISTS_MLDSA_SEED is not the seed of $MLDSA_PUB: nothing signed"
    id="$(key_id "$tmp/sig")"
    install -m 644 "$tmp/sig" "$dir/manifest.json.$id.mldsa65"
    ;;
  verify)
    shopt -s nullglob
    files=("$dir"/*.mldsa65)
    [ ${#files[@]} -eq 1 ] || die "${#files[@]} ML-DSA-65 signatures in $dir, not one"
    check "${files[0]}"
    id="$(key_id "${files[0]}")"
    [ "$(basename "${files[0]}")" = "manifest.json.$id.mldsa65" ] ||
      die "$(basename "${files[0]}") is of key $id: no reader would find it"
    ;;
  *) die "usage: sign-mldsa.sh sign|verify DIR" ;;
esac
