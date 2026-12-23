#!/bin/bash
# raycontrol's sigtool (scripts/sigtool), which makes and checks ML-DSA-65 signatures (hybrid-sig-v1 §4), built from
# one commit of raycontrol's into the file named by the argument. Its place is a job with no key in it: release.yml's
# job sigtool, and build.yml's, whose keys are throwaway. Needs git and Go 1.27.5.
set -euo pipefail
out=$(realpath -m "$1")
# v0.37.5. A commit and not a tag: what is built is what was read
commit=0b735329fe890ba76e30198fad2930c1e7cf439e
src=$(mktemp -d)
trap 'chmod -R u+w "$src" && rm -rf "$src"' EXIT
git -C "$src" init -q
git -C "$src" fetch -q --depth 1 https://github.com/arngory/raycontrol.git "$commit"
git -C "$src" checkout -q --detach "$commit"
mkdir -p "$(dirname "$out")"
cd "$src"
GOTOOLCHAIN=${GOTOOLCHAIN:-local} GOFLAGS='' CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -o "$out" ./scripts/sigtool
echo "sigtool of raycontrol $commit: $(sha256sum "$out" | cut -d' ' -f1)"
