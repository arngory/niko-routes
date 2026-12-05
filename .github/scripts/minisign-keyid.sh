#!/usr/bin/env bash
# Prints the key ID of a minisign public key file as minisign prints it: the
# 8-byte key number after "Ed", read little-endian, in upper-case hex. It names
# manifest.json.<key ID>.minisig (docs/FORMAT.md §2).
set -euo pipefail
sed -n 2p "$1" | base64 -d | head -c 10 | tail -c 8 | od -An -tx1 | tr -d ' \n' | fold -w2 | tac | tr -d '\n' | tr a-f A-F
echo
