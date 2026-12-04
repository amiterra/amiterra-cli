#!/usr/bin/env bash
# Verify a release directory against the embedded (or provided) vendor keyset.
# Exit non-zero on any verification failure — fail-closed.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DIR=""
KEYSET="${ROOT}/assets/release/vendor_keys.json"

while [ $# -gt 0 ]; do
  case "$1" in
    --dir) DIR="$2"; shift 2 ;;
    --keyset) KEYSET="$2"; shift 2 ;;
    *) echo "unknown arg $1" >&2; exit 1 ;;
  esac
done

[ -n "${DIR}" ] || { echo "--dir required" >&2; exit 1; }
exec bash "${ROOT}/scripts/release/release.sh" verify --dir "${DIR}" --keyset "${KEYSET}"
