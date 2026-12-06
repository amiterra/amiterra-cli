#!/usr/bin/env bash
# Sign a staged release dir and verify it (CI gate).
#
# Threshold signing (Task 0011):
#   KEY_DIRS="key1 key2 key3"   — keygen --n 3 --threshold 2 output dirs
#   or --key-dir <dir>          — one or more times / single legacy key dir
#   or RELEASE_ED25519_SEC      — one-key legacy fallback (+ optional RELEASE_ML_DSA_SEC)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DIR=""
VERSION=""
CHANNEL="stable"
PREV=""
KEY_DIR=""
KEY_DIRS="${KEY_DIRS:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --dir) DIR="$2"; shift 2 ;;
    --key-dir)
      KEY_DIR="$2"
      KEY_DIRS="${KEY_DIRS} $2"
      shift 2
      ;;
    --version) VERSION="$2"; shift 2 ;;
    --channel) CHANNEL="$2"; shift 2 ;;
    --prev) PREV="$2"; shift 2 ;;
    *) echo "unknown arg $1" >&2; exit 1 ;;
  esac
done

[ -n "${DIR}" ] || { echo "--dir required" >&2; exit 1; }
[ -n "${VERSION}" ] || { echo "--version required" >&2; exit 1; }

# Legacy one-key path: materialize from CI secret when no key dir given.
if [ -z "${KEY_DIRS// /}" ]; then
  if [ -z "${RELEASE_ED25519_SEC:-}" ]; then
    echo "Provide --key-dir / KEY_DIRS or RELEASE_ED25519_SEC (base64 seed)" >&2
    exit 1
  fi
  KEY_DIR="$(mktemp -d)"
  trap 'rm -rf "${KEY_DIR}"' EXIT
  printf '%s' "${RELEASE_ED25519_SEC}" > "${KEY_DIR}/ed25519.sec"
  if [ -n "${RELEASE_ML_DSA_SEC:-}" ]; then
    printf '%s' "${RELEASE_ML_DSA_SEC}" > "${KEY_DIR}/ml-dsa-65.sec"
  fi
  if [ -n "${RELEASE_VENDOR_KEYS_JSON:-}" ]; then
    printf '%s' "${RELEASE_VENDOR_KEYS_JSON}" > "${KEY_DIR}/vendor_keys.json"
  elif [ -f "${ROOT}/assets/release/vendor_keys.json" ]; then
    cp "${ROOT}/assets/release/vendor_keys.json" "${KEY_DIR}/vendor_keys.json"
  else
    echo "vendor_keys.json missing" >&2
    exit 1
  fi
  KEY_DIRS="${KEY_DIR}"
fi

SIGN_ARGS=()
for d in ${KEY_DIRS}; do
  SIGN_ARGS+=(--key-dir "$d")
done

# Resolve keyset (prefer ceremony keyset next to the first key dir).
KS="${ROOT}/assets/release/vendor_keys.json"
for d in ${KEY_DIRS}; do
  if [ -f "${d}/vendor_keys.json" ]; then
    KS="${d}/vendor_keys.json"
  elif [ -f "${d}/../vendor_keys.json" ]; then
    KS="${d}/../vendor_keys.json"
  fi
done

REL="${ROOT}/scripts/release/release.sh"
bash "${REL}" manifest --dir "${DIR}" --version "${VERSION}" --channel "${CHANNEL}" ${PREV:+--prev "${PREV}"}
bash "${REL}" sign --dir "${DIR}" "${SIGN_ARGS[@]}"
bash "${REL}" verify --dir "${DIR}" --keyset "${KS}"
echo "==> Signed and verified ${DIR}"
