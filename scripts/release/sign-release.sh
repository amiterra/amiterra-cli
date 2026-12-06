#!/usr/bin/env bash
# Sign a staged release dir and verify it (CI gate).
# Secrets: RELEASE_ED25519_SEC (base64 of 32-byte seed) OR --key-dir <keygen-out>
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DIR=""
KEY_DIR=""
VERSION=""
CHANNEL="stable"
PREV=""

while [ $# -gt 0 ]; do
  case "$1" in
    --dir) DIR="$2"; shift 2 ;;
    --key-dir) KEY_DIR="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --channel) CHANNEL="$2"; shift 2 ;;
    --prev) PREV="$2"; shift 2 ;;
    *) echo "unknown arg $1" >&2; exit 1 ;;
  esac
done

[ -n "${DIR}" ] || { echo "--dir required" >&2; exit 1; }
[ -n "${VERSION}" ] || { echo "--version required" >&2; exit 1; }

# Materialize key dir from CI secret if needed
if [ -z "${KEY_DIR}" ]; then
  if [ -z "${RELEASE_ED25519_SEC:-}" ]; then
    echo "Provide --key-dir or RELEASE_ED25519_SEC (base64 seed)" >&2
    exit 1
  fi
  KEY_DIR="$(mktemp -d)"
  trap 'rm -rf "${KEY_DIR}"' EXIT
  printf '%s' "${RELEASE_ED25519_SEC}" > "${KEY_DIR}/ed25519.sec"
  # vendor_keys.json must travel with the key material in CI (public part)
  if [ -n "${RELEASE_VENDOR_KEYS_JSON:-}" ]; then
    printf '%s' "${RELEASE_VENDOR_KEYS_JSON}" > "${KEY_DIR}/vendor_keys.json"
  elif [ -f "${ROOT}/assets/release/vendor_keys.json" ]; then
    cp "${ROOT}/assets/release/vendor_keys.json" "${KEY_DIR}/vendor_keys.json"
  else
    echo "vendor_keys.json missing" >&2
    exit 1
  fi
fi

REL="${ROOT}/scripts/release/release.sh"
bash "${REL}" manifest --dir "${DIR}" --version "${VERSION}" --channel "${CHANNEL}" ${PREV:+--prev "${PREV}"}
bash "${REL}" sign --dir "${DIR}" ${SIGN_ARGS}
KS="${ROOT}/amiterra-cli/assets/release/vendor_keys.json"
for d in ${KEY_DIRS}; do
  [ -f "${d}/vendor_keys.json" ] && KS="${d}/vendor_keys.json"
  [ -f "${d}/../vendor_keys.json" ] && KS="${d}/../vendor_keys.json"
done
bash "${REL}" verify --dir "${DIR}" --keyset "${KS}"
echo "==> Signed and verified ${DIR}"
