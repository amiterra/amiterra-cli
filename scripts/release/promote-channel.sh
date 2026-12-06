#!/usr/bin/env bash
# Promote a verified version to the stable channel pointer.
# Dual-control: run only from the GHA `promote` environment (manual approve).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION=""
OUT_DIR=""
KEY_DIR="${KEY_DIR:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --out) OUT_DIR="$2"; shift 2 ;;
    --key-dir) KEY_DIR="$2"; shift 2 ;;
    *) echo "unknown arg $1" >&2; exit 1 ;;
  esac
done

[ -n "${VERSION}" ] || { echo "--version required" >&2; exit 1; }
[ -n "${OUT_DIR}" ] || { echo "--out (channels dir) required" >&2; exit 1; }
mkdir -p "${OUT_DIR}"

AMI="${ROOT}/target/release/amiterra-release"
[ -x "${AMI}" ] || AMI="${ROOT}/target/debug/amiterra-release"

# Threshold secrets win over a bare --key-dir that holds no key files.
if [ -n "${KEY1_ED25519_SEC:-}" ]; then
  KEY_DIRS=""
fi
if [ -z "${KEY_DIRS:-}" ] && [ -n "${KEY_DIR:-}" ] && [ -f "${KEY_DIR}/ed25519.sec" ]; then
  KEY_DIRS="${KEY_DIR}"
fi
if [ -z "${KEY_DIRS:-}" ]; then
  if [ -n "${KEY1_ED25519_SEC:-}" ]; then
    KEY_DIR="$(mktemp -d)"
    trap 'rm -rf "${KEY_DIR}"' EXIT
    for i in 1 2 3; do
      ev1="KEY${i}_ED25519_SEC"; ev2="KEY${i}_ML_DSA_SEC"
      d="${KEY_DIR}/key${i}"; mkdir -p "${d}"
      eval "s1=\${$ev1:-}"; eval "s2=\${$ev2:-}"
      [ -n "${s1}" ] && printf '%s' "${s1}" > "${d}/ed25519.sec"
      [ -n "${s2}" ] && printf '%s' "${s2}" > "${d}/ml-dsa-65.sec"
    done
    if [ -n "${KEYSET_JSON:-}" ]; then
      printf '%s' "${KEYSET_JSON}" > "${KEY_DIR}/vendor_keys.json"
    else
      cp "${ROOT}/amiterra-cli/assets/release/vendor_keys.json" "${KEY_DIR}/vendor_keys.json" 2>/dev/null \
        || cp "${ROOT}/assets/release/vendor_keys.json" "${KEY_DIR}/vendor_keys.json"
    fi
    KEY_DIRS="${KEY_DIR}/key1 ${KEY_DIR}/key2 ${KEY_DIR}/key3"
  elif [ -n "${RELEASE_ED25519_SEC:-}" ]; then
    KEY_DIR="$(mktemp -d)"
    trap 'rm -rf "${KEY_DIR}"' EXIT
    printf '%s' "${RELEASE_ED25519_SEC}" > "${KEY_DIR}/ed25519.sec"
    [ -n "${RELEASE_ML_DSA_SEC:-}" ] && printf '%s' "${RELEASE_ML_DSA_SEC}" > "${KEY_DIR}/ml-dsa-65.sec"
    cp "${ROOT}/amiterra-cli/assets/release/vendor_keys.json" "${KEY_DIR}/vendor_keys.json" 2>/dev/null \
      || cp "${ROOT}/assets/release/vendor_keys.json" "${KEY_DIR}/vendor_keys.json"
    KEY_DIRS="${KEY_DIR}"
  else
    echo "no signing material (KEY_DIRS / KEY1..3 / RELEASE_ED25519_SEC)" >&2
    exit 1
  fi
fi
SIGN_ARGS=()
for d in ${KEY_DIRS}; do SIGN_ARGS+=(--key-dir "$d"); done

MANIFEST="${ROOT}/out/release/${VERSION}/release-manifest.json"
[ -f "${MANIFEST}" ] || MANIFEST="${ROOT}/out/deliver/${VERSION}/release-manifest.json"
if [ ! -f "${MANIFEST}" ] && command -v curl >/dev/null 2>&1; then
  MANIFEST="${OUT_DIR}/../manifest-${VERSION}.json"
  curl -fsSL --max-time 60     "https://github.com/${GITHUB_REPO:-amiterra/amiterra-cli}/releases/download/${VERSION}/release-manifest.json"     -o "${MANIFEST}" || MANIFEST=""
fi
[ -f "${MANIFEST}" ] || MANIFEST=""
MANIFEST_DIGEST=""
if [ -f "${MANIFEST}" ]; then
  if command -v sha256sum >/dev/null 2>&1; then
    MANIFEST_DIGEST="$(sha256sum "${MANIFEST}" | awk '{print $1}')"
  else
    MANIFEST_DIGEST="$(shasum -a 256 "${MANIFEST}" | awk '{print $1}')"
  fi
fi

cat > "${OUT_DIR}/stable.json" <<EOF
{
  "schema": "amiterra.release.channel/v1",
  "channel": "stable",
  "version": "${VERSION}",
  "releasedAt": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "manifestPath": "dist/${VERSION}/release-manifest.json",
  "manifestDigestSha256": "${MANIFEST_DIGEST}"
}
EOF

"${AMI}" sign-file --dir "${OUT_DIR}/stable.json" "${SIGN_ARGS[@]}"
echo "==> Promoted ${VERSION} → ${OUT_DIR}/stable.json (+ stable.json.sig)"
