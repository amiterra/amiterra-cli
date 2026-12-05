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

if [ -z "${KEY_DIR}" ]; then
  KEY_DIR="$(mktemp -d)"
  trap 'rm -rf "${KEY_DIR}"' EXIT
  printf '%s' "${RELEASE_ED25519_SEC:?RELEASE_ED25519_SEC required}" > "${KEY_DIR}/ed25519.sec"
  cp "${ROOT}/assets/release/vendor_keys.json" "${KEY_DIR}/vendor_keys.json"
fi

MANIFEST="${ROOT}/out/release/${VERSION}/release-manifest.json"
[ -f "${MANIFEST}" ] || MANIFEST="${ROOT}/out/deliver/${VERSION}/release-manifest.json"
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

"${AMI}" sign-file --dir "${OUT_DIR}/stable.json" --key-dir "${KEY_DIR}"
echo "==> Promoted ${VERSION} → ${OUT_DIR}/stable.json (+ stable.json.sig)"
