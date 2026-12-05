#!/usr/bin/env bash
# Deterministic release build for all targets (Design Doc 0036 / groundworks P1).
# Produces out/release/vX.Y.Z/ with amiterra-cli-<os>-<arch> artifacts.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# Parent tree provides path deps (../amispec-core); package root is ${ROOT}.
MONOREPO="$(cd "${ROOT}/.." && pwd)"
VERSION="${1:-}"
if [ -z "${VERSION}" ]; then
  echo "Usage: build-release.sh vX.Y.Z" >&2
  exit 1
fi
OUT="${ROOT}/out/release/${VERSION}"
mkdir -p "${OUT}"

echo "==> Building amiterra-cli ${VERSION}"
cd "${ROOT}"

# Host / current arch
HOST_OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
HOST_ARCH="$(uname -m)"
case "${HOST_ARCH}" in
  x86_64|amd64) HOST_ARCH=x86_64 ;;
  aarch64|arm64) HOST_ARCH=aarch64 ;;
esac
[ "${HOST_OS}" = "darwin" ] || true

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "${ROOT}" log -1 --format=%ct 2>/dev/null || echo 1760000000)}"
export CARGO_TERM_COLOR=always

build_native() {
  cargo build --release
  cp target/release/amiterra "${OUT}/amiterra-cli-${HOST_OS}-${HOST_ARCH}"
  strip "${OUT}/amiterra-cli-${HOST_OS}-${HOST_ARCH}" 2>/dev/null || true
  echo "  ✔ amiterra-cli-${HOST_OS}-${HOST_ARCH}"
}

build_linux() {
  local docker_arch="$1" dist_arch="$2"
  if ! command -v docker >/dev/null 2>&1; then
    echo "  ! docker not available — skipping linux-${dist_arch}" >&2
    return 0
  fi
  docker build --platform "linux/${docker_arch}" \
    -t "amiterra-cli-builder-${docker_arch}" \
    -f ci/app/Dockerfile . >/dev/null
  docker run --rm --platform "linux/${docker_arch}" \
    -v "${MONOREPO}:/workspace" \
    -v "${ROOT}/target:/workspace/amiterra-cli/target" \
    -w /workspace/amiterra-cli \
    "amiterra-cli-builder-${docker_arch}" \
    cargo build --release
  docker run --rm --platform "linux/${docker_arch}" \
    -v "${ROOT}/target:/src-target:ro" \
    -v "${OUT}:/out" \
    "amiterra-cli-builder-${docker_arch}" \
    bash -c "cp /src-target/release/amiterra /out/amiterra-cli-linux-${dist_arch} && strip /out/amiterra-cli-linux-${dist_arch}"
  echo "  ✔ amiterra-cli-linux-${dist_arch}"
}

build_native
if [ "${HOST_OS}" = "darwin" ]; then
  # Cross linux targets via docker when present
  build_linux amd64 x86_64 || true
  build_linux arm64 aarch64 || true
fi

# SBOM (best-effort, optional tool)
if command -v syft >/dev/null 2>&1; then
  syft dir:"${ROOT}" -o spdx-json="${OUT}/sbom.spdx.json" >/dev/null 2>&1 || true
fi

# Human-readable changelog for the release bundle (Task 0010 publication).
{
  echo "# amiterra-cli ${VERSION}"
  echo
  git -C "${ROOT}" log --oneline --no-merges -20 2>/dev/null || echo "(no git history)"
} > "${OUT}/changelog.md"

cat > "${OUT}/build-info.json" <<EOF
{
  "version": "${VERSION}",
  "sourceDateEpoch": ${SOURCE_DATE_EPOCH},
  "gitCommit": "$(git -C "${ROOT}" rev-parse HEAD 2>/dev/null || echo unknown)",
  "builtAt": "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
}
EOF

echo "==> Staged ${OUT}"
ls -la "${OUT}"
