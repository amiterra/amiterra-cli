#!/usr/bin/env bash
# Verify reproducible builds (TD 0012 п.2): build the same source twice with
# path remapping + fixed SOURCE_DATE_EPOCH and compare the digests.
#
# Usage: scripts/verify-rebuild.sh [binary-target]
set -euo pipefail

TARGET="${1:-amiterra-release}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1700000000}"
# Neutralise absolute build paths so the two trees hash identically.
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=${ROOT}=/build --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"

workdir="$(mktemp -d)"
trap 'rm -rf "${workdir}"' EXIT

digest_of() {
  shasum -a 256 "$1" | awk '{print $1}'
}

echo "==> build 1 (${TARGET})"
mkdir -p "${workdir}/a"
cargo build --release --target-dir "${workdir}/a" --bin "${TARGET}" >/dev/null
echo "==> build 2 (${TARGET})"
mkdir -p "${workdir}/b"
cargo build --release --target-dir "${workdir}/b" --bin "${TARGET}" >/dev/null

bin_a="$(find "${workdir}/a" -type f -name "${TARGET}" | head -1)"
bin_b="$(find "${workdir}/b" -type f -name "${TARGET}" | head -1)"
d1="$(digest_of "${bin_a}")"
d2="$(digest_of "${bin_b}")"

echo "digest build 1: ${d1}"
echo "digest build 2: ${d2}"
if [ "${d1}" = "${d2}" ]; then
  echo "REPRODUCIBLE: digests match"
  exit 0
fi
echo "NOT REPRODUCIBLE: digests differ" >&2
exit 1
