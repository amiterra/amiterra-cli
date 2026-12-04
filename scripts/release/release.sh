#!/usr/bin/env bash
# Release signing / verification / manifest (Design Doc 0036).
# Wraps `amiterra-release` (CI/maintainer tool — not the customer binary).
# Same crypto core as `ami update` verification (shared library `amiterra::release`).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
AMI_BIN="${AMI_BIN:-}"
if [ -z "${AMI_BIN}" ]; then
  if [ -x "${ROOT}/target/release/amiterra-release" ]; then
    AMI_BIN="${ROOT}/target/release/amiterra-release"
  else
    AMI_BIN="${ROOT}/target/debug/amiterra-release"
  fi
fi

usage() {
  cat <<'EOF'
Usage: release.sh <command> [options]

Commands:
  keygen --out <dir> [--keyset-id <id>]
  manifest --dir <out/release/ver> --version vX.Y.Z [--channel stable] [--prev vX]
  sign --dir <dir> --key-dir <keygen-out>
  verify --dir <dir> [--keyset <vendor_keys.json>]

Environment:
  AMI_BIN   path to amiterra binary (default: target/release or target/debug)
EOF
}

if [ $# -eq 0 ]; then
  usage
  exit 1
fi

cmd="$1"
shift
exec "${AMI_BIN}" "${cmd}" "$@"
