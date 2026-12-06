#!/usr/bin/env bash
# Live V6 verification for RuntimeRelease (Task 0011 / Design 0015).
# Run on the host as root. Consumer-only: uses installed `ami` + local config.
#
# Usage:
#   sudo scripts/release/verify-runtime-release.sh [target-version]
#
# Checks:
#   H4 autoUpgrade=false  -> notify only, binary unchanged
#   H6 pinnedDigestSha256 mismatch -> blocked
#   H5 autoUpgrade=true   -> update runs (optional; skipped if --no-upgrade)

set -euo pipefail

BIN="${BIN:-/usr/local/bin/amiterra}"
CFG_SYSTEM="/etc/amiterra/runtime-release.yaml"
CFG_USER="${HOME}/.amiterra/runtime-release.yaml"
CFG="${CFG:-$CFG_SYSTEM}"
TARGET="${1:-v9.9.9}"
NO_UPGRADE="${NO_UPGRADE:-0}"

if [ ! -x "$BIN" ]; then
  echo "amiterra binary not found: $BIN" >&2
  exit 1
fi

echo "=== V6 baseline ==="
"$BIN" --version

write_cfg() {
  local auto="$1" target="$2" pin="${3:-}"
  mkdir -p "$(dirname "$CFG")"
  cat > "$CFG" <<EOF
apiVersion: core.amiterra.io/v1alpha1
kind: RuntimeRelease
metadata:
  name: amiterra-host-daemon
spec:
  targetVersion: "${target}"
  channel: "stable"
  autoUpgrade: ${auto}
  pinnedDigestSha256: "${pin}"
EOF
  chmod 644 "$CFG"
}

echo "=== H4: autoUpgrade=false -> notify only ==="
write_cfg false "$TARGET"
echo "wrote $CFG (autoUpgrade=false target=$TARGET)"
if pgrep -x amiterra >/dev/null 2>&1 || systemctl is-active amiterra.service >/dev/null 2>&1; then
  echo "daemon present; poller interval is 300s — check journalctl -u amiterra | grep RuntimeRelease"
  journalctl -u amiterra.service --since -6min --no-pager 2>/dev/null | grep -i runtime || true
else
  echo "daemon not running; config parse checked by unit tests only"
fi
VER_BEFORE="$("$BIN" --version)"
echo "version after H4 window: $VER_BEFORE (must be unchanged)"

echo "=== H6: pinnedDigestSha256 mismatch blocks ==="
write_cfg true "$TARGET" "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
echo "wrote $CFG (autoUpgrade=true, bad pin)"
journalctl -u amiterra.service --since -1min --no-pager 2>/dev/null | grep -i runtime || true
echo "expected: poller logs Blocked / pin mismatch; no install"

if [ "$NO_UPGRADE" != "1" ]; then
  echo "=== H5: autoUpgrade=true with matching pin is optional ==="
  echo "set autoUpgrade=true without pin and wait for poller (300s) or run ami update manually"
else
  echo "=== H5 skipped (NO_UPGRADE=1) ==="
fi

echo "=== cleanup default config (autoUpgrade false, no pin) ==="
write_cfg false ""
echo "V6 script done"
