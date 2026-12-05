#!/usr/bin/env bash
# A0.1 timing report for Task 0009: measures ami update stage latencies.
# Usage: a01-update-timings.sh <signed-release-dir> [iterations]
set -euo pipefail

DIR="${1:?usage: a01-update-timings.sh <signed-release-dir> [iterations]}"
N="${2:-1}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
AMI="${AMI:-$ROOT/target/release/amiterra}"
OUT="${OUT:-./a01-update-timings.json}"

now_ms() { date +%s%3N 2>/dev/null || python3 -c 'import time;print(int(time.time()*1000))'; }

echo "Measuring ami update --from $DIR ($N run(s)) -> $OUT"
python3 - "$AMI" "$DIR" "$N" "$OUT" <<'PY'
import json, os, subprocess, sys, time, tempfile, shutil
ami, directory, n, out = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
runs = []
for i in range(n):
    home = tempfile.mkdtemp(prefix="a01-home-")
    inst = tempfile.mkdtemp(prefix="a01-install-")
    env = os.environ.copy()
    env["HOME"] = home
    env["AMITERRA_INSTALL_DIR"] = inst
    t0 = time.time()
    p = subprocess.run([ami, "update", "--from", directory, "--yes"],
                       env=env, capture_output=True, text=True)
    total = int((time.time() - t0) * 1000)
    # Parse event log lines for coarse stages when present
    events = [ln.strip() for ln in (p.stdout + p.stderr).splitlines() if "·" in ln or "Updated" in ln]
    runs.append({
        "run": i + 1,
        "exit": p.returncode,
        "total_ms": total,
        "events": events,
        "note": "total includes verify+install+health; A0.1 target <= 60000",
    })
    shutil.rmtree(home, ignore_errors=True)
    shutil.rmtree(inst, ignore_errors=True)
report = {"scenario": "A0.1 ami update", "ok": all(r["exit"] == 0 for r in runs), "runs": runs}
open(out, "w").write(json.dumps(report, indent=2) + "\n")
print(json.dumps(report, indent=2))
if not report["ok"]:
    sys.exit(1)
PY
