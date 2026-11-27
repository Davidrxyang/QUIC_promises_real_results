#!/usr/bin/env bash
# Runs the L3 client check (the client check in the paper's validation) on the us-east VM,
# which still holds data/recheck-us and data/diag-us. Run it inside tmux;
# about 15-30 minutes plus the gap between rounds.
#
# usage: deploy/run_l3check.sh [VAR=value ...]
#
# Settings (defaults in brackets):
#   ROUNDS   rounds [2]
#   GAP      minutes between rounds [30]
#   OUT      output directory [data/l3check]
set -euo pipefail
cd "$(dirname "$0")/../scanner"
export PATH=$PATH:/usr/local/go/bin

for kv in "$@"; do
  [[ $kv == *=* ]] || { echo "bad setting: $kv"; exit 1; }
  declare "$kv"
done
ROUNDS=${ROUNDS:-2}
GAP=${GAP:-30}
OUT=${OUT:-data/l3check}
CONTACT=${CONTACT:-$(cat ../deploy/.contact 2>/dev/null || true)}
[[ -n $CONTACT ]] || { echo "set CONTACT=... or run deploy/setup_vm.sh first"; exit 1; }
[[ -f data/recheck-us/classified.jsonl && -f data/diag-us/diag.jsonl ]] || {
  echo "needs data/recheck-us and data/diag-us (from deploy/run_recheck.sh us ROLE=full)"; exit 1; }

go build -o h3variant ./cmd/h3variant
[[ -x .venv/bin/python ]] || { python3 -m venv .venv && .venv/bin/pip install -q aioquic; }
mkdir -p "$OUT"
exec > >(tee -a "$OUT/run.log") 2>&1
echo "== L3 check at $(date -u +%FT%TZ), commit $(git rev-parse --short HEAD)$(git diff --quiet || echo '+dirty')"

[[ -f $OUT/targets.jsonl ]] || python3 -I scripts/l3_check.py select data/recheck-us data/diag-us -o "$OUT"
if [[ -s $OUT/results.jsonl ]]; then
  echo "$OUT/results.jsonl exists; move it away to run again"; exit 1
fi
ver=$(grep -o 'ToolVersion = "[^"]*"' internal/vantage/vantage.go | cut -d'"' -f2)
ua="Mozilla/5.0 (compatible; http3-scan/$ver; HTTP/3 deployment research, University of Virginia; contact: $CONTACT)"
.venv/bin/python -I scripts/l3_check.py run "$OUT" --user-agent "$ua" --rounds "$ROUNDS" --gap "$GAP" --pcap
python3 -I scripts/l3_check.py summary "$OUT" | tee "$OUT/summary.md"

tar -czf data/l3check.tar.gz -C data "$(basename "$OUT")"
echo "== archive: data/l3check.tar.gz ($(du -h data/l3check.tar.gz | cut -f1)); copy it off the VM now"
