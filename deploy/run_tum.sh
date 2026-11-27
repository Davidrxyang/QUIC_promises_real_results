#!/usr/bin/env bash
# System test of the diagnostic framework on TUM (Zirngibl et al.) QScanner
# data, imported with scanner/scripts/tum_import.py (laptop) and copied here
# as <PREP>/ (small). Run it inside tmux, on each VM.
#
#   1. our pipeline on the sampled domains, with the TUM endpoints added
#      (-union): today's HTTP/2 baseline and advertisements (robots.txt
#      honored), and our ladder for the TUM addresses -> data/<name>/
#   2. today's rows for the TUM endpoints with the TUM outcome as history
#      (scripts/tum_today.py -> data/<name>/tum_today.jsonl): we diagnose
#      what fails today; the TUM record picks targets and adds history
#   3. contrast probes on the endpoints that fail today (diagnose_probe.py:
#      TCP+TLS, aioquic, closed port, version negotiation, no-SNI
#      handshake, traces) -> data/diag-<name>/
#
# Each step is skipped if it finished before; run the same command again
# after an interruption.
#
# usage: deploy/run_tum.sh <name> [VAR=value ...]
#   deploy/run_tum.sh tum2021            # us-east-1
#   deploy/run_tum.sh tum2021-eu         # eu-central-1
#
# Settings (defaults in brackets):
#   PREP          imported sample [data/tum2021-prep]
#   DIAG_EXTRA    extra diagnose_probe.py flags [--trace]
#   DIAG_WORKERS  addresses probed at a time [200]
#   anything else is passed to deploy/run_breadth.sh (WORKERS, TIMEOUT,
#   IPV6, RESOLVER, EXTRA, ...)
set -euo pipefail
cd "$(dirname "$0")/../scanner"

name=${1:?usage: deploy/run_tum.sh <name> [VAR=value ...]}
shift
pass=()
for kv in "$@"; do
  [[ $kv == *=* ]] || { echo "bad setting: $kv"; exit 1; }
  case ${kv%%=*} in
    PREP|DIAG_EXTRA|DIAG_WORKERS) declare "$kv" ;;
    *) declare "$kv"; pass+=("$kv") ;;
  esac
done
PREP=${PREP:-data/tum2021-prep}
DIAG_EXTRA=${DIAG_EXTRA---trace}
DIAG_WORKERS=${DIAG_WORKERS:-200}
CONTACT=${CONTACT:-$(cat ../deploy/.contact 2>/dev/null || true)}
[[ -n $CONTACT ]] || { echo "set CONTACT=... or run deploy/setup_vm.sh first"; exit 1; }
[[ -f $PREP/before.jsonl && -f $PREP/tum/endpoints.jsonl ]] || { echo "$PREP missing: run scripts/tum_import.py and copy it here"; exit 1; }

run=data/$name
mkdir -p "$run"
log=data/$name-tum.log
exec > >(tee -a "$log") 2>&1
echo "== tum test $name at $(date -u +%FT%TZ), commit $(git rev-parse --short HEAD), prep $PREP"

go build -o h3scan ./cmd/h3scan
if [[ ! -f $run/targets.jsonl ]]; then
  ./h3scan sample -run "$run" -advertising-from "$PREP/tum" -controls "${CONTROLS-lists/controls.txt}"
fi
NOTAR=1 ../deploy/run_breadth.sh "$name" UNION="$PREP/tum" CONTACT="$CONTACT" "${pass[@]}"

if [[ ! -x .venv/bin/python ]]; then
  python3 -m venv .venv && .venv/bin/pip install -q aioquic
fi
python3 -I scripts/tum_today.py "$PREP/before.jsonl" "$run/classified.jsonl" -o "$run/tum_today.jsonl"

label=$(grep -o '"label":"[^"]*"' "$run/vantage.jsonl" | tail -1 | cut -d'"' -f4 || true)
ver=$(grep -o 'ToolVersion = "[^"]*"' internal/vantage/vantage.go | cut -d'"' -f2)
ua="Mozilla/5.0 (compatible; http3-scan/$ver; HTTP/3 deployment research, University of Virginia; contact: $CONTACT)"
diag=data/diag-$name
mkdir -p "$diag"
if [[ -f $diag/.done ]]; then
  echo "== diag: done before, skipped"
else
  resume=()
  [[ -s $diag/diag.jsonl ]] && resume=(--resume)
  echo "== diag started $(date -u +%FT%TZ) ${resume[*]:-}"
  # shellcheck disable=SC2086
  .venv/bin/python -I scripts/diagnose_probe.py "$run/tum_today.jsonl" -o "$diag/diag.jsonl" \
    --user-agent "$ua" --vantage "${label:-$name}" \
    --workers "$DIAG_WORKERS" $DIAG_EXTRA "${resume[@]}"
  touch "$diag/.done"
fi

out=data/$name-tum-all.tar.gz
tar -czf "$out" -C data "$name" "diag-$name" "$(basename "$log")"
echo "== archive: $out ($(du -h "$out" | cut -f1)); copy it off the VM now"
