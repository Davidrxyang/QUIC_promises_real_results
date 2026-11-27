#!/usr/bin/env bash
# Runs the recheck and diagnosis run on one VM. Run it inside
# tmux. Needs data/recheck-prep from scripts/recheck_prep.py (made on the
# laptop, copied here as a tarball).
#
#   recheck   every endpoint of breadth1's failing domains, probed again with
#             h3scan (same addresses, TIMEOUT 15s instead of 5s)
#   repeat    (ROLE=full) the possibly intermittent failing endpoints, probed
#             REPEATS more times with breadth1's settings
#   diag      (ROLE=full) TCP+TLS, aioquic and closed-port probes for every
#             failing endpoint (scripts/diagnose_probe.py)
#
# Each step is skipped if it finished before, so the same command can be run
# again after an interruption.
#
# usage: deploy/run_recheck.sh <tag> [VAR=value ...]
#
#   deploy/run_recheck.sh us ROLE=full     # http3-scan (us-east-1)
#   deploy/run_recheck.sh eu               # http3-scan-eu (eu-central-1)
#
# Settings (defaults in brackets):
#   ROLE       recheck | full [recheck]
#   TIMEOUT    h3scan timeout for the recheck [15s]
#   WORKERS    h3scan concurrent domains [200]
#   REPEATS    repeat passes [5]
#   DIAG_WORKERS  addresses probed at a time by diagnose_probe.py [200]
#   PREP       prepared input [data/recheck-prep]
#   DIAG_INPUT before | recheck [before]: rows the contrast probes start
#              from: the breadth scan's rows (before.jsonl), or this
#              recheck's results, so only endpoints that still fail today
#              are probed (use recheck when the breadth scan is not fresh)
#   EXTRA, DIAG_EXTRA  extra flags for h3scan / diagnose_probe.py, as
#              environment variables (testing: -test-ca / --ca)
set -euo pipefail
cd "$(dirname "$0")/../scanner"

tag=${1:?usage: deploy/run_recheck.sh <tag> [VAR=value ...]}
shift
for kv in "$@"; do
  [[ $kv == *=* ]] || { echo "bad setting: $kv"; exit 1; }
  declare "$kv"
done
ROLE=${ROLE:-recheck}
TIMEOUT=${TIMEOUT:-15s}
WORKERS=${WORKERS:-200}
REPEATS=${REPEATS:-5}
DIAG_WORKERS=${DIAG_WORKERS:-200}
PREP=${PREP:-data/recheck-prep}
DIAG_INPUT=${DIAG_INPUT:-before}
case $DIAG_INPUT in
  before) diag_in=data/recheck-$tag/before.jsonl ;;
  recheck) diag_in=data/recheck-$tag/classified.jsonl ;;
  *) echo "DIAG_INPUT must be before or recheck"; exit 1 ;;
esac
CONTACT=${CONTACT:-$(cat ../deploy/.contact 2>/dev/null || true)}
[[ -n $CONTACT ]] || { echo "set CONTACT=... or run deploy/setup_vm.sh first"; exit 1; }
[[ -f $PREP/recheck/endpoints.jsonl ]] || { echo "$PREP missing: copy recheck-prep.tar.gz here and untar it in data/"; exit 1; }

log=data/recheck-$tag.log
exec > >(tee -a "$log") 2>&1
echo "== recheck $tag ($ROLE) at $(date -u +%FT%TZ), commit $(git rev-parse --short HEAD)"

# A fresh copy of a prepared run directory, unless it exists (resume).
prepare() {
  [[ -d data/$2 ]] || { cp -r "$PREP/$1" "data/$2"; echo "   data/$2 from $PREP/$1"; }
}

prepare recheck "recheck-$tag"
../deploy/run_breadth.sh "recheck-$tag" STAGES="probe classify" TIMEOUT="$TIMEOUT" WORKERS="$WORKERS" CONTACT="$CONTACT"

if [[ $ROLE == full ]]; then
  [[ -s $PREP/repeat/endpoints.jsonl ]] || REPEATS=0
  for i in $(seq 1 "$REPEATS"); do
    prepare repeat "repeat-$tag-$i"
    ../deploy/run_breadth.sh "repeat-$tag-$i" STAGES="probe classify" TIMEOUT=5s WORKERS="$WORKERS" CONTACT="$CONTACT"
  done

  if [[ ! -x .venv/bin/python ]]; then
    python3 -m venv .venv && .venv/bin/pip install -q aioquic
  fi
  region=$(grep -o '"label":"[^"]*"' "data/recheck-$tag/vantage.jsonl" | tail -1 | cut -d'"' -f4 || true)
  ver=$(grep -o 'ToolVersion = "[^"]*"' internal/vantage/vantage.go | cut -d'"' -f2)
  ua="Mozilla/5.0 (compatible; http3-scan/$ver; HTTP/3 deployment research, University of Virginia; contact: $CONTACT)"
  mkdir -p "data/diag-$tag"
  if [[ -f data/diag-$tag/.done ]]; then
    echo "== diag: done before, skipped"
  else
    resume=()
    [[ -s data/diag-$tag/diag.jsonl ]] && resume=(--resume)
    echo "== diag started $(date -u +%FT%TZ) ${resume[*]:-}"
    echo "   contrast probes on $diag_in"
    .venv/bin/python -I scripts/diagnose_probe.py "$diag_in" \
      -o "data/diag-$tag/diag.jsonl" --user-agent "$ua" --vantage "${region:-$tag}" \
      --workers "$DIAG_WORKERS" ${DIAG_EXTRA:-} "${resume[@]}"
    touch "data/diag-$tag/.done"
  fi
fi

out=data/recheck-$tag-all.tar.gz
tar -czf "$out" -C data --exclude='*.tar.gz' "recheck-$tag" $(cd data && ls -d "repeat-$tag-"* "diag-$tag" 2>/dev/null) "$(basename "$log")"
echo "== archive: $out ($(du -h "$out" | cut -f1)); copy it off the VM now"
