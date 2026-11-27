#!/usr/bin/env bash
# Runs the breadth scan: every domain of a Tranco list (the full top 1M), one
# pass, with per-address and per-prefix rate limits. Run it inside tmux.
#
# Unlike run_scan.sh it runs one stage at a time and marks each finished
# stage, so the same command can simply be run again after an interruption
# (crash, reboot, out of memory): finished stages are skipped, an
# interrupted fetch or probe continues where it stopped (-resume), an
# interrupted dns, endpoints or classify stage starts over.
#
# usage: deploy/run_breadth.sh <name> [settings as VAR=value ...]
#
#   deploy/run_breadth.sh breadth-test TRANCO=lists/tranco-262N9.csv MAX_RANK=2000
#   deploy/run_breadth.sh breadth1     TRANCO=lists/tranco-262N9.csv
#   deploy/run_breadth.sh breadth1-dns TRANCO=lists/tranco-262N9.csv STAGES=dns
#
# 1M rescans (core = top 1M; three passes on one list, chunked, with the
# contrast evidence collected right after each pass):
#   deploy/run_breadth.sh core1 TRANCO=lists/tranco-<ID>.csv CHUNK=50000 DIAG=1
#   deploy/run_breadth.sh core2 TARGETS_FROM=data/core1 CHUNK=50000 DIAG=1
#   deploy/run_breadth.sh core3 TARGETS_FROM=data/core1 CHUNK=50000 DIAG=1
#
# Settings (defaults in brackets):
#   TRANCO        Tranco CSV (needed for the first invocation)
#   MAX_RANK      only domains up to this rank [all], for a trial run
#   STAGES        stages to run, in order ["fetch dns endpoints probe classify"];
#                 STAGES=dns alone gives HTTPS-record adoption without HTTP fetches
#   WORKERS       concurrent domains [100]
#   IP_RATE       connection starts per second per server address [1]
#   IP_CONC       connections at a time per server address [2]
#   PREFIX_RATE   connection starts per second per /24 or /48 [10]
#   PREFIX_CONC   connections at a time per /24 or /48 [20]
#   VANTAGE, CONTACT, TIMEOUT, FETCH_TIMEOUT, IPV6, RESOLVER: as in run_scan.sh
#   CONTROLS      control-domain list for the sample [lists/controls.txt]
#   EXTRA         extra h3scan flags for every stage (testing, e.g. -test-ca)
#   FORCE         1 to continue a run with different code than it started with
#   TARGETS_FROM  run dir whose targets.jsonl is reused (repeat passes over
#                 the same domains); instead of TRANCO
#   CHUNK         run every stage per chunk of this many domains (shuffled,
#                 controls in every chunk; scripts/chunks.py), then merge.
#                 Keeps each domain's fetch-to-probe gap to about one
#                 chunk's run time instead of up to ~17 h
#   DIAG          1: after classify, prepare the failing set
#                 (scripts/recheck_prep.py -> data/<name>-prep) and run
#                 deploy/run_recheck.sh <name> ROLE=full on it here: recheck
#                 with 15 s, REPEATS repeats, and the contrast probes
#                 (TCP+TLS, aioquic, closed port, version negotiation,
#                 no-SNI handshake, and traces with DIAG_EXTRA=--trace)
#   REPEATS       repeat passes in the DIAG step [0]; with three passes,
#                 persistence comes from the passes
#   DIAG_EXTRA    extra diagnose_probe.py flags in the DIAG step [--trace]
#   NOTAR         1: do not write the archive (set for chunks)
#   UNION         run dirs whose endpoints.jsonl is added in the endpoints
#                 stage (-union), e.g. imported TUM endpoints (run_tum.sh)
set -euo pipefail
cd "$(dirname "$0")/../scanner"
export PATH=$PATH:/usr/local/go/bin

name=${1:?usage: deploy/run_breadth.sh <name> [VAR=value ...]}
shift
for kv in "$@"; do
  [[ $kv == *=* ]] || { echo "bad setting: $kv"; exit 1; }
  declare "$kv"
done

region=$(curl -fsS -m 2 -H "X-aws-ec2-metadata-token: $(curl -fsS -m 2 -X PUT \
  -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' http://169.254.169.254/latest/api/token 2>/dev/null)" \
  http://169.254.169.254/latest/meta-data/placement/region 2>/dev/null || true)
VANTAGE=${VANTAGE:-aws-${region:-unknown}}
CONTACT=${CONTACT:-$(cat ../deploy/.contact 2>/dev/null || true)}
STAGES=${STAGES:-fetch dns endpoints probe classify}
WORKERS=${WORKERS:-100}
IP_RATE=${IP_RATE:-1}
IP_CONC=${IP_CONC:-2}
PREFIX_RATE=${PREFIX_RATE:-10}
PREFIX_CONC=${PREFIX_CONC:-20}
TIMEOUT=${TIMEOUT:-5s}
FETCH_TIMEOUT=${FETCH_TIMEOUT:-10s}
IPV6=${IPV6:-1}
RESOLVER=${RESOLVER:-127.0.0.1}
CONTROLS=${CONTROLS-lists/controls.txt}

[[ -n $CONTACT ]] || { echo "set CONTACT=... or run deploy/setup_vm.sh first"; exit 1; }
run=data/$name
mkdir -p "$run"
# One copy per run directory: a second copy would write the same files. The
# lock is inherited by h3scan, so it holds until the stage process is gone.
exec 9>"$run/.lock"
flock -n 9 || { echo "$run is in use by another run_breadth.sh (or its h3scan); wait for it or stop it first"; exit 1; }
ulimit -n 65535 2>/dev/null || ulimit -n "$(ulimit -Hn)"

go build -o h3scan ./cmd/h3scan
commit=$(git rev-parse --short HEAD)$(git diff --quiet || echo '+dirty')
exec > >(tee -a "$run/scan.log") 2>&1
echo "== breadth scan $name at $(date -u +%FT%TZ), commit $commit"
echo "   vantage=$VANTAGE workers=$WORKERS ip-rate=$IP_RATE/$IP_CONC prefix-rate=$PREFIX_RATE/$PREFIX_CONC" \
     "timeout=$TIMEOUT fetch-timeout=$FETCH_TIMEOUT ipv6=$IPV6 resolver=$RESOLVER stages=\"$STAGES\""

# The whole run must use one version of the code.
if [[ -f $run/.commit ]]; then
  if [[ $(cat "$run/.commit") != "$commit" && ${FORCE:-0} != 1 ]]; then
    echo "this run started with commit $(cat "$run/.commit"), now $commit; check out that commit or set FORCE=1"
    exit 1
  fi
else
  echo "$commit" > "$run/.commit"
fi

if [[ ! -f $run/targets.jsonl && -n ${TARGETS_FROM:-} ]]; then
  cp "$TARGETS_FROM/targets.jsonl" "$run/targets.jsonl"
  echo "   targets from $TARGETS_FROM"
fi
if [[ ! -f $run/targets.jsonl ]]; then
  [[ -n ${TRANCO:-} ]] || { echo "set TRANCO=lists/tranco-<ID>.csv (scripts/fetch_tranco.sh)"; exit 1; }
  src=$TRANCO
  if [[ -n ${MAX_RANK:-} ]]; then
    src=$run/tranco-top$MAX_RANK.csv
    awk -F, -v m="$MAX_RANK" '$1+0 >= 1 && $1+0 <= m' "$TRANCO" > "$src"
  fi
  ./h3scan sample -run "$run" -tranco "$src" -per-tier 0 -controls "$CONTROLS"
fi
echo "   targets: $(wc -l < "$run/targets.jsonl")"

if [[ -n ${CHUNK:-} ]]; then
  if [[ ! -f $run/.done-merge ]]; then
    python3 -I scripts/chunks.py split "$run" "$CHUNK"
    # Chunks run this script again with the same settings (but not CHUNK,
    # DIAG or STAGES, which stay unexported).
    export VANTAGE CONTACT WORKERS IP_RATE IP_CONC PREFIX_RATE PREFIX_CONC TIMEOUT FETCH_TIMEOUT IPV6 \
      RESOLVER CONTROLS EXTRA FORCE
    for c in "$run"/chunks/c*; do
      [[ -f $c/.done-classify ]] && continue
      echo "== chunk ${c##*/} started $(date -u +%FT%TZ)"
      NOTAR=1 ../deploy/run_breadth.sh "${c#data/}"
    done
    echo "== merge started $(date -u +%FT%TZ)"
    python3 -I scripts/chunks.py merge "$run"
    touch "$run/.done-merge"
  fi
  for s in fetch dns endpoints probe classify; do touch "$run/.done-$s"; done
fi

flags=(-run "$run" -vantage "$VANTAGE" -contact "$CONTACT" -workers "$WORKERS"
       -timeout "$TIMEOUT" -fetch-timeout "$FETCH_TIMEOUT" -resolver "$RESOLVER"
       -ip-rate "$IP_RATE" -ip-conc "$IP_CONC" -prefix-rate "$PREFIX_RATE" -prefix-conc "$PREFIX_CONC")
# shellcheck disable=SC2206
flags+=(${EXTRA:-})

for stage in $STAGES; do
  if [[ -f $run/.done-$stage ]]; then
    echo "== $stage: done before, skipped"
    continue
  fi
  extra=()
  case $stage in
    fetch) [[ -s $run/fetch.jsonl ]] && extra+=(-resume) ;;
    probe) [[ -s $run/probes.jsonl ]] && extra+=(-resume) ;;
  esac
  [[ $stage == endpoints && $IPV6 == 1 ]] && extra+=(-ipv6)
  [[ $stage == endpoints && -n ${UNION:-} ]] && extra+=(-union "$UNION")
  echo "== $stage started $(date -u +%FT%TZ) ${extra[*]:-}"
  start=$(date +%s)
  ./h3scan "$stage" "${flags[@]}" "${extra[@]}"
  echo "== $stage done in $(( ($(date +%s) - start) / 60 )) min"
  touch "$run/.done-$stage"
done

if [[ -f $run/.done-classify && ${NOTAR:-0} != 1 && ! -f data/$name.tar.gz ]]; then
  tar -czf "data/$name.tar.gz" -C data "$name"
  echo "== archive: data/$name.tar.gz ($(du -h "data/$name.tar.gz" | cut -f1)); copy it off the VM now"
fi

if [[ ${DIAG:-0} == 1 && -f $run/.done-classify && ! -f $run/.done-diag ]]; then
  echo "== diag step started $(date -u +%FT%TZ)"
  [[ -f data/$name-prep/meta-prep.json ]] || python3 -I scripts/recheck_prep.py "$run" -o "data/$name-prep" > /dev/null
  ../deploy/run_recheck.sh "$name" ROLE=full PREP="data/$name-prep" REPEATS="${REPEATS:-0}" \
    DIAG_EXTRA="${DIAG_EXTRA---trace}" CONTACT="$CONTACT"
  touch "$run/.done-diag"
fi
