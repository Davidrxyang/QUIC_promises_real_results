#!/usr/bin/env bash
# Runs one complete scan: sample (or reuse targets), all pipeline stages, and
# the report. Run it inside tmux so it survives a dropped SSH session.
#
# usage: deploy/run_scan.sh <name> [settings as VAR=value ...]
#
#   deploy/run_scan.sh test-run  TRANCO=lists/tranco-746PX.csv PER_TIER=100
#   deploy/run_scan.sh scan1     TRANCO=lists/tranco-<ID>.csv PER_TIER=10000
#   deploy/run_scan.sh scan2     TARGETS_FROM=data/scan1      # same targets again
#
# Settings (defaults in brackets):
#   VANTAGE       vantage label [aws-<region>, from instance metadata]
#   CONTACT       contact email for the User-Agent [deploy/.contact]
#   TRANCO        Tranco CSV to sample from (needed unless TARGETS_FROM)
#   PER_TIER      domains per Tranco tier [10000]
#   SEED          sampling seed [1]
#   TARGETS_FROM  run dir whose targets.jsonl is reused (repeat scans)
#   ADVERTISING_FROM  run dirs (comma-separated): only domains that advertised h3
#   UNION         run dirs (comma-separated) whose endpoints are also probed
#   WORKERS       concurrent domains [20]
#   TIMEOUT       QUIC/HTTP3 timeout [5s];  FETCH_TIMEOUT  HTTP/2 timeout [10s]
#   IPV6          1 to probe IPv6 [1]
#   RESOLVER      DNS resolver [127.0.0.1, the local unbound]
set -euo pipefail
cd "$(dirname "$0")/../scanner"
export PATH=$PATH:/usr/local/go/bin

name=${1:?usage: deploy/run_scan.sh <name> [VAR=value ...]}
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
PER_TIER=${PER_TIER:-10000}
SEED=${SEED:-1}
WORKERS=${WORKERS:-20}
TIMEOUT=${TIMEOUT:-5s}
FETCH_TIMEOUT=${FETCH_TIMEOUT:-10s}
IPV6=${IPV6:-1}
RESOLVER=${RESOLVER:-127.0.0.1}

[[ -n $CONTACT ]] || { echo "set CONTACT=... or run deploy/setup_vm.sh first"; exit 1; }
run=data/$name
[[ ! -e $run/probes.jsonl ]] || { echo "$run already has results; pick a new name"; exit 1; }
mkdir -p "$run"
ulimit -n 65535 2>/dev/null || ulimit -n "$(ulimit -Hn)"

go build -o h3scan ./cmd/h3scan
exec > >(tee -a "$run/scan.log") 2>&1
echo "== scan $name at $(date -u +%FT%TZ), commit $(git rev-parse --short HEAD)$(git diff --quiet || echo '+dirty')"
echo "   vantage=$VANTAGE workers=$WORKERS timeout=$TIMEOUT fetch-timeout=$FETCH_TIMEOUT ipv6=$IPV6 resolver=$RESOLVER"

if [[ -n ${TARGETS_FROM:-} ]]; then
  cp "$TARGETS_FROM/targets.jsonl" "$run/targets.jsonl"
  cp "$TARGETS_FROM"/meta-sample.json "$run/" 2>/dev/null || true
  echo "   targets reused from $TARGETS_FROM ($(wc -l < "$run/targets.jsonl"))"
elif [[ -n ${ADVERTISING_FROM:-} ]]; then
  ./h3scan sample -run "$run" -advertising-from "$ADVERTISING_FROM"
else
  [[ -n ${TRANCO:-} ]] || { echo "set TRANCO=lists/tranco-<ID>.csv (scripts/fetch_tranco.sh) or TARGETS_FROM"; exit 1; }
  ./h3scan sample -run "$run" -tranco "$TRANCO" -per-tier "$PER_TIER" -seed "$SEED"
fi

flags=(-run "$run" -vantage "$VANTAGE" -contact "$CONTACT" -workers "$WORKERS"
       -timeout "$TIMEOUT" -fetch-timeout "$FETCH_TIMEOUT" -resolver "$RESOLVER")
[[ $IPV6 == 1 ]] && flags+=(-ipv6)
[[ -n ${UNION:-} ]] && flags+=(-union "$UNION")

start=$(date +%s)
./h3scan all "${flags[@]}"
echo "== pipeline done in $(( ($(date +%s) - start) / 60 )) min"
python3 -I scripts/report.py "$run" > /dev/null
echo "== report: $run/report.txt"
tar -czf "data/$name.tar.gz" -C data "$name"
echo "== archive: data/$name.tar.gz ($(du -h "data/$name.tar.gz" | cut -f1))"
