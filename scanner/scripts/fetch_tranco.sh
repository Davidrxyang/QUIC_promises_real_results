#!/usr/bin/env bash
# Downloads a Tranco top-1M list and saves it as lists/tranco-<ID>.csv, so
# the list used for a run is recorded by its ID.
#
# usage: scripts/fetch_tranco.sh           # the current list
#        scripts/fetch_tranco.sh 746PX     # a specific list, e.g. to repeat a sample
set -euo pipefail
cd "$(dirname "$0")/.."
id=${1:-$(curl -fsS https://tranco-list.eu/top-1m-id)}
out="lists/tranco-${id}.csv"
if [[ -e "$out" ]]; then
  echo "$out already exists"
  exit 0
fi
curl -fsS -o "$out.tmp" "https://tranco-list.eu/download/${id}/1000000"
mv "$out.tmp" "$out"
echo "saved $out ($(wc -l < "$out") domains); cite as Tranco list ${id}"
