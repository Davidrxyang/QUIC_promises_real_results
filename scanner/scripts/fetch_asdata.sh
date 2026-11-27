#!/usr/bin/env bash
# Downloads the IP-to-AS data for provider attribution into lists/asdata/:
# CAIDA's RouteViews prefix-to-AS files (IPv4 and IPv6) for a date, and the
# latest AS-to-organization file published on or before it.
#
# usage: scripts/fetch_asdata.sh 20261025      # usually a scan date
set -euo pipefail
cd "$(dirname "$0")/.."
date=${1:?usage: scripts/fetch_asdata.sh YYYYMMDD}
base=https://publicdata.caida.org/datasets
out=lists/asdata
mkdir -p "$out"

fetch() { # dir-url file-prefix
  local file
  file=$(curl -fsS "$1" | grep -oE "href=\"$2[^\"]*\.gz\"" | sed 's/href=//;s/"//g' | head -1)
  [[ -n $file ]] || { echo "no $2* in $1"; exit 1; }
  [[ -e $out/$file ]] || curl -fsS -o "$out/$file" "$1$file"
  echo "$out/$file"
}

y=${date:0:4}; m=${date:4:2}
fetch "$base/routing/routeviews-prefix2as/$y/$m/" "routeviews-rv2-$date"
fetch "$base/routing/routeviews6-prefix2as/$y/$m/" "routeviews-rv6-$date"

# AS-to-organization files are quarterly (YYYYMMDD.as-org2info.txt.gz).
org=$(curl -fsS "$base/as-organizations/" | grep -oE 'href="[0-9]{8}\.as-org2info\.txt\.gz"' |
  sed 's/href=//;s/"//g' | sort | awk -v d="$date" 'substr($0,1,8) <= d' | tail -1)
[[ -n $org ]] || { echo "no as-org2info file on or before $date"; exit 1; }
[[ -e $out/$org ]] || curl -fsS -o "$out/$org" "$base/as-organizations/$org"
echo "$out/$org"
