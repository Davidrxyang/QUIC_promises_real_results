#!/usr/bin/env bash
# Checks the build on this machine: unit tests, then the local test server,
# which must put all 11 cases on the expected ladder level. No Internet
# targets are contacted (only the vantage lookups via DNS).
#
# usage: deploy/selftest.sh
set -euo pipefail
cd "$(dirname "$0")/../scanner"
export PATH=$PATH:/usr/local/go/bin

go test ./... | grep -v 'no test files'
go build -o h3scan ./cmd/h3scan
go build -o testserver/testserver ./testserver

run=data/selftest-$(date -u +%Y%m%dT%H%M%SZ)
./testserver/testserver >/dev/null 2>&1 &
ts=$!
trap 'kill $ts 2>/dev/null' EXIT
sleep 1

./h3scan sample -run "$run" -list lists/testserver.txt -controls '' >/dev/null 2>&1
./h3scan all -run "$run" -vantage selftest -test-ca testserver/certs/ca.pem \
  -timeout 2s -fetch-timeout 2s 2>&1 | grep -E 'levels|warning|error' || true

PYTHONDONTWRITEBYTECODE=1 python3 - "$run" <<'EOF'
import sys
sys.path.insert(0, "viz")
import build
rows = build.test_cases(sys.argv[1])
bad = [r for r in rows if not r["ok"]]
for r in rows:
    print(f"  {'ok ' if r['ok'] else 'BAD'} {r['case']:15} expect {r['expect']:24} got {r['got']}")
print(f"{len(rows) - len(bad)} of {len(rows)} test-server cases pass")
sys.exit(1 if bad or len(rows) != len(build.TEST_EXPECT) else 0)
EOF
