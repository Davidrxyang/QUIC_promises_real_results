# Scanner

The measurement pipeline: which sites advertise HTTP/3, and how far a
connection to each advertised endpoint gets. Design: [DESIGN.md](DESIGN.md).
On the VM, use the wrappers in [`../deploy/`](../deploy/); this
page is for running the pieces by hand (laptop or VM).

## Build and test

```
cd scanner
go test ./...
go build -o h3scan ./cmd/h3scan
go build -o testserver/testserver ./testserver
../deploy/selftest.sh                    # unit tests + all 11 test-server cases
```

## A scan by hand

```
./scripts/fetch_tranco.sh [ID]                      # saves lists/tranco-<ID>.csv
./h3scan sample -run data/<name> -tranco lists/tranco-<ID>.csv -per-tier 100 -seed 1
./h3scan all    -run data/<name> -vantage <label> -contact <email> -ipv6
python3 -I scripts/report.py data/<name>            # also writes data/<name>/report.txt
```

`all` runs fetch, dns, endpoints, probe and classify; each stage can also be
run on its own (`./h3scan <stage> -h`). Output: one JSON-lines file per
stage in `data/<name>/` (gitignored).

Local test server (no Internet):

```
./testserver/testserver &
./h3scan sample -run data/test -list lists/testserver.txt -controls ''
./h3scan all -run data/test -vantage local-test -test-ca testserver/certs/ca.pem -timeout 2s -fetch-timeout 2s
```

## Flags

- `-vantage <label>` names where the run is made from (default: hostname)
- `-contact <email>` adds a contact to the User-Agent
- `-exclude lists/exclude.txt` do-not-scan list, enforced at every stage
- `-robots=true` check each origin's robots.txt in the fetch stage; pages it
  disallows are requested neither over HTTP/2 nor over HTTP/3
- `-resolver host[:port]` recursive resolver for the dns stage (default: /etc/resolv.conf)
- `-workers 10` concurrent domains (each domain is probed sequentially)
- `-retries 1` retries after a failure before the handshake (1 s apart)
- `-timeout 5s` QUIC handshake timeout
- `-fetch-timeout 10s` HTTP/2 baseline and HTTP/3 request timeout
- `-aia=true` on an unknown_authority certificate, fetch the missing
  intermediate (AIA) and record whether the chain then verifies (`cert_aia`)
- `-probe-drafts` also probe `h3-NN` tokens (over QUIC v1, not a fair test)
- `-ipv6` probe IPv6 addresses (off by default; turn on where the network has IPv6)
- `-force` keep going if the control domains fail
- `-ip-rate 0` / `-ip-conc 2`, `-prefix-rate 0` / `-prefix-conc 20`: fetch and
  probe rate limits per server address and per /24 or /48 (off when the
  rate is 0; the breadth scan uses 1 and 10)
- `-resume` (`fetch`, `probe`): continue an interrupted stage
- `sample`: `-tranco`, `-per-tier` (0 = every domain of the tier), `-seed`, `-list`, `-controls`, `-advertising-from`
- `endpoints` / `all`: `-union <runs>`

## Several vantage points (cloud, campus, home)

Endpoint IDs are identical across runs, so results line up. Each network
stage appends the public addresses, ASN, resolver and interfaces to
`vantage.jsonl`.

```
# add-on run: only domains that advertised h3 in the cloud scan, and the
# cloud scan's addresses added so the same IPs are probed from here
./h3scan sample -run data/campus -advertising-from data/scan1
./h3scan all    -run data/campus -vantage campus-uva -union data/scan1
python3 -I scripts/compare.py data/scan1 data/campus
```

Run vantage points close together in time: CDN addresses change, and a
stale address looks like a failure.

## Analysis across scans

```
./scripts/fetch_asdata.sh 20261025                  # CAIDA prefix-to-AS + AS names for that date
python3 -I scripts/analyze.py data/scan1 data/scan2 data/scan3 -o data/analysis
```

Writes `data/analysis/report.md` (per-scan outcomes, stability, failures by
tier, signal and network, IPv4 vs IPv6, Alt-Svc vs HTTPS record,
advertisement findings), `domains.csv` (one row per domain) and
`summary.json`.

## Breadth scan (full Tranco top 1M)

One pass over every domain of the list, with rate limits, on a larger VM
(see the top-level README, "Breadth scan"). Run it in tmux; if it stops, run the
same command again and it continues.

```
deploy/run_breadth.sh breadth-test TRANCO=lists/tranco-262N9.csv MAX_RANK=2000   # trial first
deploy/run_breadth.sh breadth1     TRANCO=lists/tranco-262N9.csv
python3 -I scripts/breadth.py data/breadth1 --asdate <YYYYMMDD>                   # on the laptop
```

1M rescans (three chunked passes over one list, with the recheck and
contrast probes after each): the
`CHUNK`, `TARGETS_FROM` and `DIAG` settings in `deploy/run_breadth.sh`.

`breadth.py` writes `data/<run>/breadth/report.md`: funnel, outcomes (with
the final site / redirect hop / no HTTPS site split), adoption and failure
by rank bin with 95% intervals, failures by signal, server software and
network, and the per-target then-and-now table. On scan3 it gives the same
outcome counts as analyze.py.

## Cross-checks and charts

```
python3 -m venv .venv && .venv/bin/pip install aioquic playwright
.venv/bin/python -m playwright install chromium            # only for PNGs
.venv/bin/python -I scripts/crosscheck_aioquic.py host@ip[:port] ...
python3 -I viz/build.py data/<name> [--test data/<test-run>] -o viz/<name>.html
.venv/bin/python -I viz/png.py viz/<name>.html             # -> viz/png/<name>/
```
