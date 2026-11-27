# QUIC Promises, Real Results: dataset

Measurement data for the paper *QUIC Promises, Real Results: A Measurement
Study of Advertised Versus Working Deployment of HTTP/3 (QUIC) on the
Internet* (Ruoxing Yang, University of Virginia, 2026). Code and analysis
scripts: https://github.com/Davidrxyang/QUIC_promises_real_results. Dataset:
https://doi.org/10.5281/zenodo.24613210

All files are JSON lines (one JSON object per line), compressed with zstd
(`zstd -dc file.jsonl.zst | head`). `MANIFEST.tsv` lists every file with its
row count, size and SHA-256.

## Runs

| Directory | When (UTC) | Vantage | What |
|---|---|---|---|
| `scan1`, `scan2`, `scan3` | 2026-10-25, 10-26, 10-27 | AWS us-east-1 | core: 30,000 Tranco domains (top 10k + 10k from 10k-100k + 10k from 100k-1M, seed 1), list 262N9 |
| `eu2` | 2026-10-26 | AWS eu-central-1 | domains advertising h3 in scan2, same addresses |
| `home2` | 2026-10-27 | US residential network | same as eu2 |
| `breadth1` | 2026-10-28/29 | AWS us-east-1 | Tranco top 1M, one pass, robots.txt honored, rate-limited |
| `recheck-us`, `recheck-eu` | 2026-10-30/31 | us-east-1, eu-central-1 | every endpoint of breadth1's domains with a failing endpoint, again, 15 s timeout |
| `repeat-us-1` ... `repeat-us-5` | 2026-10-31 | us-east-1 | possibly intermittent failing endpoints, five more times |
| `recheck-nov` | 2026-11-18 | us-east-1 | the recheck endpoints again, three weeks later |
| `tum2021` | 2026-11-09 | us-east-1 | sampled targets from the public 2021 data of Zirngibl et al. (below) |
| `diag-us`, `diag-nov`, `diag-tum2021` | with the rechecks | us-east-1 | contrast probes for failing endpoints |
| `diagnosis`, `diagnosis-tum2021` | derived | | failure cause per endpoint and per domain |
| `l0-nov` | derived | | where UDP 443 is lost, per silent address |

## Files per run

- `targets.jsonl.zst`: the sampled domains: `domain`, `rank`, `tier`.
- `fetch.jsonl.zst`: the HTTP/2 baseline per domain: `hops` (URL, status,
  redirect `location`, raw and parsed Alt-Svc, robots.txt result, timing,
  error), `final_url`, `final_status`, `body_size`, `server_headers`.
- `dns.jsonl.zst`: per host: `a`, `aaaa`, `https` (priority, target, alpn,
  port, address hints, raw record), CNAME chain, per-type rcode or error.
- `endpoints.jsonl.zst`: one row per advertised endpoint (origin, signal,
  ALPN token, host, port, address): `result` (the probe outcome: stage
  reached, error class and text, packets received, handshake time, QUIC
  version, negotiated ALPN, certificate result, HTTP/3 status, redirect,
  body size, Server header, bot challenge) and every attempt in `attempts`;
  `level` (delivery ladder L0-L5, -1 not probed) and `reason`; the HTTP/2
  baseline status and redirect for comparison. `id` is the same for the
  same endpoint in every run.
- `vantage.jsonl`: vantage label, stage, time, scanner version and commit.

Derived:

- `diag-*/diag.jsonl.zst`: contrast probes per failing target: `tcp` (TLS
  over TCP to the same address), `quic` (aioquic handshake and request),
  `closed` (UDP packet to a closed port), and in `diag-nov` and
  `diag-tum2021` also `vn` (version negotiation), `nosni` (handshake
  without SNI) and `trace` (hop-limited traces to UDP 443 and to the
  closed port). `ids` lists the endpoint IDs the row stands for.
- `diagnosis*/endpoints.jsonl.zst`, `domains.jsonl.zst`: the failure cause
  (rule and class), confidence (evidence-supported or not) and persistence
  per failing endpoint and domain.
- `l0-nov/addresses.jsonl.zst`: per silent address: location (host rejects
  443, dropped at the host, in the destination network, in transit,
  inconclusive), the trace details, and the October cause.
- `tum2021/tum_today.jsonl.zst`: our rows for the 2021 targets with the
  2021 outcome as `tum` and the change as `history`.

## What was removed

- Page titles of HTTP/2 and HTTP/3 responses. Page bodies were never
  stored, only their size.
- Details of our own vantage points (addresses, hostnames, interfaces).
  Where our address appeared inside another field, such as the source
  address in an error message, it is replaced by `<vantage>`.

Domain names and server addresses are kept: they are public and needed to
reproduce the analysis.

## Use and citation

License: CC BY 4.0. Please cite the paper. The `tum2021` rows include
targets and outcomes derived from Zirngibl et al., "It's over 9000:
Analyzing Early QUIC Deployments with the Standardization on the
Horizon", IMC 2021, dataset doi:10.14459/2021mp1624408 (CC BY 4.0).
