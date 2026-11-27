# QUIC Promises, Real Results: artifacts

Code, scripts and result summaries for the paper *QUIC Promises, Real
Results: A Measurement Study of Advertised Versus Working Deployment of
HTTP/3 (QUIC) on the Internet* (Ruoxing Yang, University of Virginia, 2026).

The paper asks: of the websites that advertise HTTP/3 (through Alt-Svc
headers or HTTPS DNS records), how many deliver a working HTTP/3 response,
and why do the rest fail? This repository contains what was used to answer
it:

- **`h3scan`** (Go, on quic-go): collects both advertisement signals, probes
  every advertised endpoint, and places it on the delivery ladder (L0 no UDP
  reply ... L5 response equivalent to the HTTP/2 baseline).
- **The failure diagnostic framework** (Python): contrast probes (TLS over
  TCP, aioquic, closed UDP port, version negotiation, traceroute-style
  traces) and the ordered rules that assign a failure cause.
- **Analysis scripts** that produce the paper's tables, and the wrappers
  that ran each experiment on a cloud VM.
- **`results/`**: the reports these scripts produced for the paper.

## Repository layout

| Path | What |
|---|---|
| `scanner/cmd/h3scan/` | the scanner: `sample`, `fetch`, `dns`, `endpoints`, `probe`, `classify` (or `all`) |
| `scanner/internal/` | pipeline packages: Alt-Svc parser, DNS, HTTP/2 fetch with robots.txt, endpoint building, QUIC prober, ladder classification, rate limiter |
| `scanner/testserver/` | local HTTP/3 test server with 11 cases covering every ladder level |
| `scanner/cmd/h3variant/` | client variants for the L3 client check (validation) |
| `scanner/scripts/` | analysis, contrast probes, diagnosis, localization, TUM import (Python 3, standard library unless noted) |
| `scanner/lists/` | control domains, do-not-scan list, test-server list (Tranco and CAIDA data are downloaded by scripts) |
| `scanner/viz/` | optional HTML/PNG charts |
| `scanner/README.md`, `scanner/DESIGN.md` | scanner usage (all flags) and design notes |
| `deploy/` | VM setup and the wrappers that ran each experiment |
| `results/` | the reports behind the paper's tables (see "Paper to experiment map") |

## Requirements

- **Linux** (Ubuntu 24.04 or later tested). The traceroute-style probes use
  Linux socket options (`IP_RECVERR`).
- **Go 1.26** (`scanner/go.mod`).
- **Python 3.10+**. The analysis scripts need only the standard library.
  The contrast probes need `aioquic`; the optional PNG charts need
  `playwright`:
  ```
  cd scanner
  python3 -m venv .venv && .venv/bin/pip install aioquic
  ```
- For the 2021 experiment (E6) only: `zstd` and the public dataset (below).
- For real scans: a host where UDP 443 is not filtered (we used AWS; a
  university campus network dropped large UDP datagrams in our pilot), a
  local recursive resolver (`deploy/setup_vm.sh` installs unbound), and a
  web page that explains the study and offers an opt-out.

## Quick start: self-test (about 2 minutes, no Internet targets)

```
git clone https://github.com/Davidrxyang/QUIC_promises_real_results.git
cd QUIC_promises_real_results
deploy/selftest.sh
```

This runs the unit tests, builds `h3scan` and the test server, runs the full
pipeline against the local test server, and checks that each of the 11
cases lands on its expected ladder level. Expected end of the output:

```
  ok  ok              expect L5                       got L5
  ...
  ok  token_redirect  expect L5                       got L5
11 of 11 test-server cases pass
```

## Before you scan real sites

The scanner contacts real websites. If you run it yourself:

1. **Identify yourself, not us.** Replace "University of Virginia" in the
   User-Agent (`scanner/cmd/h3scan/main.go` and the `ua=` lines in
   `deploy/run_*.sh`), pass your own contact with `-contact` / `CONTACT=`,
   and edit the opt-out page `deploy/optout/index.html`.
2. Keep the rate limits (`-ip-rate`, `-prefix-rate`; the breadth wrapper
   defaults to one connection per second per address and ten per /24 or
   /48), honor robots.txt (`-robots`, on in the breadth wrapper), and add
   opt-outs to `scanner/lists/exclude.txt`.
3. Check your cloud provider's rules for network scanning first.

## Running the experiments

Commands run from `scanner/` unless they start with `deploy/`. Each run
writes JSON-lines files to `scanner/data/<run>/` (gitignored). The `deploy/`
wrappers are meant for a VM, inside `tmux`; running the same command again
after an interruption continues where it stopped. Runtimes are those of the
paper's runs.

### Setup (once per VM)

```
sudo deploy/setup_vm.sh you@example.edu     # Go, unbound, opt-out page, builds h3scan
cd scanner
./scripts/fetch_tranco.sh 262N9             # the Tranco list used in the paper
./scripts/fetch_asdata.sh 20261028          # CAIDA prefix-to-AS and AS names for that date
```

### E1. Core scans (Section 4.1, Table 6 core rows, Table 8 core values)

30,000 domains (Tranco top 10k plus 10k random from each of ranks
10k-100k and 100k-1M, seed 1), scanned three times on different days.
About 90 minutes per scan on a 1-vCPU VM.

```
deploy/run_scan.sh scan1 TRANCO=lists/tranco-262N9.csv PER_TIER=10000
deploy/run_scan.sh scan2 TARGETS_FROM=data/scan1
deploy/run_scan.sh scan3 TARGETS_FROM=data/scan1
python3 -I scripts/analyze.py data/scan1 data/scan2 data/scan3 -o data/analysis
python3 -I scripts/weighted.py data/scan1 data/scan2 data/scan3 --breadth data/breadth1   # core vs top-1M check (after E3)
```

Result: `results/core_scan1-3_analyze.md`.

### E2. Other vantage points (Section 4.5)

The domains that advertised h3 in scan2, from a second region and from a
home network, probing the same addresses (`UNION`):

```
deploy/run_scan.sh eu2 ADVERTISING_FROM=data/scan2 UNION=data/scan2      # on the second VM; same for home2
python3 -I scripts/compare.py data/scan2 data/eu2 data/home2
```

### E3. Breadth scan of the Tranco top 1M (Tables 4, 5, 8 and 9)

One pass with rate limits and robots.txt. About 17 hours on a 4-vCPU VM
(fetch 10.6 h, DNS 1 h, probe 5.3 h).

```
deploy/run_breadth.sh breadth-test TRANCO=lists/tranco-262N9.csv MAX_RANK=2000   # trial
deploy/run_breadth.sh breadth1     TRANCO=lists/tranco-262N9.csv
python3 -I scripts/breadth.py data/breadth1 --asdate 20261028     # Tables 4, 5, 8
python3 -I scripts/then_now.py data/breadth1                       # Table 9
```

Results: `results/breadth1_breadth.md`, `results/breadth1_then_now.md`.

robots.txt sensitivity of the core (Appendix A):

```
python3 -I scripts/robots_core.py data/breadth1 data/scan1 data/scan2 data/scan3 > robots.txt-list
python3 -I scripts/analyze.py data/scan1 data/scan2 data/scan3 --skip-domains robots.txt-list -o data/analysis-robots
```

Result: `results/core_without_robots_disallowed.md`.

### E4. Recheck and failure diagnosis (Table 3, Table 6 breadth rows)

Every endpoint of the domains with a failing endpoint, probed again a day
later from two regions (15 s timeout), five repeats of possibly intermittent
endpoints, and the contrast probes. About 7 hours on the main VM.

```
python3 -I scripts/recheck_prep.py data/breadth1 -o data/recheck-prep     # then copy data/recheck-prep to both VMs
deploy/run_recheck.sh us ROLE=full                                        # main VM: recheck, repeats, contrast probes
deploy/run_recheck.sh eu                                                  # second VM: recheck only
python3 -I scripts/diagnose.py --breadth data/breadth1 -o data/diagnosis  # Table 3 and persistence
```

Result: `results/breadth1_diagnosis.md`. The rules are `RULES` in
`scripts/diagnose.py` (Table 10 in the paper).

### E5. Localizing silent failures (Sections 5.3 and 6.4, Table 7)

Three weeks later: the same endpoints again, then traceroute-style traces
to UDP 443 and to a closed port, plus version-negotiation probes, for the
addresses that still give no UDP reply. About 7 hours.

```
deploy/run_recheck.sh nov ROLE=full REPEATS=0 DIAG_INPUT=recheck DIAG_EXTRA=--trace
python3 -I scripts/l0_locate.py data/diag-nov/diag.jsonl \
    --diagnosis data/diagnosis/endpoints.jsonl --fetch data/recheck-prep/recheck/fetch.jsonl -o data/l0-nov
```

Result: `results/l0_localization_nov.md`.

### E6. The framework on 2021 targets (Section 6.7)

Uses the public data of Zirngibl et al. (IMC '21) on mediaTUM,
doi:10.14459/2021mp1624408, CC BY 4.0. Download the four
`quic_connection_info.csv.zst` files of the `altsvc` and `svcb` runs
(`stateful/ipv{4,6}/quicv*-{altsvc,svcb}-*`), then:

```
python3 -I scripts/tum_import.py <download>/stateful/*/*-{altsvc,svcb}-*/quic_connection_info.csv.zst -o data/tum2021-prep
deploy/run_tum.sh tum2021                                                  # about 30 minutes
python3 -I scripts/diagnose.py --before data/tum2021/tum_today.jsonl --recheck-us data/tum2021 \
    --repeats none --diag data/diag-tum2021/diag.jsonl --fetch data/tum2021/fetch.jsonl \
    --rates data/breadth1/classified.jsonl --title "TUM 2021" -o data/diagnosis-tum2021
```

Results: `results/tum2021_today.md`, `results/tum2021_diagnosis.md`.

### E7. Validation (Section 4.5)

- Local test server: `deploy/selftest.sh` (above).
- aioquic cross-check of failing endpoints: part of E4 (`diagnose_probe.py`);
  single targets: `.venv/bin/python -I scripts/crosscheck_aioquic.py host@ip[:port]`.
- L3 client check (five client variants on HTTP/3 request timeouts):
  `python3 -I scripts/l3_check.py select data/recheck-us data/diag-us -o data/l3check`,
  then `deploy/run_l3check.sh` on the VM. Result: `results/l3_client_check.md`.

## Paper to experiment map

| Paper | Experiment | Script | Result file |
|---|---|---|---|
| Section 4.1 (core vs top 1M) | E1, E3 | `weighted.py` | |
| Section 4.5 (other vantage points) | E2 | `compare.py` | |
| Section 4.5 (validation) | E7 | `selftest.sh`, `diagnose_probe.py`, `l3_check.py` | `results/l3_client_check.md` |
| Table 3, Section 6.3 (failure causes) | E4 | `diagnose.py` | `results/breadth1_diagnosis.md` |
| Table 4 (outcomes), Table 5 (by rank) | E3 | `breadth.py` | `results/breadth1_breadth.md` |
| Table 6 (persistence) | E1, E4 | `analyze.py`, `diagnose.py` | `results/core_scan1-3_analyze.md`, `results/breadth1_diagnosis.md` |
| Table 7, Section 6.4 (where UDP 443 is lost) | E5 | `l0_locate.py` | `results/l0_localization_nov.md` |
| Table 8 (failure concentration) | E3, E1 | `breadth.py`, `analyze.py` | `results/breadth1_breadth.md` |
| Table 9 (then and now) | E3 | `then_now.py` | `results/breadth1_then_now.md` |
| Table 10 (classification rules) | | `diagnose.py` (`RULES`) | |
| Section 6.7 (2021 targets) | E6 | `tum_import.py`, `tum_today.py`, `diagnose.py` | `results/tum2021_*.md` |
| Appendix A (robots.txt sensitivity) | E3 | `robots_core.py`, `analyze.py` | `results/core_without_robots_disallowed.md` |

## Data

`results/` holds the summary reports behind the paper. The measurement data
(every run, JSON lines, zstd-compressed, 332 MB) is on Zenodo:
[doi:10.5281/zenodo.24613210](https://doi.org/10.5281/zenodo.24613210). Its contents and what was removed (page titles, our
own vantage addresses) are described in `scanner/DATASET.md`; it was built
with `scripts/export_dataset.py`. To rerun an analysis on it, unpack it
into `scanner/data/` and decompress the files (`zstd -d`), renaming
`endpoints.jsonl` to `classified.jsonl`.

Endpoint IDs are a hash of (domain, origin, signal, ALPN, host, port,
address), so rows from different runs and vantage points line up.

## Versions

The paper's scans ran between 2026-10-24 and 2026-11-19 with scanner
version 0.3 (core, breadth, recheck) and 0.4 (L0 localization, 2021
targets). This repository has version 0.4. It adds recording of server
transport parameters and of the time to the first reply, missing-
intermediate (AIA) checks, chunked 1M passes, and the version-negotiation,
no-SNI and trace probes. The ladder classification is unchanged, and the
test server gives the same levels.

## License

MIT (`LICENSE`). The Tranco list, CAIDA data and the Zirngibl et al. dataset
are downloaded from their sources under their own terms.
