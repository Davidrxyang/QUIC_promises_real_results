# Scanner: design

The measurement pipeline for the study: which sites advertise HTTP/3
(Alt-Svc headers, HTTPS DNS records), and how far a connection to each
advertised endpoint gets. It runs on the cloud VM (main vantage point) and
can run from a laptop (campus, home) as extra vantage points; `deploy/` has
the VM setup and the scan wrapper.

Everything lives in `scanner/`: its own Go module, lists, scripts and data
directory. A pilot study on 320 domains (from campus, home and AWS)
shaped most of the choices below.

## Targets

- 20 control domains known to serve HTTP/3 (large CDNs and well-known h3
  servers), listed by hand in `lists/controls.txt`.
- Random samples from three Tranco tiers: ranks 1-10,000, 10,001-100,000
  and 100,001-1,000,000. The study uses 10,000 per tier (`-per-tier`); the
  pilot used 100.
- One dated Tranco list, saved in `lists/` with its list ID
  (`scripts/fetch_tranco.sh [ID]`), and a fixed seed, so the sample can be
  redrawn exactly. Repeat scans reuse the first scan's `targets.jsonl`.

## Environments tested

- Laptop on the UVA campus network: drops large UDP datagrams from some
  server prefixes, so it is not usable as the main vantage point.
- Laptop on a home network (residential ISP, IPv6).
- AWS us-east-1 (AS14618, IPv6, local unbound resolver): same results as
  home on the pilot sample.
- IPv6 endpoints are skipped (`no_ipv6`) unless `-ipv6` is given.
- Cross-checks use aioquic, an independent QUIC stack
  (`scripts/crosscheck_aioquic.py`); the system curl has no HTTP/3.
- Every probe stage starts with the control sites. If fewer than half
  reach HTTP/3, the network is the likely problem and the stage stops
  (`-force` overrides).

## Politeness

- Modest concurrency (`-workers`, 10 by default, 20 on the VM) and no more
  than one request at a time per domain.
- Homepage only (`GET /`), once per pass.
- A User-Agent that names the study
  (`Mozilla/5.0 (compatible; http3-scan/0.3; HTTP/3 deployment research,
  University of Virginia; contact: ...)`); pass `-contact` to add the email.
- An opt-out page on the scanner's address (`deploy/optout/`).
- robots.txt (RFC 9309; added 2026-10-28, after scan3): before requesting a
  page, the fetch stage reads `/robots.txt` of its origin once per run
  (cached) and applies the group for `http3-scan`, else `*`. A disallowed
  page is not requested (hop error `disallowed by robots.txt`), and that
  origin's endpoints are skipped (`robots_txt`), so it gets no HTTP/3
  request either. 4xx means no restrictions and 5xx means disallow, as the
  RFC says; on a network error the page request goes ahead (it reaches
  nothing the robots.txt request could not) and records the error.
  `-robots=false` turns the check off. scan0-scan3, eu2 and home2 ran
  without it.
- A do-not-scan list (`lists/exclude.txt`, `-exclude`), enforced when
  sampling, before fetching, and for every endpoint (its domain, origin host
  and alternative host).
- For the breadth scan (the full Tranco top 1M, `deploy/run_breadth.sh`):
  rate limits per destination in the fetch and probe stages. Per server
  address (`-ip-rate 1 -ip-conc 2`: one connection start per second, two at
  a time), which protects shared hosts where one address serves many
  domains, and per /24 or /48 (`-prefix-rate 10 -prefix-conc 20`), which
  caps the load on one hosting network. The wait happens before a request's
  or probe's timeout starts, so a busy destination slows the scan down
  instead of producing failures. Both are off by default, so the 30k scans'
  behaviour is unchanged. A per-prefix limit alone was not used: Cloudflare
  puts many zones in a few IPv6 /48s (up to about 100k probes per /48 at
  1M), while giving each zone its own address.

## Large runs

- Interrupted runs: `-resume` on `fetch` and `probe` keeps the stage's
  output, cuts off a record half-written when the process died, and does
  only the missing domains or endpoints. On resume, a probe shared by
  several endpoints whose first copy was already written is probed once
  more for the rest. `deploy/run_breadth.sh` marks finished stages, so
  rerunning it continues; it holds a lock on the run directory so two
  copies cannot write the same files.
- Memory: `classify`, `dns` and `endpoints` (without `-union`) stream their
  largest input instead of loading it; the probe stage keeps a shared
  probe's result only until its last copy is written. Measured on scan3
  (30k targets): classify 331 MB -> 96 MB, endpoints 242 MB -> 109 MB, same
  output. The analysis of a breadth scan is `scripts/breadth.py`, which
  streams too (analyze.py keeps every row in memory).

## Pipeline

One Go binary, `h3scan`, with one subcommand per stage. The fetch stage runs
before DNS so that DNS can also look up every redirect host and Alt-Svc
alternative host. Each stage reads the
previous stage's output and writes JSON lines to `data/<run-id>/`, so any
stage can be rerun on its own.

1. `h3scan sample`: Tranco list + seed (or a plain list, or
   `-advertising-from`) -> `targets.jsonl` (domain, rank, tier). Each tier
   is shuffled in full and excluded domains are skipped afterwards, so an
   opt-out replaces one domain without reshuffling the rest. A domain drawn
   for a tier keeps its tier even if it is also a control. Controls are
   added unless `-controls ''`.
2. `h3scan fetch`: HTTP/2 `GET /` over TCP with `net/http`, HTTP/2 forced
   (10 s timeout, one retry on network errors; if the bare domain has no
   working HTTPS site, try `www.<domain>`). Request headers are the same as
   the HTTP/3 probe's. Bot-filter pages are detected and recorded.
   Follow redirects by hand (up to 10) so each hop is recorded: URL, status,
   raw Alt-Svc header. On the final response, also record status, final URL,
   title, body size and server headers (the HTTP/2 baseline). Parse each
   Alt-Svc header into entries (ALPN, host, port, `ma`, other params). If
   parsing fails, keep the raw string and mark it malformed; that is a
   finding, not a crash.
   -> `fetch.jsonl`
3. `h3scan dns`: query A, AAAA and HTTPS for the domain, every redirect host,
   every Alt-Svc alternative host, and HTTPS alias/service targets, using the
   system resolver or `-resolver host[:port]`. Store the CNAME chain, addresses, and for each HTTPS record the
   priority, target, `alpn`, `port`, `ipv4hint` and `ipv6hint`. Store
   SERVFAIL, NXDOMAIN and timeouts as results, not as errors. Library:
   `github.com/miekg/dns` (it parses HTTPS/SVCB records).
   -> `dns.jsonl`
4. `h3scan endpoints`: combine DNS and Alt-Svc into a list of advertised
   endpoints, one row per (origin, source, ALPN, host, port, address).
   Source is `altsvc` or `https_rr`. Draft tokens (`h3-29` etc.) are kept as
   findings but marked skipped by default: quic-go only speaks QUIC v1/v2,
   so a draft probe is not a fair test (`-probe-drafts` turns them on).
   Google QUIC tokens (`h3-Q050`, `h3-T051`) are flagged `gquic_alpn` and
   never probed. HTTPS records are only used for origins on port 443; an
   AliasMode record anywhere in the RRset wins over ServiceMode records
   (RFC 9460, 2.4.2). Endpoints with the same ID are merged. SvcParam
   `mandatory` keys are not checked yet.
   -> `endpoints.jsonl`
5. `h3scan probe`: for each endpoint, a quic-go connection to the exact
   address and port, with the advertised ALPN token, TLS server name set to
   the origin hostname, no 0-RTT, no session resumption. Fixed timeout
   (default 5 s for the handshake; the HTTP/3 request gets the baseline's
   `-fetch-timeout`, 10 s, so both protocols get equal time) and one retry. The certificate is verified during the
   handshake against the origin hostname, as a browser does; if the
   handshake completes, send an HTTP/3 `GET` for the origin's URL with
   `quic-go/http3`. Record: error type, the stage where it failed, handshake
   time, QUIC version, negotiated ALPN, certificate result, HTTP/3 status,
   final URL, title, body size. Never fall back to TCP. Identical probes
   (same URL, ALPN, address, port) from the two signals run once and the
   result is copied. Retries wait 1 s and cover timeouts and TLS alerts 40
   and 80. Control domains are probed first; if fewer than half
   reach HTTP/3, the stage stops (likely UDP filtering). Failures on our
   own side (no route, socket or file-descriptor limits) are stage `local`
   and are not measurements. The stage refuses to probe IPv6 endpoints if
   the vantage has no working IPv6, and re-checks the do-not-scan list.
   -> `probes.jsonl`
6. `h3scan classify`: assign each endpoint its ladder level (0 to 5, as in the
   proposal) by comparing the probe with the HTTP/2 baseline. Redirect
   targets are compared without query strings; a mismatch caused by a
   bot-filter page is labelled `bot_filter_h2` / `bot_filter_h3`, and the
   same bot-filter page over both protocols is L5 `equivalent_challenged`; a handshake
   timeout with no server Initial is labelled `timeout_no_server_initial`
   (path loss, seen from campus); an HTTP/3 request timeout where HTTP/2
   also failed or returned 5xx is `origin_unresponsive`; certificate failures are `cert_hostname`,
   `cert_expired`, `cert_unknown_authority` (may be a missing intermediate,
   which some browsers fetch and Go does not) or `cert_other`; local errors
   and unexpected results are level -1, not failures. Advertisement findings are flags on each
   endpoint (set in the endpoints stage): draft ALPN, draft-only origin,
   malformed Alt-Svc, alternative host, AliasMode, hint-only or mismatched
   hints, and Alt-Svc vs HTTPS record disagreement on h3 port or on h3
   itself. Which signals an origin uses is in `signals`.
   -> `classified.jsonl`
7. `scripts/report.py`: Python standard library only. Prints counts per
   tier, per signal and per ladder level, the most common error types, and a
   list of endpoints to check by hand. -> `data/<run-id>/report.txt`

Certificate checking: verification happens inside the handshake. Skipping
it changes how some servers answer (Google closes with "Invalid SNI
provided"), so the prober only reconnects without verification after a
certificate failure, to record the certificate details; that endpoint gets
level 2 with the reason, instead of looking like a failed handshake.

Error mapping: map quic-go errors into a small fixed set (timeout, ICMP
unreachable, version negotiation, stateless reset, transport error, TLS
alert, application error, HTTP/3 error, stream reset, ALPN mismatch,
certificate error, local error, unknown). The aim is to keep `unknown` near
zero.

## 1M rescans (tool version 0.4, 2026-11-08)

Changes for using the top 1M as the core. Classification is unchanged: the test server gives the
same levels as before, and chunked runs give the same levels as one pass.

- Server transport parameters (`result.server_params`): recorded from
  quic-go's tracer for every handshake that gets that far (also on the
  unverified reconnect after a certificate failure). Same fields as
  QScanner's `quic_shared_config.csv`, for fingerprinting the QUIC library.
  No qlog files are written.
- `result.first_reply_ms`: time from the first datagram sent to the first
  one received.
- AIA (`-aia`, on by default): on an `unknown_authority` certificate, fetch
  the missing intermediate from the leaf's CA Issuers URL (cached per URL,
  5 s) and verify again; `result.cert_aia` is `ok` or why not. The level
  stays L2; the analysis can treat `ok` as "works in browsers that fetch
  intermediates".
- Chunked passes (`deploy/run_breadth.sh CHUNK=N`, `scripts/chunks.py`):
  every stage runs per chunk of N shuffled domains (controls in each
  chunk), then the chunks are merged. Keeps the advertisement-to-probe gap
  to about one chunk's run time (breadth1: up to about 17 h).
- Repeat passes over the same domains: `TARGETS_FROM=<first pass>`.
- Contrast evidence right after each pass (`DIAG=1`): `recheck_prep.py`
  plus `run_recheck.sh ROLE=full` on the failing set.
- New contrast probes in `scripts/diagnose_probe.py`:
  - `vn`: forced version negotiation (version 0x1a1a1a1a, 1200 bytes), as
    the TUM ZMap module, for L0 and L1 endpoints: does any QUIC stack answer?
  - `nosni`: aioquic handshake without SNI and without verification, as
    QScanner's first stage, for L1 endpoints: address-level vs name-level
    refusal.
  - `trace` (`--trace`): hop-limited copies of the vn datagram to UDP 443
    and to the closed port 33434, TTL 1-30, ICMP read with `IP_RECVERR`
    (no root). Comparing where each stops locates UDP 443 loss: at the
    destination's last hop (server side) or earlier (network side).
    Routers rate-limit ICMP, so some hops are missing.
- Not done yet: `_port._https` queries for non-443 origins; the
  diagnosis rules (`scripts/diagnose.py`) do not use vn, nosni, trace,
  server_params or cert_aia yet.

## Vantage points

Runs are labelled with `-vantage`. The fetch, dns and probe stages each
append the vantage details to `vantage.jsonl` (public IPv4/IPv6 via
Cloudflare's `whoami.cloudflare` CHAOS TXT, ASN via Team Cymru's DNS
interface, resolver, interfaces and MTUs, tool and Go version).
`endpoints -union <runs>` adds endpoints resolved elsewhere, so the same
addresses are probed from every vantage point; their skip reason is
recomputed for this run's options. `sample -advertising-from <runs>` limits
targets to domains that advertised h3 in any of those runs.
`scripts/compare.py` lines runs up per endpoint and per domain.

Classify separates baseline problems: `no_baseline` (domain not fetched),
`baseline_url_not_seen` (URL not in this run's redirect chain, common for
union endpoints) and `baseline_failed`.

## Local ladder test server

`testserver/` is a small Go program (quic-go + http3) that runs on
localhost, with one listener for each case, so every ladder level can be
checked without touching the Internet:

| Case | Expected result |
|---|---|
| Valid h3, response matches the TCP baseline | Level 5 |
| HTTP/3 returns 500 | Level 4 (`status_differs`) |
| Challenge page over TCP only | Level 4 (`bot_filter_h2`) |
| Redirect to a fresh token URL on both | Level 5 (query ignored) |
| Certificate for the wrong hostname | Level 2 (`cert_hostname`) |
| Only a non-h3 ALPN offered | Level 1 |
| Nothing listening on the UDP port | Level 0 (ICMP unreachable) |
| UDP socket that never answers | Level 0 (timeout, retried) |
| Alt-Svc port different from the listener | Level 0 on the advertised port |
| Alt-Svc with `h3-29` only | Skipped, flag `draft_only` |
| One valid and one malformed Alt-Svc entry | Level 5, flag `altsvc_malformed` |

The test server uses a local CA. The prober accepts an extra root CA only
when a `-test-ca` flag is set, so production runs never trust it.

## Checks before a scan

1. `go test ./...` (Alt-Svc parser, fetch helpers, endpoints, ladder).
2. The test server: every case lands at the expected level
   (`deploy/selftest.sh`).
3. The control domains: all should reach level 4 or 5.

## Folder layout

```
scanner/
  README.md          how to build and run
  DESIGN.md          this file
  go.mod             Go module
  cmd/h3scan/        subcommands: sample, fetch, dns, endpoints, probe, classify, all
  internal/          altsvc, dnsq, fetch, probe, ladder, record, jsonl, vantage
  testserver/        local ladder test server (11 cases)
  lists/             Tranco snapshot, controls.txt, exclude.txt, testserver.txt,
                     asdata/ (CAIDA prefix-to-AS and AS names; gitignored)
  scripts/           report.py, compare.py, analyze.py, fetch_tranco.sh,
                     fetch_asdata.sh, crosscheck_aioquic.py
  viz/               build.py + template.html (charts), png.py (PNG export)
  data/              run outputs (gitignored)
```

## Open questions

- Settled: HTTPS records are queried for the Tranco domain and every
  redirect host.
- Whether the Tranco list should be the default list or one built with
  specific options. It only needs to be dated and recorded.
