# Cross-scan analysis

**1,259 domains from data/robots_core.txt left out of every count.**

Control domains excluded. A domain's outcome is the best level any of its probed endpoints reaches; bot filtering and origins that are down over both protocols are kept apart from HTTP/3 failures.

## Outcomes per scan

| Outcome | scan1 | scan2 | scan3 |
|---|---|---|---|
| HTTP/3 works fully (L5) | 7,951 (84.8%) | 7,820 (83.3%) | 7,772 (82.7%) |
| HTTP/3 answers like HTTP/2, but both got a bot-filter page (L5) | 776 (8.3%) | 825 (8.8%) | 927 (9.9%) |
| HTTP/3 answers; differs only through bot filtering (L4) | 215 (2.3%) | 294 (3.1%) | 232 (2.5%) |
| HTTP/3 answers; differs otherwise (L4) | 30 (0.3%) | 35 (0.4%) | 49 (0.5%) |
| handshake ok; origin down over both protocols (L3) | 44 (0.5%) | 47 (0.5%) | 51 (0.5%) |
| handshake ok; no HTTP/3 response (L3) | 7 (0.1%) | 9 (0.1%) | 8 (0.1%) |
| certificate invalid (L2) | 3 (0.0%) | 3 (0.0%) | 3 (0.0%) |
| QUIC answers; handshake fails (L1) | 71 (0.8%) | 70 (0.7%) | 73 (0.8%) |
| advertised, no UDP reply (L0) | 279 (3.0%) | 280 (3.0%) | 282 (3.0%) |
| **failing (L0-L3, not origin down)** | 360 (3.8%) | 362 (3.9%) | 366 (3.9%) |
| - failing, the final site advertises h3 | 302 (3.2%) | 304 (3.2%) | 305 (3.2%) |
| - failing, only a redirect hop advertises (the final site does not) | 36 (0.4%) | 36 (0.4%) | 38 (0.4%) |
| - failing, no working HTTPS site over TCP (TLS error, refused, or redirect to http://) | 22 (0.2%) | 22 (0.2%) | 23 (0.2%) |
| domains probed | 9,376 | 9,383 | 9,397 |
| domains whose final site advertises h3 | 8,804 | 8,812 | 8,817 |
| **failing, share of those** | 302 (3.4%) | 304 (3.4%) | 305 (3.5%) |
| scan started (UTC) | 2026-10-25T02:26 | 2026-10-26T13:30 | 2026-10-27T17:15 |
| commit | 37d74cb | cb00152 | 707161a |

## Stability across 3 scans

Domains probed in every scan: 9,339.

| Label | Domains |
|---|---|
| stable-working | 8,968 (96.0%) |
| stable-failing | 346 (3.7%) |
| intermittent | 25 (0.3%) |

Stable-failing domains by failure type (last scan):

| Failure | Domains | Proposal category |
|---|---|---|
| advertised, no UDP reply (L0) | 273 (78.9%) | unresponsive endpoint |
| QUIC answers; handshake fails (L1) | 70 (20.2%) | version mismatch / handshake error |
| certificate invalid (L2) | 3 (0.9%) | certificate error |

Stable-failing domains by where the advertisement sits (last scan):

| Where | Domains | No UDP reply (L0) | Handshake fails (L1) | Invalid certificate (L2) | No HTTP/3 response (L3) | Proposal category | Examples |
|---|---|---|---|---|---|---|---|
| the final site advertises h3 | 288 (83.2%) | 238 | 49 | 1 | 0 | by failure type (above) | 11freunde.de, 366999.com, aarems.org, academymarvel.com, accordiespartiti.it, ace-forum.ir |
| only a redirect hop advertises (the final site does not) | 37 (10.7%) | 27 | 10 | 0 | 0 | advertisement on a redirector (our addition) | 404media.co, akf-shop.de, ara.cat, arubacdn.cloud, bobsredmill.com, capitecbank.co.za |
| no working HTTPS site over TCP (TLS error, refused, or redirect to http://) | 21 (6.1%) | 8 | 11 | 2 | 0 | stale advertisement | 182682.xyz, allpanel777.global, ayuve.com, bankinfosecurity.com, ettehadkhabar.ir, fbcdn.com |

Intermittent domains (25): audenteseducation.my [works no_response works], bestbuy.com [works works no_response], canada.ca [no_response no_response works], cashmatic.biz [works no_response works], eccee.com [works origin_down no_udp], fontfa.com [works works no_udp], fordbook.ru [no_response works works], gempak99.store [works works no_response], hilton.com [works no_response works], hmgforum.com [no_udp works works], hv.life [no_response no_response works], ladangbokep.com [no_response origin_down works], lavi.cc [no_response works origin_down], lgi-indochina.com [no_response works works], mdsrb.ru [works no_response no_response], metkas.ua [works_challenged works_challenged no_response], peacohost.com [works no_response works], pharmaceuticaljobboard.com [works works no_response], razziwp.com [works works no_response], site123.me [no_udp no_udp works], suster123digital.com [works no_response works], test.com [works_challenged works_challenged handshake_fails], tufishop.com.ua [works works no_response], venuewifi.com [works works no_response], yes2win.fun [works works handshake_fails]

Endpoints probed in every scan: 72,263; stable-working 70,913 (98.1%), stable-failing 1,079 (1.5%), intermittent 271 (0.4%).

## Partial failures

Domains that deliver HTTP/3 on some endpoints but have other advertised endpoints that fail (below L4, origin not down). A client may be sent to a failing one.

| Scan | Partially failing domains (share of domains not failing) |
|---|---|
| scan1 | 99 (1.1%) |
| scan2 | 98 (1.1%) |
| scan3 | 130 (1.4%) |

Partially failing in every scan: 75.

What fails (scan3):

| Pattern | Domains |
|---|---|
| some addresses fail within a family and signal | 106 |
| a whole address family fails (e.g. all IPv6) | 22 |
| all endpoints from one signal fail | 2 |

Failing endpoints of these domains by level: L0 122, L1 57, L3 166. Median share of a domain's endpoints that fail: 25%.

## Then and now: per-target rates

Target = (address, domain) pair, per advertisement source, as in the 2021 and 2023 studies. Handshake = handshake completed (certificate not checked). Response = any HTTP/3 response (2023 used HEAD, we use GET). "No challenge" also counts bot challenges as errors, as both studies did.

| When | Source | Handshake, Alt-Svc | Handshake, HTTPS record | Response, Alt-Svc (all / no challenge) | Response, HTTPS record | Response, HTTPS record, no challenge |
|---|---|---|---|---|---|---|
| 2021 | Zirngibl et al., IMC '21, Sec. 5 / Table 4 (calendar week 18, drafts 29-34) | ~85% | ~77% | - | - | - |
| 2023 | Zirngibl et al., WTMC '23, Sec. 4.3 / Table 5 (Feb-Mar 2023, HTTP HEAD) | - | 93.64% | - | 87.01% | - |
| 2026-10-25 | ours, scan1 (42,399 Alt-Svc / 31,211 HTTPS-record targets) | 98.1% | 99.0% | 97.9% / 89.8% | 97.8% | 88.4% |
| 2026-10-26 | ours, scan2 (42,401 Alt-Svc / 31,343 HTTPS-record targets) | 98.1% | 99.0% | 97.9% / 88.9% | 97.7% | 88.1% |
| 2026-10-27 | ours, scan3 (42,327 Alt-Svc / 31,307 HTTPS-record targets) | 98.1% | 99.0% | 97.8% / 88.6% | 97.5% | 87.5% |

Caveats: different populations (Internet-wide lists per IP and domain in 2021/2023, a Tranco sample here), draft QUIC in 2021, HEAD vs GET. Compare direction and size, not exact values.

## Stable failures by popularity tier

| Popularity tier | Domains in every scan | Stable-failing |
|---|---|---|
| top10k | 2,822 | 83 (2.9%) |
| 10k-100k | 3,081 | 124 (4.0%) |
| 100k-1m | 3,436 | 139 (4.0%) |

## Stable failures by advertising signal

| Advertising signal | Domains in every scan | Stable-failing |
|---|---|---|
| both | 5,589 | 23 (0.4%) |
| altsvc_only | 3,555 | 294 (8.3%) |
| https_rr_only | 195 | 29 (14.9%) |

## IPv4 vs IPv6 (scan3)

| Domains | Count |
|---|---|
| both work | 6,547 |
| one family probed | 2,688 |
| both fail | 135 |
| IPv4 only works | 15 |
| IPv6 only works | 12 |

Examples: 5671234.xyz, bdlrtb.com, canada.ca, dropbox.com, dropboxapi.com, ecomdata.de, galaxydata.ru, getdropbox.com, gogreenshop.xyz, greenjobs.de, indonesiaku.space, ionic.pl, kurocore.com, ladangbokep.com, looti.net, luticlip.com, nadeko.net, play-stream.tech, poynter.org, sexwabs.com

## Alt-Svc vs HTTPS record (scan3)

Domains with probed endpoints from both signals:

| Which endpoints work | Domains |
|---|---|
| both work | 5,588 |
| both fail | 26 |
| Alt-Svc endpoints only | 2 |
| HTTPS-record endpoints only | 2 |

Advertisement disagreement flags: h3 port differs on 0 domains, h3 only in one signal on 0. Examples of different outcomes: 5671234.xyz, ligapokemon.com.br, omupelangi.com, whalebone.io

## Advertisement findings (scan3)

| Finding | Domains | Proposal category |
|---|---|---|
| draft ALPN token (h3-29, h3-27, ...) | 936 | stale advertisement |
| Google QUIC token (h3-Q050, ...) | 51 | stale advertisement |
| no plain h3, only draft or gQUIC tokens | 3 | stale advertisement |
| malformed Alt-Svc value | 11 | malformed advertisement |
| HTTPS record in AliasMode | 1 |  |
| HTTPS address hints differ from DNS | 3 | stale advertisement |
| only hints, no A/AAAA | 1 | malformed advertisement |

## Providers

No AS data for 20261027: run scripts/fetch_asdata.sh 20261027.

HTTP/2 `Server` header of stable-failing domains (share of all domains with that header):

| Server | Stable-failing | All domains | Rate |
|---|---|---|---|
| - | 108 | 984 | 11.0% |
| cloudflare | 68 | 6485 | 1.0% |
| LiteSpeed | 57 | 269 | 21.2% |
| nginx | 49 | 399 | 12.3% |
| Caddy | 14 | 26 | 53.8% |
| Apache | 6 | 101 | 5.9% |
| openresty | 4 | 38 | 10.5% |
| volt-adc | 4 | 4 | 100.0% |
| ddos-guard | 3 | 8 | 37.5% |
| AkamaiGHost | 3 | 47 | 6.4% |
| myracloud | 3 | 3 | 100.0% |
| aruba-proxy | 2 | 7 | 28.6% |

## Caveats for reading these tables

- Network rates on small counts (a few domains) are anecdotes, not rates.
- A network where every advertising domain fails can be a path effect rather than a server problem: e.g. national filtering of QUIC/UDP on the way to some countries' networks. Check those from a second vantage point before calling them site failures.
- The `Server` header comes from the HTTP/2 baseline, which can be a CDN or proxy in front of the HTTP/3 endpoint.
- A domain counts once per network it has endpoints in, so network rows can overlap.
