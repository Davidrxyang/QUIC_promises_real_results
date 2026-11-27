# Cross-scan analysis

Control domains excluded. A domain's outcome is the best level any of its probed endpoints reaches; bot filtering and origins that are down over both protocols are kept apart from HTTP/3 failures.

## Outcomes per scan

| Outcome | scan1 | scan2 | scan3 |
|---|---|---|---|
| HTTP/3 works fully (L5) | 8,541 (85.5%) | 8,409 (84.1%) | 8,362 (83.6%) |
| HTTP/3 answers like HTTP/2, but both got a bot-filter page (L5) | 780 (7.8%) | 830 (8.3%) | 934 (9.3%) |
| HTTP/3 answers; differs only through bot filtering (L4) | 219 (2.2%) | 297 (3.0%) | 234 (2.3%) |
| HTTP/3 answers; differs otherwise (L4) | 31 (0.3%) | 37 (0.4%) | 49 (0.5%) |
| handshake ok; origin down over both protocols (L3) | 44 (0.4%) | 48 (0.5%) | 52 (0.5%) |
| handshake ok; no HTTP/3 response (L3) | 7 (0.1%) | 9 (0.1%) | 8 (0.1%) |
| certificate invalid (L2) | 3 (0.0%) | 3 (0.0%) | 3 (0.0%) |
| QUIC answers; handshake fails (L1) | 73 (0.7%) | 72 (0.7%) | 75 (0.7%) |
| advertised, no UDP reply (L0) | 288 (2.9%) | 289 (2.9%) | 291 (2.9%) |
| **failing (L0-L3, not origin down)** | 371 (3.7%) | 373 (3.7%) | 377 (3.8%) |
| - failing, the final site advertises h3 | 312 (3.1%) | 314 (3.1%) | 315 (3.1%) |
| - failing, only a redirect hop advertises (the final site does not) | 37 (0.4%) | 37 (0.4%) | 39 (0.4%) |
| - failing, no working HTTPS site over TCP (TLS error, refused, or redirect to http://) | 22 (0.2%) | 22 (0.2%) | 23 (0.2%) |
| domains probed | 9,986 | 9,994 | 10,008 |
| domains whose final site advertises h3 | 9,393 | 9,400 | 9,406 |
| **failing, share of those** | 312 (3.3%) | 314 (3.3%) | 315 (3.3%) |
| scan started (UTC) | 2026-10-25T02:26 | 2026-10-26T13:30 | 2026-10-27T17:15 |
| commit | 37d74cb | cb00152 | 707161a |

## Stability across 3 scans

Domains probed in every scan: 9,948.

| Label | Domains |
|---|---|
| stable-working | 9,566 (96.2%) |
| stable-failing | 357 (3.6%) |
| intermittent | 25 (0.3%) |

Stable-failing domains by failure type (last scan):

| Failure | Domains | Proposal category |
|---|---|---|
| advertised, no UDP reply (L0) | 282 (79.0%) | unresponsive endpoint |
| QUIC answers; handshake fails (L1) | 72 (20.2%) | version mismatch / handshake error |
| certificate invalid (L2) | 3 (0.8%) | certificate error |

Stable-failing domains by where the advertisement sits (last scan):

| Where | Domains | No UDP reply (L0) | Handshake fails (L1) | Invalid certificate (L2) | No HTTP/3 response (L3) | Proposal category | Examples |
|---|---|---|---|---|---|---|---|
| the final site advertises h3 | 298 (83.5%) | 246 | 51 | 1 | 0 | by failure type (above) | 11freunde.de, 366999.com, aarems.org, academymarvel.com, accordiespartiti.it, ace-forum.ir |
| only a redirect hop advertises (the final site does not) | 38 (10.6%) | 28 | 10 | 0 | 0 | advertisement on a redirector (our addition) | 404media.co, akf-shop.de, ara.cat, arubacdn.cloud, bobsredmill.com, capitecbank.co.za |
| no working HTTPS site over TCP (TLS error, refused, or redirect to http://) | 21 (5.9%) | 8 | 11 | 2 | 0 | stale advertisement | 182682.xyz, allpanel777.global, ayuve.com, bankinfosecurity.com, ettehadkhabar.ir, fbcdn.com |

Intermittent domains (25): audenteseducation.my [works no_response works], bestbuy.com [works works no_response], canada.ca [no_response no_response works], cashmatic.biz [works no_response works], eccee.com [works origin_down no_udp], fontfa.com [works works no_udp], fordbook.ru [no_response works works], gempak99.store [works works no_response], hilton.com [works no_response works], hmgforum.com [no_udp works works], hv.life [no_response no_response works], ladangbokep.com [no_response origin_down works], lavi.cc [no_response works origin_down], lgi-indochina.com [no_response works works], mdsrb.ru [works no_response no_response], metkas.ua [works_challenged works_challenged no_response], peacohost.com [works no_response works], pharmaceuticaljobboard.com [works works no_response], razziwp.com [works works no_response], site123.me [no_udp no_udp works], suster123digital.com [works no_response works], test.com [works_challenged works_challenged handshake_fails], tufishop.com.ua [works works no_response], venuewifi.com [works works no_response], yes2win.fun [works works handshake_fails]

Endpoints probed in every scan: 76,307; stable-working 74,923 (98.2%), stable-failing 1,100 (1.4%), intermittent 284 (0.4%).

## Partial failures

Domains that deliver HTTP/3 on some endpoints but have other advertised endpoints that fail (below L4, origin not down). A client may be sent to a failing one.

| Scan | Partially failing domains (share of domains not failing) |
|---|---|
| scan1 | 105 (1.1%) |
| scan2 | 102 (1.1%) |
| scan3 | 136 (1.4%) |

Partially failing in every scan: 79.

What fails (scan3):

| Pattern | Domains |
|---|---|
| some addresses fail within a family and signal | 112 |
| a whole address family fails (e.g. all IPv6) | 22 |
| all endpoints from one signal fail | 2 |

Failing endpoints of these domains by level: L0 129, L1 57, L3 169. Median share of a domain's endpoints that fail: 25%.

## Then and now: per-target rates

Target = (address, domain) pair, per advertisement source, as in the 2021 and 2023 studies. Handshake = handshake completed (certificate not checked). Response = any HTTP/3 response (2023 used HEAD, we use GET). "No challenge" also counts bot challenges as errors, as both studies did.

| When | Source | Handshake, Alt-Svc | Handshake, HTTPS record | Response, Alt-Svc (all / no challenge) | Response, HTTPS record | Response, HTTPS record, no challenge |
|---|---|---|---|---|---|---|
| 2021 | Zirngibl et al., IMC '21, Sec. 5 / Table 4 (calendar week 18, drafts 29-34) | ~85% | ~77% | - | - | - |
| 2023 | Zirngibl et al., WTMC '23, Sec. 4.3 / Table 5 (Feb-Mar 2023, HTTP HEAD) | - | 93.64% | - | 87.01% | - |
| 2026-10-25 | ours, scan1 (44,878 Alt-Svc / 33,102 HTTPS-record targets) | 98.1% | 99.1% | 97.9% / 90.3% | 97.9% | 89.0% |
| 2026-10-26 | ours, scan2 (44,885 Alt-Svc / 33,242 HTTPS-record targets) | 98.1% | 99.1% | 98.0% / 89.4% | 97.7% | 88.7% |
| 2026-10-27 | ours, scan3 (44,812 Alt-Svc / 33,206 HTTPS-record targets) | 98.2% | 99.1% | 97.9% / 89.1% | 97.6% | 88.1% |

Caveats: different populations (Internet-wide lists per IP and domain in 2021/2023, a Tranco sample here), draft QUIC in 2021, HEAD vs GET. Compare direction and size, not exact values.

## Stable failures by popularity tier

| Popularity tier | Domains in every scan | Stable-failing |
|---|---|---|
| top10k | 2,934 | 88 (3.0%) |
| 10k-100k | 3,177 | 129 (4.1%) |
| 100k-1m | 3,837 | 140 (3.6%) |

## Stable failures by advertising signal

| Advertising signal | Domains in every scan | Stable-failing |
|---|---|---|
| both | 6,034 | 23 (0.4%) |
| altsvc_only | 3,714 | 304 (8.2%) |
| https_rr_only | 200 | 30 (15.0%) |

## IPv4 vs IPv6 (scan3)

| Domains | Count |
|---|---|
| both work | 7,066 |
| one family probed | 2,777 |
| both fail | 138 |
| IPv4 only works | 15 |
| IPv6 only works | 12 |

Examples: 5671234.xyz, bdlrtb.com, canada.ca, dropbox.com, dropboxapi.com, ecomdata.de, galaxydata.ru, getdropbox.com, gogreenshop.xyz, greenjobs.de, indonesiaku.space, ionic.pl, kurocore.com, ladangbokep.com, looti.net, luticlip.com, nadeko.net, play-stream.tech, poynter.org, sexwabs.com

## Alt-Svc vs HTTPS record (scan3)

Domains with probed endpoints from both signals:

| Which endpoints work | Domains |
|---|---|
| both work | 6,034 |
| both fail | 26 |
| Alt-Svc endpoints only | 2 |
| HTTPS-record endpoints only | 2 |

Advertisement disagreement flags: h3 port differs on 0 domains, h3 only in one signal on 0. Examples of different outcomes: 5671234.xyz, ligapokemon.com.br, omupelangi.com, whalebone.io

## Advertisement findings (scan3)

| Finding | Domains | Proposal category |
|---|---|---|
| draft ALPN token (h3-29, h3-27, ...) | 960 | stale advertisement |
| Google QUIC token (h3-Q050, ...) | 55 | stale advertisement |
| no plain h3, only draft or gQUIC tokens | 3 | stale advertisement |
| malformed Alt-Svc value | 12 | malformed advertisement |
| HTTPS record in AliasMode | 1 |  |
| HTTPS address hints differ from DNS | 3 | stale advertisement |
| only hints, no A/AAAA | 1 | malformed advertisement |

## Providers (scan3; routeviews-rv2-20261025-1200.pfx2as.gz, routeviews-rv6-20261025-1200.pfx2as.gz, 20261001.as-org2info.txt.gz)

Networks of the failing endpoints of stable-failing domains:

| Network (origin AS) | Stable-failing domains | Advertising domains there | Rate |
|---|---|---|---|
| AS13335 Cloudflare, Inc. | 58 | 6776 | 0.9% |
| AS16509 Amazon.com, Inc. | 19 | 695 | 2.7% |
| AS24940 Hetzner Online GmbH | 16 | 74 | 21.6% |
| AS14618 Amazon.com, Inc. | 13 | 29 | 44.8% |
| AS48715 Sefroyek Pardaz Engineering PJSC | 13 | 14 | 92.9% |
| AS43754 Asiatech Data Transmission company | 12 | 12 | 100.0% |
| AS16276 OVH SAS | 9 | 42 | 21.4% |
| AS54113 Fastly, Inc. | 9 | 208 | 4.3% |
| AS212216 Netafraz Iranian Ltd. | 8 | 8 | 100.0% |
| AS8075 Microsoft Corporation | 8 | 21 | 38.1% |
| AS20940 Akamai International B.V. | 6 | 325 | 1.8% |
| AS14061 DigitalOcean, LLC | 5 | 10 | 50.0% |
| AS396982 Google LLC | 5 | 407 | 1.2% |
| AS45102 Alibaba (US) Technology Co., Ltd. | 5 | 6 | 83.3% |
| AS61173 Green Web Samaneh Novin PJSC | 4 | 4 | 100.0% |
| AS50340 JSC Selectel | 4 | 7 | 57.1% |
| AS35280 F5 Networks SARL | 4 | 4 | 100.0% |
| AS34309 Link11 GmbH | 3 | 4 | 75.0% |
| AS43515 Google Ireland Limited | 3 | 4 | 75.0% |
| AS210079 EuroByte LLC | 3 | 4 | 75.0% |
| AS201634 Mizban Dade Shetaban Co. (Ltd) | 3 | 3 | 100.0% |
| AS50599 DATASPACE P.S.A. | 3 | 3 | 100.0% |
| AS209242 Cloudflare London, LLC | 3 | 583 | 0.5% |
| AS205275 ROMARG SRL | 3 | 6 | 50.0% |
| AS20546 SOPRADO GmbH | 3 | 3 | 100.0% |

Large networks (100+ advertising domains): stable-failing share

| Network | Advertising domains | Stable-failing |
|---|---|---|
| AS13335 Cloudflare, Inc. | 6,776 | 58 (0.9%) |
| AS16509 Amazon.com, Inc. | 695 | 19 (2.7%) |
| AS209242 Cloudflare London, LLC | 583 | 3 (0.5%) |
| AS396982 Google LLC | 407 | 5 (1.2%) |
| AS20940 Akamai International B.V. | 325 | 6 (1.8%) |
| AS15169 Google LLC | 256 | 0 (0.0%) |
| AS54113 Fastly, Inc. | 208 | 9 (4.3%) |
| AS47583 Hostinger International Limited | 121 | 2 (1.7%) |

HTTP/2 `Server` header of stable-failing domains (share of all domains with that header):

| Server | Stable-failing | All domains | Rate |
|---|---|---|---|
| - | 111 | 1044 | 10.6% |
| cloudflare | 69 | 6948 | 1.0% |
| LiteSpeed | 58 | 272 | 21.3% |
| nginx | 49 | 414 | 11.8% |
| Caddy | 16 | 30 | 53.3% |
| Apache | 7 | 107 | 6.5% |
| openresty | 4 | 41 | 9.8% |
| volt-adc | 4 | 4 | 100.0% |
| ddos-guard | 3 | 8 | 37.5% |
| BitNinja-WafPro | 3 | 9 | 33.3% |
| AkamaiGHost | 3 | 47 | 6.4% |
| myracloud | 3 | 3 | 100.0% |

## Caveats for reading these tables

- Network rates on small counts (a few domains) are anecdotes, not rates.
- A network where every advertising domain fails can be a path effect rather than a server problem: e.g. national filtering of QUIC/UDP on the way to some countries' networks. Check those from a second vantage point before calling them site failures.
- The `Server` header comes from the HTTP/2 baseline, which can be a CDN or proxy in front of the HTTP/3 endpoint.
- A domain counts once per network it has endpoints in, so network rows can overlap.
