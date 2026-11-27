# Then and now: HTTP/3 advertisement and delivery

Ours: breadth1, Tranco top 1M (1,000,000 domains), October 2026, one vantage point (AWS us-east-1). Prior numbers as published (sections in the last column of the second table). Populations and methods differ between studies; compare direction and size.

## 2026 measurements (ours)

| Measure | 2026 (ours) | Compare with |
|---|---|---|
| apex domains with an HTTPS record | 284,698 (28.5%) | Dong (20-27%), Zirngibl 2021 (<= 8%), 2023 (8-17%) |
| - whose HTTPS record lists h3 | 226,495 (79.6%) | Dong (78.42%), Zirngibl 2023 (92%) |
| apex domains whose HTTPS record lists h3 | 226,495 (22.6%) | - |
| - HTTPS record in AliasMode | 121 (0.0%) | Zirngibl 2023 (0.02%) |
| domains answering over TCP whose homepage sends Alt-Svc h3 (any hop) | 331,257 (44.7%) | Trevisan (max 4.8%, HTTPArchive 2020) |
| domains advertising h3 by either signal (probed set) | 378,883 (37.9%) | - |
| Alt-Svc with a draft token (h3-29, ...) | 28,356 (3.8%) | - |
| Alt-Svc with a Google QUIC token | 3,908 (0.5%) | - |
| HTTPS record with a draft token in alpn | 11 (0.0%) | Dong (< 0.01% after May 2023) |

Denominators: all 1,000,000 list domains (895,173 resolve); 741,294 that answered over TCP (robots.txt skips excluded) for Alt-Svc.

## Delivery per target (ours; from breadth.py)

| Source | Targets | Handshake | Any HTTP/3 response | Response, no bot challenge |
|---|---|---|---|---|
| altsvc | 1,371,435 | 97.8% | 97.5% | 84.1% |
| https_rr | 1,112,549 | 98.8% | 96.8% | 85.1% |

## The 2023 Cloudflare case, now

Zirngibl 2023: 23.0k domains with HTTPS records from Cloudflare name servers, hosted outside Cloudflare, alpn h3,h3-29,h2, QUIC timeouts. We have no NS records; closest view: domains whose HTTPS record lists h3 and whose HTTPS-record endpoints are all outside Cloudflare (AS13335, AS209242).

| Group | Domains | Failing (L0-L3) |
|---|---|---|
| HTTPS record lists h3, all its endpoints in Cloudflare | 191,560 | 3,959 (2.1%) |
| HTTPS record lists h3, all its endpoints outside Cloudflare | 1,598 | 184 (11.5%) |
| - of those, alpn still has h3,h3-29,h2 (the 2023 signature) | 9 | 1 (11.1%) |

ALPN sets outside Cloudflare (top 8): `h2,h3` 1,528; `h2,h3,http/1.1` 44; `h3` 15; `h2,h3,h3-29` 6; `h2,h3,h3-32` 2; `h2,h3,h3-27,h3-29` 2; `h2,h3,h3-29,http/1.1` 1

## Prior numbers (as published)

| When | Study | Measure | Value | Where |
|---|---|---|---|---|
| 2020 | Trevisan et al. 2021 | homepages announcing h3 via Alt-Svc (HTTPArchive) | max 4.8% (Oct 2020); 14,707 sites after Cloudflare's rollback (Dec 2020) | Sec. IV |
| 2021 | Zirngibl et al. IMC '21 | top-list domains with an HTTPS record | up to 8% (Mar-May 2021) | Sec. 4, Fig. 3 |
| 2021 | Zirngibl et al. IMC '21 | handshake success, Alt-Svc / HTTPS-record targets | ~85% / ~77% (calendar week 18) | Sec. 5, Table 4 |
| 2023 | Zirngibl et al. WTMC '23 | top-1M domains with an HTTPS record | Alexa 14.7%, Majestic 16.9%, Umbrella 8.1% (Feb-Mar 2023) | Sec. 4.1 |
| 2023 | Zirngibl et al. WTMC '23 | HTTPS records with h3 in alpn (all >400M domains scanned) | 9.72M of 10.56M (92%) | Table 3 |
| 2023 | Zirngibl et al. WTMC '23 | HTTPS-record targets: QUIC handshake / HTTP HEAD success | 93.64% / 87.01% | Sec. 4.3, Table 5 |
| 2023 | Zirngibl et al. WTMC '23 | Cloudflare-NS domains hosted elsewhere, alpn h3,h3-29,h2, QUIC timeouts | 23.0k domains in >1.3k ASes | Sec. 4.3 |
| 2021-26 | Kempf et al. IMC '26 | addresses with a successful QUIC handshake, IPv4 (ASes) | 246,111 (4,426) Apr 2021 -> 1,509,735 (10,898) Feb 2026 | Sec. 5.2, Fig. 2 |
| 2021-26 | Kempf et al. IMC '26 | addresses with a successful QUIC handshake, IPv6 (ASes) | 89,605 (540) -> 4,785,067 (3,494) | Sec. 5.2, Fig. 2 |
| 2023-24 | Dong et al. 2024 | Tranco 1M apex domains with an HTTPS record | 20-27% (May 2023 - Mar 2024) | Sec. 4.2.1, Fig. 2 |
| 2023-24 | Dong et al. 2024 | apex domains with HTTPS records that list h3 (overlapping set) | 78.42% (daily average) | Table 8 |
| 2023-24 | Dong et al. 2024 | h3-29 in alpn after Cloudflare dropped it (31 May 2023) | < 0.01% | Table 8 |

