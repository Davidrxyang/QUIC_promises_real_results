# Breadth scan: breadth1

Control domains excluded. Definitions as in analyze.py: a domain's outcome is the best level any of its probed endpoints reaches; one scan, so no stability labels.

## Funnel

Domains whose robots.txt disallows their page were not requested, so only their HTTPS records were seen; adoption is also given without them.

| Step | Domains |
|---|---|
| targets | 1,000,000 |
| disallowed by robots.txt (no HTTP/2 or HTTP/3 request) | 59,214 (5.9%) |
| HTTPS baseline over TCP works | 741,294 (74.1%) |
| advertise h3 (Alt-Svc or HTTPS record) | 378,883 (37.9%) |
| advertise h3, robots.txt-disallowed domains left out | 344,654 (36.6%) |
| - disallowed by robots.txt, HTTPS record advertises h3 (not probed) | 34,229 |
| - both signals | 209,243 (55.2%) |
| - Alt-Svc only | 128,793 (34.0%) |
| - HTTPS record only | 40,847 (10.8%) |
| at least one endpoint probed | 345,213 (91.1%) |

## Outcomes (domains)

| Outcome | Domains | Proposal category |
|---|---|---|
| HTTP/3 works fully (L5) | 263,798 (76.4%) |  |
| HTTP/3 answers like HTTP/2, but both got a bot-filter page (L5) | 49,045 (14.2%) |  |
| HTTP/3 answers; differs only through bot filtering (L4) | 11,640 (3.4%) |  |
| HTTP/3 answers; differs otherwise (L4) | 3,191 (0.9%) | application-layer error |
| handshake ok; origin down over both protocols (L3) | 2,435 (0.7%) |  |
| handshake ok; no HTTP/3 response (L3) | 514 (0.1%) | application-layer error |
| certificate invalid (L2) | 110 (0.0%) | certificate error |
| QUIC answers; handshake fails (L1) | 2,571 (0.7%) | version mismatch / handshake error |
| advertised, no UDP reply (L0) | 11,909 (3.4%) | unresponsive endpoint |
| **failing (L0-L3, not origin down)** | 15,104 (4.4%) |  |
| - failing, the final site advertises h3 | 13,159 (3.8%) |  |
| - failing, only a redirect hop advertises (the final site does not) | 1,176 (0.3%) | advertisement on a redirector (our addition) |
| - failing, no working HTTPS site over TCP (TLS error, refused, or redirect to http://) | 769 (0.2%) | stale advertisement |
| domains whose final site advertises h3 | 326,169 |  |
| **failing, share of those** | 13,159 (4.0%) |  |

## Adoption and failure by rank

Wilson 95% intervals in brackets. Adoption among domains not disallowed by robots.txt; failure rate among domains with a probed endpoint.

| Rank | Targets | Disallowed by robots.txt | Advertise h3 | Probed | Failing |
|---|---|---|---|---|---|
| 1-1,000 | 1,000 | 60 (6.0%) | 29.1% [26.3, 32.1] | 277 | 2.9% [1.5, 5.6] |
| 1,001-10,000 | 9,000 | 297 (3.3%) | 29.5% [28.5, 30.4] | 2,579 | 3.3% [2.7, 4.1] |
| 10,001-30,000 | 20,000 | 621 (3.1%) | 27.8% [27.2, 28.5] | 5,418 | 3.7% [3.2, 4.2] |
| 30,001-100,000 | 70,000 | 2,180 (3.1%) | 31.7% [31.4, 32.1] | 21,571 | 4.4% [4.1, 4.6] |
| 100,001-300,000 | 200,000 | 6,555 (3.3%) | 34.4% [34.2, 34.7] | 66,757 | 4.0% [3.9, 4.2] |
| 300,001-1,000,000 | 700,000 | 49,501 (7.1%) | 38.2% [38.0, 38.3] | 248,611 | 4.5% [4.4, 4.6] |

## Failure by advertising signal

| Signal | Probed | Failing |
|---|---|---|
| both | 209,243 | 0.6% [0.6, 0.7] |
| altsvc_only | 128,691 | 9.9% [9.8, 10.1] |
| https_rr_only | 7,279 | 13.2% [12.4, 14.0] |

## Failure by HTTP/2 Server header (30+ probed domains)

| Server | Probed | Failing |
|---|---|---|
| cloudflare | 263,133 | 0.9% [0.9, 1.0] |
| - | 26,600 | 17.2% [16.7, 17.6] |
| LiteSpeed | 18,150 | 20.5% [19.9, 21.1] |
| nginx | 9,649 | 21.1% [20.3, 21.9] |
| hcdn | 4,637 | 0.1% [0.1, 0.3] |
| AmazonS3 | 2,628 | 1.2% [0.9, 1.7] |
| Apache | 2,442 | 13.8% [12.5, 15.2] |
| Sucuri | 2,133 | 0.1% [0.0, 0.4] |
| CloudFront | 1,366 | 1.7% [1.1, 2.5] |
| Google Frontend | 1,230 | 2.4% [1.6, 3.4] |
| openresty | 1,223 | 12.5% [10.8, 14.5] |
| Caddy | 1,110 | 59.1% [56.2, 62.0] |
| Framer | 982 | 0.8% [0.4, 1.6] |
| aruba-proxy | 694 | 3.0% [2.0, 4.6] |
| gws | 662 | 1.8% [1.0, 3.1] |
| BitNinja-WafPro | 644 | 29.3% [26.0, 33.0] |
| AkamaiGHost | 486 | 9.5% [7.2, 12.4] |
| istio-envoy | 431 | 0.7% [0.2, 2.0] |
| Vercel | 407 | 7.6% [5.4, 10.6] |
| cloudfront | 389 | 0.0% [0.0, 1.0] |
| Pepyaka | 362 | 0.3% [0.0, 1.5] |
| ESF | 318 | 0.3% [0.1, 1.8] |
| Microsoft-IIS | 314 | 10.5% [7.6, 14.4] |
| UploadServer | 265 | 1.1% [0.4, 3.3] |
| envoy | 242 | 4.1% [2.3, 7.4] |

## Networks (routeviews-rv2-20261028-1200.pfx2as.gz, routeviews-rv6-20261028-1200.pfx2as.gz, 20261001.as-org2info.txt.gz)

Networks of the failing endpoints of failing domains:

| Network (origin AS) | Failing domains | Probed domains there | Rate |
|---|---|---|---|
| AS13335 Cloudflare, Inc. | 2,251 | 259,074 | 0.9% |
| AS24940 Hetzner Online GmbH | 867 | 3,309 | 26.2% |
| AS16509 Amazon.com, Inc. | 840 | 12,669 | 6.6% |
| AS16276 OVH SAS | 422 | 1,750 | 24.1% |
| AS43754 Asiatech Data Transmission company | 407 | 408 | 99.8% |
| AS45102 Alibaba (US) Technology Co., Ltd. | 406 | 425 | 95.5% |
| AS212216 Netafraz Iranian Ltd. | 388 | 389 | 99.7% |
| AS14061 DigitalOcean, LLC | 349 | 691 | 50.5% |
| AS14618 Amazon.com, Inc. | 349 | 711 | 49.1% |
| AS63949 Akamai Technologies, Inc. | 319 | 523 | 61.0% |
| AS8075 Microsoft Corporation | 292 | 371 | 78.7% |
| AS47583 Hostinger International Limited | 254 | 8,030 | 3.2% |
| AS48715 Sefroyek Pardaz Engineering PJSC | 230 | 232 | 99.1% |
| AS60631 Vandad Vira Hooman LLC | 197 | 198 | 99.5% |
| AS54113 Fastly, Inc. | 149 | 2,456 | 6.1% |
| AS8560 IONOS SE | 148 | 257 | 57.6% |
| AS59441 NOAVARAN SHABAKEH SABZ MEHREGAN (Ltd.) | 135 | 135 | 100.0% |
| AS52148 Enix Ltd | 129 | 167 | 77.2% |
| AS205275 ROMARG SRL | 128 | 223 | 57.4% |
| AS209242 Cloudflare London, LLC | 124 | 18,741 | 0.7% |
| AS50340 JSC Selectel | 108 | 171 | 63.2% |
| AS396982 Google LLC | 95 | 6,488 | 1.5% |
| AS20473 The Constant Company, LLC | 94 | 262 | 35.9% |
| AS51167 Contabo GmbH | 81 | 206 | 39.3% |
| AS32244 Liquid Web, L.L.C | 77 | 125 | 61.6% |
| AS42807 CIZGI TELEKOMUNIKASYON ANONIM SIRKETI | 75 | 86 | 87.2% |
| AS31898 Oracle Corporation | 72 | 148 | 48.6% |
| AS210079 EuroByte LLC | 71 | 80 | 88.8% |
| AS49126 IHS Kurumsal Teknoloji Hizmetleri A.S | 66 | 66 | 100.0% |
| AS53667 FranTech Solutions | 64 | 72 | 88.9% |

## Then and now: per-target rates

| When | Source | Handshake, Alt-Svc | Handshake, HTTPS record | Response, Alt-Svc (all / no challenge) | Response, HTTPS record | Response, HTTPS record, no challenge |
|---|---|---|---|---|---|---|
| 2021 | Zirngibl et al., IMC '21, Sec. 5 / Table 4 (calendar week 18, drafts 29-34) | ~85% | ~77% | - | - | - |
| 2023 | Zirngibl et al., WTMC '23, Sec. 4.3 / Table 5 (Feb-Mar 2023, HTTP HEAD) | - | 93.64% | - | 87.01% | - |
| 2026-10-28 | ours, breadth1 (1,371,435 Alt-Svc / 1,112,549 HTTPS-record targets) | 97.8% | 98.8% | 97.5% / 84.1% | 96.8% | 85.1% |
