# Where UDP 443 is lost (L0 localization)

Input: `data/diag-nov/diag.jsonl`. 9,637 addresses with an L0 endpoint that still fails; 9,637 traced. Margin 2 hops. Rules in `scripts/l0_locate.py`.

## Location (addresses)

| Group | Location | Addresses |
|---|---|---|
| server side | host_rejects_443 | 1,380 (14.3%) |
| server side | dropped_at_host | 51 (0.5%) |
| server side | dropped_in_dst_network | 142 (1.5%) |
| network side | dropped_in_transit | 410 (4.3%) |
| network side | dropped_on_path | 892 (9.3%) |
| not 443-specific / inconclusive | both_stop_in_dst_network | 1,899 (19.7%) |
| not 443-specific / inconclusive | both_stop_in_transit | 3,088 (32.0%) |
| not 443-specific / inconclusive | both_stop | 1,262 (13.1%) |
| not 443-specific / inconclusive | no_icmp | 513 (5.3%) |

Groups: server side 1,573 (16.3%), network side 1,302 (13.5%), not 443-specific / inconclusive 6,762 (70.2%).

TCP 443 answers at the same address (server up): server side 1,470/1,573, network side 1,183/1,302, not 443-specific / inconclusive 5,908/6,762.

## By the October framework class

| October class | server side | network side | not 443-specific / inconclusive |
|---|---|---|---|
| 1 dropped at the server side | 318 | 887 | 5,219 |
| 2 network-wide | 63 | 323 | 1,032 |
| 3 nothing listens | 1,104 | 30 | 118 |
| 4 host not serving | 53 | 55 | 356 |
| - | 8 | 2 | 16 |
| quic_stack_error | 16 | 1 | 6 |
| h3_timeout_intermittent | 4 | 1 | 4 |
| edge_refuses | 1 | 2 | 4 |
| split_tls | 3 | 1 | 1 |
| h3_error | 1 | 0 | 2 |
| name_not_served | 0 | 0 | 3 |
| load_balancing | 1 | 0 | 1 |
| version_mismatch | 1 | 0 | 0 |

## Destination networks (top 15 by traced addresses)

| Network | Addresses | server side | network side | not 443-specific / inconclusive |
|---|---|---|---|---|
| AS16509 Amazon.com, Inc. | 801 | 5 | 19 | 777 |
| AS24940 Hetzner Online GmbH | 730 | 155 | 13 | 562 |
| AS16276 OVH SAS | 342 | 122 | 2 | 218 |
| AS14618 Amazon.com, Inc. | 311 | 7 | 12 | 292 |
| AS63949 Akamai Technologies, Inc. | 223 | 40 | 1 | 182 |
| AS14061 DigitalOcean, LLC | 208 | 35 | 60 | 113 |
| AS212216 Netafraz Iranian Ltd. | 205 | 1 | 42 | 162 |
| AS8075 Microsoft Corporation | 165 | 26 | 7 | 132 |
| AS8560 IONOS SE | 163 | 2 | 60 | 101 |
| AS43754 Asiatech Data Transmission company | 145 | 6 | 16 | 123 |
| AS13335 Cloudflare, Inc. | 131 | 3 | 9 | 119 |
| AS60631 Vandad Vira Hooman LLC | 123 | 1 | 13 | 109 |
| AS59441 NOAVARAN SHABAKEH SABZ MEHREGAN (Ltd.) | 97 | 3 | 76 | 18 |
| AS396982 Google LLC | 89 | 0 | 13 | 76 |
| AS45102 Alibaba (US) Technology Co., Ltd. | 89 | 0 | 14 | 75 |

Transit networks where 443 is dropped (AS of the next router the closed-port trace shows): AS6453 TATA COMMUNICATIONS (AMERICA) INC 59; AS16509 Amazon.com, Inc. 55; AS5405 Inter.link GmbH 53; AS1273 Vodafone Group PLC 52; AS1299 Arelion Sweden AB 47; AS7578 GSL Networks Pty LTD 27; AS3257 GTT Communications Inc. 25; AS13335 Cloudflare, Inc. 13; AS3356 Level 3 Parent, LLC 12; AS174 Cogent Communications, LLC 10.

## Server software (HTTP/2 Server header, top 10)

| Server | Addresses | server side | network side | not 443-specific / inconclusive |
|---|---|---|---|---|
| - | 4,241 | 662 | 557 | 3,022 |
| LiteSpeed | 2,159 | 264 | 373 | 1,522 |
| nginx | 1,179 | 262 | 142 | 775 |
| Caddy | 558 | 153 | 43 | 362 |
| cloudflare | 518 | 61 | 59 | 398 |
| Apache | 215 | 34 | 16 | 165 |
| BitNinja-WafPro | 112 | 38 | 9 | 65 |
| openresty | 39 | 7 | 6 | 26 |
| ddos-guard | 36 | 2 | 2 | 32 |
| gws | 31 | 0 | 7 | 24 |

## Forced version negotiation (QUIC targets)

Does any QUIC stack answer a 1,200-byte datagram with an unknown version at the endpoint (vn), or is it silent, or does ICMP come back?

| Level today | icmp | silent | vn |
|---|---|---|---|
| L0 | 2,452 | 19,970 | 2,008 |
| L1 | 1 | 134 | 10,871 |

L0 addresses where version negotiation answers although our handshake got nothing: server side 26, network side 170, not 443-specific / inconclusive 726.

## Handshake without SNI (L1 endpoints)

Completes without SNI but fails with the name: the server refuses the name, not QUIC.

| Today's reason | No-SNI completes | No-SNI fails |
|---|---|---|
| tls_alert | 319 | 10,182 |
| transport_error | 53 | 438 |
| timeout | 2 | 8 |
| timeout_no_server_initial | 0 | 2 |
| version_negotiation | 0 | 2 |

