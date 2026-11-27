# Diagnosis of breadth1 failures

Rules: `scripts/diagnose.py` (RULES), ordered rules in the paper (Table 10). Evidence: breadth1, recheck from us-east and eu-central a day later (15 s timeout), five repeats of possibly intermittent endpoints, and contrast probes from us-east (TCP+TLS at the same address, aioquic handshake and GET, closed UDP port). Confidence: supported = contrast evidence matches the rule; hypothesized = level and reason only, or evidence that cannot separate causes from outside. No class is confirmed yet (lab or operators).

## Failing domains by cause

15,104 failing domains (breadth1 outcome L0-L3, origin not down). Cause = most common cause among the domain's endpoints at its best level.

| Cause | Domains | Supported | Hypothesized | Persistent | One vantage | Transient |
|---|---|---|---|---|---|---|
| UDP dropped across the whole network (provider policy or national path filtering) | 2,669 (17.7%) | 2,535 | 134 | 2,669 | 0 | 0 |
| advertised, but nothing listens for QUIC (ICMP port unreachable) | 1,366 (9.0%) | 1,362 | 4 | 1,355 | 0 | 11 |
| UDP 443 dropped at the server side (server up over TCP) | 7,784 (51.5%) | 7,585 | 199 | 7,586 | 128 | 70 |
| address does not serve HTTPS at all (stale address) | 90 (0.6%) | 90 | 0 | 89 | 0 | 1 |
| server refuses the QUIC handshake for this name (TLS alert 40/120) | 1,954 (12.9%) | 1,947 | 7 | 1,944 | 0 | 10 |
| QUIC or TLS stack error during the handshake | 371 (2.5%) | 366 | 5 | 370 | 0 | 1 |
| QUIC-unaware load balancing (stateless reset, INVALID_TOKEN, intermittent) | 51 (0.3%) | 48 | 3 | 12 | 16 | 23 |
| handshake starts but stalls | 8 (0.1%) | 0 | 8 | 5 | 0 | 3 |
| no common QUIC version | 1 (0.0%) | 1 | 0 | 1 | 0 | 0 |
| address does not serve this name over TCP either (stale or wrong address) | 277 (1.8%) | 277 | 0 | 277 | 0 | 0 |
| QUIC certificate differs from the valid TCP certificate | 45 (0.3%) | 45 | 0 | 42 | 0 | 3 |
| certificate invalid over TCP too | 8 (0.1%) | 8 | 0 | 8 | 0 | 0 |
| HTTP/1 connection headers forwarded into HTTP/3 | 31 (0.2%) | 31 | 0 | 31 | 0 | 0 |
| HTTP/3 response times out intermittently | 385 (2.5%) | 385 | 0 | 12 | 10 | 363 |
| HTTP/3 never answers after a good handshake | 57 (0.4%) | 57 | 0 | 53 | 4 | 0 |
| HTTP/3 stream or connection error | 7 (0.0%) | 0 | 7 | 6 | 0 | 1 |

Coverage: 14,737 (97.6%) of failing domains have a cause at `supported` or better; 0 (0.0%) unexplained.

Persistence (domain outcome in the recheck): persistent 14,460 (95.7%), transient 486 (3.2%), vantage-dependent 158 (1.0%).

## Where the advertisement sits, by cause (domains)

| Cause | Final site | Redirect hop only | No HTTPS site over TCP |
|---|---|---|---|
| UDP dropped across the whole network (provider policy or national path filtering) | 2,623 | 13 | 33 |
| advertised, but nothing listens for QUIC (ICMP port unreachable) | 1,285 | 48 | 33 |
| UDP 443 dropped at the server side (server up over TCP) | 6,710 | 751 | 323 |
| address does not serve HTTPS at all (stale address) | 83 | 0 | 7 |
| server refuses the QUIC handshake for this name (TLS alert 40/120) | 1,545 | 348 | 61 |
| QUIC or TLS stack error during the handshake | 352 | 8 | 11 |
| QUIC-unaware load balancing (stateless reset, INVALID_TOKEN, intermittent) | 51 | 0 | 0 |
| handshake starts but stalls | 8 | 0 | 0 |
| no common QUIC version | 1 | 0 | 0 |
| address does not serve this name over TCP either (stale or wrong address) | 9 | 2 | 266 |
| QUIC certificate differs from the valid TCP certificate | 43 | 1 | 1 |
| certificate invalid over TCP too | 0 | 0 | 8 |
| HTTP/1 connection headers forwarded into HTTP/3 | 27 | 4 | 0 |
| HTTP/3 response times out intermittently | 366 | 0 | 19 |
| HTTP/3 never answers after a good handshake | 50 | 1 | 6 |
| HTTP/3 stream or connection error | 6 | 0 | 1 |

## Failing endpoints: ladder reason -> cause

54,592 failing endpoints.

| Level and reason | Cause | Confidence | Endpoints |
|---|---|---|---|
| L0 icmp_unreachable | advertised, but nothing listens for QUIC (ICMP port unreachable) | supported | 2,160 |
| L0 icmp_unreachable | UDP dropped across the whole network (provider policy or national path filtering) | supported | 159 |
| L0 icmp_unreachable | address does not serve HTTPS at all (stale address) | supported | 89 |
| L0 icmp_unreachable | advertised, but nothing listens for QUIC (ICMP port unreachable) | hypothesized | 29 |
| L0 timeout | UDP 443 dropped at the server side (server up over TCP) | supported | 19,797 |
| L0 timeout | UDP dropped across the whole network (provider policy or national path filtering) | supported | 3,647 |
| L0 timeout | UDP 443 dropped at the server side (server up over TCP) | hypothesized | 2,368 |
| L0 timeout | address does not serve HTTPS at all (stale address) | supported | 588 |
| L0 timeout | UDP dropped across the whole network (provider policy or national path filtering) | hypothesized | 155 |
| L1 timeout | handshake starts but stalls | hypothesized | 24 |
| L1 tls_alert | server refuses the QUIC handshake for this name (TLS alert 40/120) | supported | 15,949 |
| L1 tls_alert | address does not serve this name over TCP either (stale or wrong address) | supported | 1,443 |
| L1 tls_alert | QUIC or TLS stack error during the handshake | supported | 215 |
| L1 tls_alert | server refuses the QUIC handshake for this name (TLS alert 40/120) | hypothesized | 99 |
| L1 transport_error | QUIC or TLS stack error during the handshake | supported | 468 |
| L1 transport_error | QUIC or TLS stack error during the handshake | hypothesized | 50 |
| L1 transport_error | QUIC-unaware load balancing (stateless reset, INVALID_TOKEN, intermittent) | supported | 46 |
| L2 cert_expired | certificate invalid over TCP too | supported | 56 |
| L2 cert_expired | QUIC certificate differs from the valid TCP certificate | supported | 43 |
| L2 cert_hostname | address does not serve this name over TCP either (stale or wrong address) | supported | 452 |
| L2 cert_hostname | QUIC certificate differs from the valid TCP certificate | supported | 52 |
| L2 cert_hostname | address does not serve this name over TCP either (stale or wrong address) | hypothesized | 6 |
| L2 cert_unknown_authority | certificate invalid over TCP too | supported | 26 |
| L2 cert_unknown_authority | QUIC certificate differs from the valid TCP certificate | supported | 9 |
| L3 http_error | HTTP/3 stream or connection error | hypothesized | 17 |
| L3 stateless_reset | QUIC-unaware load balancing (stateless reset, INVALID_TOKEN, intermittent) | supported | 90 |
| L3 timeout | HTTP/3 response times out intermittently | supported | 5,845 |
| L3 timeout | HTTP/3 never answers after a good handshake | supported | 557 |
| L3 tls_alert | HTTP/3 stream or connection error | hypothesized | 36 |
| L3 transport_error | HTTP/3 stream or connection error | hypothesized | 47 |
| L3 unknown | HTTP/1 connection headers forwarded into HTTP/3 | supported | 58 |

Rows with fewer than 5 endpoints are left out of this table (all are in endpoints.jsonl).

## Details within causes (endpoints, top 6 each)

- **UDP dropped across the whole network (provider policy or national path filtering)**: AS45102 Alibaba (US) Technology Co., Ltd. (US): 407/425 domains fail (1,295); AS43754 Asiatech Data Transmission company (IR): 407/408 domains fail (454); AS212216 Netafraz Iranian Ltd. (IR): 388/389 domains fail (419); AS48715 Sefroyek Pardaz Engineering PJSC (IR): 230/232 domains fail (257); AS60631 Vandad Vira Hooman LLC (IR): 197/198 domains fail (213); AS59441 NOAVARAN SHABAKEH SABZ MEHREGAN (Ltd.) (IR): 135/135 domains fail (148)
- **advertised, but nothing listens for QUIC (ICMP port unreachable)**: TCP up; closed port icmp (1,804); TCP up; closed port silent (356); level and reason only (29)
- **UDP 443 dropped at the server side (server up over TCP)**: no ICMP from the host (19,214); level and reason only (2,368); UDP 443 only (closed port answers ICMP) (583)
- **address does not serve HTTPS at all (stale address)**: TCP timeout (466); TCP tcp (211)
- **server refuses the QUIC handshake for this name (TLS alert 40/120)**: alert 40; TCP up; aioquic refused too (15,445); alert 120; TCP up; aioquic refused too (504); level and reason only (99)
- **QUIC or TLS stack error during the handshake**: NO_ERROR (remote): handshake failed (rem; aioquic fails too (381); alert 70; aioquic fails too (102); alert 80; aioquic fails too (99); level and reason only (50); NO_ERROR (remote): 218:Reject connection; aioquic fails too (47); INVALID_TOKEN (remote) (remote=true); aioquic fails too (24)
- **QUIC-unaware load balancing (stateless reset, INVALID_TOKEN, intermittent)**: stateless reset; intermittent in repeats (55); stateless reset; aioquic succeeded (35); INVALID_TOKEN; aioquic succeeded (31); INVALID_TOKEN; intermittent in repeats (15); level and reason only (4)
- **handshake starts but stalls**: timeout (24); timeout_no_server_initial (2)
- **no common QUIC version**: version negotiation (4)
- **address does not serve this name over TCP either (stale or wrong address)**: QUIC alert 40; TLS over TCP fails too (tls) (1,411); certificate for another name over TCP too (452); QUIC alert 40; TLS over TCP fails too (cert) (20); QUIC alert 80; TLS over TCP fails too (tls) (11); level and reason only (6); QUIC alert 80; TLS over TCP fails too (cert) (1)
- **QUIC certificate differs from the valid TCP certificate**: cert_hostname over QUIC only (52); cert_expired over QUIC only (43); cert_unknown_authority over QUIC only (9)
- **certificate invalid over TCP too**: cert_expired over TCP too (56); cert_unknown_authority over TCP too (26)
- **HTTP/1 connection headers forwarded into HTTP/3**: connection (29); upgrade (19); proxy-connection (8); ?content-security-policy (2)
- **HTTP/3 response times out intermittently**: works again in aioquic, recheck (4,916); works again in recheck (292); works again in repeats, aioquic, recheck (264); works again in repeats, recheck (153); works again in aioquic (124); works again in repeats (58)
- **HTTP/3 never answers after a good handshake**: fails from both vantage points and with aioquic (557)
- **HTTP/3 stream or connection error**: http3: parsing frame failed: PROTOCOL_VIOLATION (r (43); http3: conn unusable: CRYPTO_ERROR 0x150 (remote): (36); H3_INTERNAL_ERROR (remote=true) (10); H3_REQUEST_CANCELLED (remote=true) (4); http3: parsing frame failed: INTERNAL_ERROR (remot (3); H3_GENERAL_PROTOCOL_ERROR (remote=true) (2)
- **measurement artifact**: local error (1)

## Server software by cause (domains, top 4 each)

- UDP dropped across the whole network (provider policy or national path filtering): - 1,244, LiteSpeed 1,159, nginx 100, myracloud 34
- advertised, but nothing listens for QUIC (ICMP port unreachable): - 393, LiteSpeed 311, nginx 271, Caddy 168
- UDP 443 dropped at the server side (server up over TCP): - 2,411, LiteSpeed 1,917, nginx 1,195, cloudflare 581
- address does not serve HTTPS at all (stale address): - 21, LiteSpeed 19, nginx 17, Caddy 13
- server refuses the QUIC handshake for this name (TLS alert 40/120): cloudflare 1,472, nginx 383, - 74, LiteSpeed 15
- QUIC or TLS stack error during the handshake: LiteSpeed 221, - 80, nginx 15, cloudflare 8
- QUIC-unaware load balancing (stateless reset, INVALID_TOKEN, intermittent): nginx 22, hws 13, - 5, us6 4
- handshake starts but stalls: nginx 3, - 3, Caddy 1, LiteSpeed 1
- no common QUIC version: nginx 1
- address does not serve this name over TCP either (stale or wrong address): - 266, cloudflare 6, nginx 2, LiteSpeed 1
- QUIC certificate differs from the valid TCP certificate: nginx 17, noc.org 12, - 5, ddos-guard 3
- certificate invalid over TCP too: - 8
- HTTP/1 connection headers forwarded into HTTP/3: - 15, ArvanCloud 7, cloudflare 5, nginx 2
- HTTP/3 response times out intermittently: cloudflare 253, LiteSpeed 63, - 36, nginx 8
- HTTP/3 never answers after a good handshake: cloudflare 27, LiteSpeed 17, - 8, nginx 2
- HTTP/3 stream or connection error: - 4, Caddy 2, Openresty 1

## Networks with network-wide failure (>= 90% of >= 20 probed domains fail in breadth1)

- AS136170 PT. EXABYTES NETWORK INDONESIA (ID): 26/28 domains fail
- AS201634 Mizban Dade Shetaban Co. (Ltd) (IR): 57/57 domains fail
- AS20546 SOPRADO GmbH (DE): 34/34 domains fail
- AS208161 Pars Shabakeh Azarakhsh LLC (IR): 32/32 domains fail
- AS212216 Netafraz Iranian Ltd. (IR): 388/389 domains fail
- AS212296 Dade Pardazan Fahim Shahin Shahr (Ltd) (IR): 63/63 domains fail
- AS31549 Aria Shatel PJSC (IR): 45/45 domains fail
- AS34619 CIZGI TELEKOMUNIKASYON ANONIM SIRKETI (TR): 45/47 domains fail
- AS35280 F5 Networks SARL (FR): 37/40 domains fail
- AS39572 DataWeb Global Group B.V. (NL): 24/24 domains fail
- AS399250 Name Hero, LLC (US): 34/37 domains fail
- AS43128 Webtasy, d.o.o. (SI): 39/39 domains fail
- AS43754 Asiatech Data Transmission company (IR): 407/408 domains fail
- AS45102 Alibaba (US) Technology Co., Ltd. (US): 407/425 domains fail
- AS45544 SUPERDATA-VN (VN): 45/49 domains fail
- AS48147 Asre Pardazeshe Ettelaate Amin Institute (IR): 34/37 domains fail
- AS48715 Sefroyek Pardaz Engineering PJSC (IR): 230/232 domains fail
- AS49126 IHS Kurumsal Teknoloji Hizmetleri A.S (TR): 66/66 domains fail
- AS54600 PEG TECH INC (US): 35/35 domains fail
- AS5539 SpaceNet AG (DE): 21/23 domains fail
- AS56851 PE Skurykhin Mukola Volodumurovuch (UA): 41/43 domains fail
- AS57497 Faraso Samaneh Pasargad Ltd. (IR): 33/33 domains fail
- AS57724 DDOS-GUARD LTD (RU): 30/32 domains fail
- AS59441 NOAVARAN SHABAKEH SABZ MEHREGAN (Ltd.) (IR): 135/135 domains fail
- AS59623 Zarin Amol Gozar Technology Development  (IR): 31/31 domains fail
- AS60631 Vandad Vira Hooman LLC (IR): 197/198 domains fail
- AS60885 Zengenti Ltd. (GB): 27/27 domains fail
- AS60976 Parsan Lin Co. PJS (IR): 52/53 domains fail
- AS61173 Green Web Samaneh Novin PJSC (IR): 35/38 domains fail
- AS8308 NAUKOWA I AKADEMICKA SIEC KOMPUTEROWA -  (PL): 32/32 domains fail

