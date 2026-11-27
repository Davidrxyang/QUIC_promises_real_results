# Diagnosis of TUM 2021 (system test) failures

Rules: `scripts/diagnose.py` (RULES), ordered rules in the paper (Table 10). Evidence: breadth1, recheck from us-east and eu-central a day later (15 s timeout), five repeats of possibly intermittent endpoints, and contrast probes from us-east (TCP+TLS at the same address, aioquic handshake and GET, closed UDP port). Confidence: supported = contrast evidence matches the rule; hypothesized = level and reason only, or evidence that cannot separate causes from outside. No class is confirmed yet (lab or operators).

## Failing domains by cause

7,970 failing domains (breadth1 outcome L0-L3, origin not down). Cause = most common cause among the domain's endpoints at its best level.

| Cause | Domains | Supported | Hypothesized | Persistent | One vantage | Transient |
|---|---|---|---|---|---|---|
| UDP dropped across the whole network (provider policy or national path filtering) | 99 (1.2%) | 5 | 94 | 0 | 0 | 0 |
| advertised, but nothing listens for QUIC (ICMP port unreachable) | 257 (3.2%) | 34 | 223 | 0 | 0 | 0 |
| UDP 443 dropped at the server side (server up over TCP) | 315 (4.0%) | 31 | 284 | 0 | 0 | 0 |
| address does not serve HTTPS at all (stale address) | 2,601 (32.6%) | 2,601 | 0 | 0 | 0 | 0 |
| server refuses the QUIC handshake for this name (TLS alert 40/120) | 356 (4.5%) | 356 | 0 | 0 | 0 | 0 |
| QUIC or TLS stack error during the handshake | 164 (2.1%) | 156 | 8 | 0 | 0 | 0 |
| no common QUIC version | 3 (0.0%) | 3 | 0 | 0 | 0 | 0 |
| address does not serve this name over TCP either (stale or wrong address) | 4,031 (50.6%) | 3,902 | 129 | 0 | 0 | 0 |
| certificate invalid over TCP too | 142 (1.8%) | 142 | 0 | 0 | 0 | 0 |
| HTTP/3 response times out intermittently | 1 (0.0%) | 1 | 0 | 0 | 0 | 0 |
| HTTP/3 never answers after a good handshake | 1 (0.0%) | 0 | 1 | 0 | 0 | 0 |

Coverage: 7,231 (90.7%) of failing domains have a cause at `supported` or better; 0 (0.0%) unexplained.

Persistence (domain outcome in the recheck): persistent (one vantage) 7,970 (100.0%).

## Where the advertisement sits, by cause (domains)

| Cause | Final site | Redirect hop only | No HTTPS site over TCP |
|---|---|---|---|
| UDP dropped across the whole network (provider policy or national path filtering) | 13 | 2 | 84 |
| advertised, but nothing listens for QUIC (ICMP port unreachable) | 72 | 33 | 152 |
| UDP 443 dropped at the server side (server up over TCP) | 70 | 38 | 207 |
| address does not serve HTTPS at all (stale address) | 689 | 182 | 1,730 |
| server refuses the QUIC handshake for this name (TLS alert 40/120) | 160 | 103 | 93 |
| QUIC or TLS stack error during the handshake | 58 | 13 | 93 |
| no common QUIC version | 2 | 0 | 1 |
| address does not serve this name over TCP either (stale or wrong address) | 416 | 186 | 3,429 |
| certificate invalid over TCP too | 14 | 12 | 116 |
| HTTP/3 response times out intermittently | 1 | 0 | 0 |
| HTTP/3 never answers after a good handshake | 1 | 0 | 0 |

## Failing endpoints: ladder reason -> cause

7,987 failing endpoints.

| Level and reason | Cause | Confidence | Endpoints |
|---|---|---|---|
| L0 icmp_unreachable | advertised, but nothing listens for QUIC (ICMP port unreachable) | hypothesized | 223 |
| L0 icmp_unreachable | address does not serve HTTPS at all (stale address) | supported | 138 |
| L0 icmp_unreachable | advertised, but nothing listens for QUIC (ICMP port unreachable) | supported | 34 |
| L0 icmp_unreachable | UDP dropped across the whole network (provider policy or national path filtering) | hypothesized | 10 |
| L0 timeout | address does not serve HTTPS at all (stale address) | supported | 2,470 |
| L0 timeout | UDP 443 dropped at the server side (server up over TCP) | hypothesized | 284 |
| L0 timeout | UDP dropped across the whole network (provider policy or national path filtering) | hypothesized | 84 |
| L0 timeout | UDP 443 dropped at the server side (server up over TCP) | supported | 31 |
| L0 timeout | UDP dropped across the whole network (provider policy or national path filtering) | supported | 5 |
| L1 tls_alert | address does not serve this name over TCP either (stale or wrong address) | supported | 3,033 |
| L1 tls_alert | server refuses the QUIC handshake for this name (TLS alert 40/120) | supported | 359 |
| L1 transport_error | QUIC or TLS stack error during the handshake | supported | 153 |
| L1 transport_error | QUIC or TLS stack error during the handshake | hypothesized | 8 |
| L2 cert_expired | certificate invalid over TCP too | supported | 142 |
| L2 cert_hostname | address does not serve this name over TCP either (stale or wrong address) | supported | 876 |
| L2 cert_hostname | address does not serve this name over TCP either (stale or wrong address) | hypothesized | 129 |

Rows with fewer than 5 endpoints are left out of this table (all are in endpoints.jsonl).

## Details within causes (endpoints, top 6 each)

- **UDP dropped across the whole network (provider policy or national path filtering)**: AS45102 Alibaba (US) Technology Co., Ltd. (US): 407/425 domains fail (57); AS8308 NAUKOWA I AKADEMICKA SIEC KOMPUTEROWA -  (PL): 32/32 domains fail (8); AS34619 CIZGI TELEKOMUNIKASYON ANONIM SIRKETI (TR): 45/47 domains fail (7); AS43754 Asiatech Data Transmission company (IR): 407/408 domains fail (6); AS56851 PE Skurykhin Mukola Volodumurovuch (UA): 41/43 domains fail (3); AS48715 Sefroyek Pardaz Engineering PJSC (IR): 230/232 domains fail (3)
- **advertised, but nothing listens for QUIC (ICMP port unreachable)**: level and reason only (223); TCP up; closed port icmp (27); TCP up; closed port silent (7)
- **UDP 443 dropped at the server side (server up over TCP)**: level and reason only (284); no ICMP from the host (27); UDP 443 only (closed port answers ICMP) (4)
- **address does not serve HTTPS at all (stale address)**: TCP timeout (2,021); TCP tcp (587)
- **server refuses the QUIC handshake for this name (TLS alert 40/120)**: alert 40; TCP up; aioquic refused too (359)
- **QUIC or TLS stack error during the handshake**: NO_ERROR (remote): handshake failed (rem; aioquic fails too (145); level and reason only (8); NO_ERROR (remote): 218:Reject connection; aioquic fails too (8); alert 40; aioquic fails too (3)
- **no common QUIC version**: version negotiation (3)
- **address does not serve this name over TCP either (stale or wrong address)**: QUIC alert 40; TLS over TCP fails too (tls) (2,995); certificate for another name over TCP too (876); level and reason only (129); QUIC alert 40; TLS over TCP fails too (cert) (29); QUIC alert 80; TLS over TCP fails too (tls) (8); QUIC alert 120; TLS over TCP fails too (cert) (1)
- **certificate invalid over TCP too**: cert_expired over TCP too (142)
- **HTTP/3 response times out intermittently**: works again in aioquic (1)
- **HTTP/3 never answers after a good handshake**: level and reason only (1)

## Server software by cause (domains, top 4 each)

- UDP dropped across the whole network (provider policy or national path filtering): - 84, LiteSpeed 4, nginx 3, BitNinja-WafPro 3
- advertised, but nothing listens for QUIC (ICMP port unreachable): - 163, cloudflare 42, LiteSpeed 23, nginx 14
- UDP 443 dropped at the server side (server up over TCP): - 220, LiteSpeed 34, cloudflare 34, nginx 11
- address does not serve HTTPS at all (stale address): - 1,863, LiteSpeed 258, cloudflare 244, hcdn 94
- server refuses the QUIC handshake for this name (TLS alert 40/120): cloudflare 228, - 95, nginx 16, Apache 4
- QUIC or TLS stack error during the handshake: - 102, LiteSpeed 43, cloudflare 8, nginx 6
- no common QUIC version: cloudflare 2, - 1
- address does not serve this name over TCP either (stale or wrong address): - 3,542, cloudflare 132, nginx 101, LiteSpeed 83
- certificate invalid over TCP too: - 119, cloudflare 12, LiteSpeed 9, Apache 1
- HTTP/3 response times out intermittently: cloudflare 1
- HTTP/3 never answers after a good handshake: cloudflare 1

## Failing endpoints by cause and history (imported outcome vs today)

| Cause | broke_since | different_failure | same_failure |
|---|---|---|---|
| UDP dropped across the whole network (provider policy or national path filtering) | 0 | 26 | 73 |
| advertised, but nothing listens for QUIC (ICMP port unreachable) | 0 | 257 | 0 |
| UDP 443 dropped at the server side (server up over TCP) | 2 | 119 | 194 |
| address does not serve HTTPS at all (stale address) | 4 | 1,472 | 1,132 |
| server refuses the QUIC handshake for this name (TLS alert 40/120) | 15 | 9 | 335 |
| QUIC or TLS stack error during the handshake | 0 | 156 | 8 |
| no common QUIC version | 0 | 2 | 1 |
| address does not serve this name over TCP either (stale or wrong address) | 828 | 1,762 | 1,448 |
| certificate invalid over TCP too | 0 | 142 | 0 |
| HTTP/3 response times out intermittently | 1 | 0 | 0 |
| HTTP/3 never answers after a good handshake | 1 | 0 | 0 |

## Failing endpoints by cause and today's address status

current = the imported address is still in the domain's DNS today (only these describe a current deployment); adv = the domain advertises h3 today.

| Cause | current, adv | current, no adv | stale | no_dns |
|---|---|---|---|---|
| UDP dropped across the whole network (provider policy or national path filtering) | 5 | 4 | 17 | 73 |
| advertised, but nothing listens for QUIC (ICMP port unreachable) | 4 | 28 | 103 | 122 |
| UDP 443 dropped at the server side (server up over TCP) | 21 | 24 | 105 | 165 |
| address does not serve HTTPS at all (stale address) | 4 | 38 | 1,093 | 1,473 |
| server refuses the QUIC handshake for this name (TLS alert 40/120) | 117 | 8 | 218 | 16 |
| QUIC or TLS stack error during the handshake | 29 | 3 | 68 | 64 |
| no common QUIC version | 0 | 0 | 2 | 1 |
| address does not serve this name over TCP either (stale or wrong address) | 18 | 49 | 913 | 3,058 |
| certificate invalid over TCP too | 0 | 13 | 44 | 85 |
| HTTP/3 response times out intermittently | 0 | 0 | 1 | 0 |
| HTTP/3 never answers after a good handshake | 1 | 0 | 0 | 0 |

## Networks with network-wide failure (>= 90% of >= 20 probed domains fail in TUM 2021 (system test))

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

