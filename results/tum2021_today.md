# TUM endpoints today

Imported rows: 9,855; probed in our run: 9,855. Rows: imported level and reason; columns: what we see today.

| Imported | broke_since | different_failure | fixed | not_measured:local_error | not_measured:robots_txt | origin_down | same_failure | still_works | Total |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| L0 timeout (ipv4) | 0 | 322 | 38 | 0 | 47 | 0 | 793 | 0 | 1,200 |
| L0 timeout (ipv6) | 0 | 402 | 148 | 8 | 26 | 10 | 606 | 0 | 1,200 |
| L1 timeout (ipv6) | 0 | 400 | 158 | 0 | 26 | 16 | 0 | 0 | 600 |
| L1 tls_alert (ipv4) | 0 | 682 | 298 | 0 | 89 | 12 | 892 | 0 | 1,973 |
| L1 tls_alert (ipv6) | 0 | 539 | 285 | 0 | 78 | 7 | 891 | 0 | 1,800 |
| L1 transport_error (ipv4) | 0 | 34 | 0 | 0 | 0 | 0 | 8 | 0 | 42 |
| L1 transport_error (ipv6) | 0 | 40 | 0 | 0 | 0 | 0 | 0 | 0 | 40 |
| L1 version_negotiation (ipv4) | 0 | 1,077 | 76 | 0 | 46 | 0 | 1 | 0 | 1,200 |
| L1 version_negotiation (ipv6) | 0 | 449 | 107 | 0 | 44 | 0 | 0 | 0 | 600 |
| L4 tum_ok (ipv4) | 419 | 0 | 0 | 0 | 14 | 10 | 0 | 157 | 600 |
| L4 tum_ok (ipv6) | 432 | 0 | 0 | 0 | 17 | 12 | 0 | 139 | 600 |
| **Total** | 851 | 3,945 | 1,110 | 8 | 387 | 67 | 3,191 | 296 | 9,855 |

## History by today's address status

current = the TUM address is still in the domain's DNS today; stale = the domain resolves elsewhere; no_dns = it does not resolve. adv = the domain advertises h3 today.

| History | current, adv | current, no adv | stale | no_dns |
|---|---:|---:|---:|---:|
| broke_since | 1 | 0 | 155 | 695 |
| different_failure | 50 | 119 | 1,287 | 2,489 |
| fixed | 410 | 0 | 632 | 68 |
| not_measured:local_error | 0 | 3 | 1 | 4 |
| not_measured:robots_txt | 51 | 65 | 271 | 0 |
| origin_down | 22 | 0 | 45 | 0 |
| same_failure | 148 | 48 | 1,122 | 1,873 |
| still_works | 91 | 1 | 175 | 29 |
