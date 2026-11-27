#!/usr/bin/env python3
"""Hand check of a sample of stable-failing domains.

Picks a seeded sample per failure type (no UDP reply, handshake fails,
invalid certificate) from the domains that fail in every scan, and writes
the evidence for each: advertisement, HTTP/2 Server header, every failing
endpoint with its error, and the outcome from the add-on vantage points.

It also writes <out>/sample.jsonl, the sample's failing endpoints (small).
With --live <sample.jsonl> it rechecks those endpoints from this machine: a
QUIC handshake with aioquic (an independent QUIC stack) and a TCP+TLS
connection to the same address (does the server serve HTTPS over TCP
there?). --live reads only the sample file, so it runs on a small VM (the
scans themselves do not fit in 2 GB). Run --live only off campus (the UVA
network drops large UDP datagrams), on a residential or cloud network.

setup (once, for --live):  python3 -m venv .venv && .venv/bin/pip install aioquic
usage: python3 -I scripts/handcheck.py data/scan1 data/scan2 data/scan3
           [--vantage data/eu2 data/home2] [--seed 1] [-o data/handcheck]
       .venv/bin/python -I scripts/handcheck.py --live data/handcheck/sample.jsonl
"""
import json
import argparse
import asyncio
import collections
import datetime
import os
import random
import socket
import ssl
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from analyze import LABEL, Run, ep_fails, load, table  # noqa: E402

SAMPLE = {"no_udp": 20, "handshake_fails": 10, "bad_cert": 3}
TIMEOUT = 5


def advert(fetch, dns, domain, origin_host):
    """The Alt-Svc values at the origin and the HTTPS record alpn."""
    alt = []
    for h in (fetch.get(domain) or {}).get("hops") or []:
        if h.get("origin", "").split("//")[-1].split(":")[0] == origin_host:
            alt += h.get("alt_svc_raw") or []
    rr = [",".join(r.get("alpn") or []) for r in (dns.get(origin_host) or {}).get("https") or []]
    return "; ".join(sorted(set(alt))) or "-", " | ".join(rr) or "-"


async def quic_handshake(host, ip, port):
    from aioquic.asyncio import connect
    from aioquic.quic.configuration import QuicConfiguration
    cfg = QuicConfiguration(is_client=True, alpn_protocols=["h3"], server_name=host)
    start = time.monotonic()
    async with connect(ip, port, configuration=cfg, wait_connected=True):
        return (time.monotonic() - start) * 1000


def quic_check(host, ip, port):
    try:
        ms = asyncio.run(asyncio.wait_for(quic_handshake(host, ip, port), TIMEOUT))
        return f"ok {ms:.0f} ms"
    except asyncio.TimeoutError:
        return "timeout"
    except Exception as e:  # report every failure, keep going
        return f"{type(e).__name__}: {e}"[:80]


def tcp_check(host, ip):
    """TCP+TLS to ip:443 with the origin's SNI, certificate verified."""
    try:
        with socket.create_connection((ip, 443), timeout=TIMEOUT) as s:
            with ssl.create_default_context().wrap_socket(s, server_hostname=host) as t:
                return f"ok {t.version()} alpn={t.selected_alpn_protocol() or '-'}"
    except Exception as e:
        return f"{type(e).__name__}: {e}"[:80]


def live(path, outdir):
    """Recheck the endpoints in sample.jsonl; prints one line per endpoint."""
    with open(path) as f:
        eps = [json.loads(line) for line in f if line.strip()]
    rows, s = [], collections.defaultdict(lambda: [0, 0, 0])
    for i, e in enumerate(eps, 1):
        q = quic_check(e["origin_host"], e["address"], e["port"])
        t = tcp_check(e["origin_host"], e["address"])
        print(f"{i:3}/{len(eps)} {e['domain']:24} {e['address']:40} quic: {q[:30]:30} tcp: {t[:30]}", flush=True)
        rows.append([e["domain"], e["kind"], f"{e['origin_host']}@{e['address']}:{e['port']}",
                     e["scan_result"], q, t])
        s[e["kind"]][0] += 1
        s[e["kind"]][1] += q.startswith("ok")
        s[e["kind"]][2] += t.startswith("ok")
    out = [f"# Hand check: live recheck\n",
           f"From {socket.gethostname()} at {datetime.datetime.now(datetime.timezone.utc):%Y-%m-%dT%H:%MZ}; "
           f"{len(eps)} failing endpoints of the sample in {path}.\n",
           table(["domain", "scan outcome", "endpoint", "in scans", "aioquic now", "TCP+TLS now"], rows) + "\n",
           "## Summary\n",
           table(["failure type", "endpoints", "aioquic handshake ok now", "TCP+TLS ok at same address"],
                 [[LABEL[k], v[0], v[1], v[2]] for k, v in s.items()]) + "\n"]
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "handcheck-live.md"), "w") as f:
        f.write("\n".join(out))
    print(f"wrote {outdir}/handcheck-live.md: {len(eps)} endpoints")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", nargs="*")
    ap.add_argument("--vantage", nargs="*", default=["data/eu2", "data/home2"])
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--live", metavar="SAMPLE_JSONL")
    ap.add_argument("-o", default="data/handcheck")
    a = ap.parse_args()
    if a.live:
        return live(a.live, a.o)
    if not a.runs:
        ap.error("give the scan runs, or --live <sample.jsonl>")

    runs = [Run(p) for p in a.runs]
    last = runs[-1]
    vps = [Run(p) for p in a.vantage if os.path.isdir(p)]
    common = set.intersection(*(set(r.outcome) for r in runs))
    failing = sorted(d for d in common if all(r.outcome[d] in SAMPLE for r in runs))
    rng = random.Random(a.seed)
    sample = []
    for kind, n in SAMPLE.items():
        pool = [d for d in failing if last.outcome[d] == kind]
        sample += [(kind, d) for d in sorted(rng.sample(pool, min(n, len(pool))))]

    fetch = {f["domain"]: f for f in load(last.path, "fetch.jsonl")}
    dns = {h["host"]: h for h in load(last.path, "dns.jsonl")}
    os.makedirs(a.o, exist_ok=True)
    out = []
    p = out.append
    p(f"# Hand check of stable-failing domains\n")
    p(f"Runs: {', '.join(r.name for r in runs)}; add-on vantage points: "
      f"{', '.join(v.name for v in vps) or 'none'}. {len(failing)} domains fail in every scan; "
      f"seeded sample (seed {a.seed}) per failure type: "
      f"{', '.join(f'{k} {n}' for k, n in SAMPLE.items())}.\n")
    sample_eps = []
    for kind, d in sample:
        eps = last.by_domain[d]
        bad = [e for e in eps if ep_fails(e)]
        e0 = bad[0]
        alt, rr = advert(fetch, dns, d, e0["origin_host"])
        p(f"## {d} ({LABEL[kind]})\n")
        p(f"- tier {e0['tier']}, signals {e0['signals']}, HTTP/2 Server `{last.server.get(d, '-')}`")
        p(f"- Alt-Svc at {e0['origin_host']}: `{alt}`; HTTPS record alpn: `{rr}`")
        p(f"- per scan: {' '.join(r.outcome[d] for r in runs)}; "
          + "; ".join(f"{v.name}: {v.outcome.get(d, 'not probed')}" for v in vps))
        rows = []
        for e in bad:
            r = e["result"]
            row = [e["source"], e["family"], f"{e['alt_host']}@{e['address']}:{e['port']}",
                   f"L{e['level']} {e['reason']}", r.get("packets_recv", 0), (r.get("error") or "")[:70]]
            rows.append(row)
            sample_eps.append({"domain": d, "kind": kind, "origin_host": e["origin_host"],
                               "address": e["address"], "port": e["port"],
                               "scan_result": f"L{e['level']} {e['reason']}"})
        head = ["source", "family", "endpoint", "level", "pkts", "error"]
        p("\n" + table(head, rows) + "\n")
        p("Verdict: \n")

    with open(os.path.join(a.o, "handcheck.md"), "w") as f:
        f.write("\n".join(out))
    # One endpoint per (origin host, address, port): the live check needs no more.
    seen, uniq = set(), []
    for e in sample_eps:
        k = (e["origin_host"], e["address"], e["port"])
        if k not in seen:
            seen.add(k)
            uniq.append(e)
    with open(os.path.join(a.o, "sample.jsonl"), "w") as f:
        f.writelines(json.dumps(e) + "\n" for e in uniq)
    print(f"wrote {a.o}/handcheck.md ({len(sample)} domains) and sample.jsonl ({len(uniq)} endpoints)")


if __name__ == "__main__":
    main()
