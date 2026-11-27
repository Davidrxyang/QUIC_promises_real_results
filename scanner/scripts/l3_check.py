#!/usr/bin/env python3
"""L3 client check: are the L3 timeouts that aioquic answers caused by our
client or by the server? 

  select   picks the target groups from the recheck and diag results:
           G1  quic-go timed out at L3 in the recheck, aioquic answered (diag)
           G2  both timed out (up to 50, seeded): all variants should fail
           G3  working L5 endpoints (50, seeded): all variants should work
  run      probes every target with five variants, in random order per
           target, ROUNDS times (default 2, GAP minutes apart):
           Q0 h3scan's probe, Q1 quic-go + aioquic's headers, Q2 quic-go +
           aioquic-like packets (cmd/h3variant); A0 aioquic as in diag, A1
           aioquic + h3scan's headers. At least 2 s between connections to
           one address, ten per second per /24 or /48, do-not-scan list,
           the study's User-Agent. qlogs for the first QLOG G1 targets;
           --pcap also captures their packets (needs sudo tcpdump).
  summary  per group: success rate per variant, and the per-target pattern

setup: go build -o h3variant ./cmd/h3variant; .venv with aioquic (diagnose_probe.py)
usage: python3 -I scripts/l3_check.py select data/recheck-us data/diag-us -o data/l3check
       .venv/bin/python -I scripts/l3_check.py run data/l3check --user-agent "..." [--pcap]
       python3 -I scripts/l3_check.py summary data/l3check
"""
import argparse
import asyncio
import collections
import json
import os
import random
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

VARIANTS = ["Q0", "Q1", "Q2", "A0", "A1"]


def stream(path):
    with open(path) as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


# ---- select ----

def select(a):
    rc = {e["id"]: e for e in stream(os.path.join(a.recheck, "classified.jsonl"))}
    g1, g2 = [], []
    for r in stream(os.path.join(a.diag, "diag.jsonl")):
        if r["before"] != ["L3 timeout"]:
            continue
        now = [rc[i] for i in r["ids"] if i in rc]
        still = [e for e in now if e["level"] == 3 and e["reason"] == "timeout"]
        if not still:
            continue
        (g1 if r["quic"]["ok"] else g2).append(still[0])
    rng = random.Random(1)
    rng.shuffle(g2)
    seen, g3 = set(), []
    l5 = [e for e in rc.values() if e["level"] == 5 and e["reason"] == "equivalent" and e.get("tier") != "control"]
    l5.sort(key=lambda e: e["id"])
    rng.shuffle(l5)
    for e in l5:
        if e["address"] not in seen and len(g3) < a.n:
            seen.add(e["address"])
            g3.append(e)
    os.makedirs(a.o, exist_ok=True)
    keep = ("id", "domain", "tier", "origin", "origin_host", "request_url", "source", "alpn", "alt_host",
            "port", "address", "family", "signals")
    n = collections.Counter()
    with open(os.path.join(a.o, "targets.jsonl"), "w") as out:
        for group, rows in (("G1", g1), ("G2", g2[:a.n]), ("G3", g3)):
            for e in rows:
                out.write(json.dumps({"group": group, "endpoint": {k: e[k] for k in keep if k in e}}) + "\n")
                n[group] += 1
    print(f"targets: {dict(n)} -> {a.o}/targets.jsonl")


# ---- run ----

async def run_q(a, variant, ep, qlog):
    cmd = [a.h3variant, "-variant", variant, "-user-agent", a.user_agent, "-timeout", f"{a.timeout}s",
           "-request-timeout", f"{a.timeout}s"]
    if a.ca:
        cmd += ["-test-ca", a.ca]
    if qlog:
        cmd += ["-qlog", os.path.join(a.dir, "qlog", f"{variant}-r{a.round}")]
    proc = await asyncio.create_subprocess_exec(*cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                                stderr=subprocess.PIPE)
    out, err = await proc.communicate(json.dumps(ep).encode() + b"\n")
    if proc.returncode != 0:
        return {"ok": False, "stage": "local", "error": err.decode()[:160]}
    r = json.loads(out)["result"]
    return {"ok": r["stage"] == "done", "stage": r["stage"], "status": r.get("http_status"),
            "error": (r.get("error") or "")[:160], "handshake_ms": r.get("handshake_ms"),
            "ms": r.get("total_ms"), "packets_recv": r.get("packets_recv")}


async def run_a(a, variant, ep):
    from diagnose_probe import quic_probe
    r = await quic_probe(ep["address"], ep["port"], ep["origin_host"], ep["alpn"], ep["request_url"], a.ca,
                         a.user_agent, a.timeout, browser_headers=(variant == "A1"))
    out = {"ok": r["ok"], "stage": r["stage"], "status": r.get("status"), "error": (r.get("error") or "")[:160],
           "handshake_ms": r.get("handshake_ms"), "ms": r.get("ms")}
    if "close_code" in r:
        out.update(close_code=r["close_code"], close_reason=r.get("close_reason"))
    return out


async def one_round(a, targets, qlog_ids, out):
    from diagnose_probe import Pacer
    pacer = Pacer(addr_interval=2.0)
    sem = asyncio.Semaphore(a.workers)
    rng = random.Random(f"{a.seed}-{a.round}")
    plan = [(t, rng.sample(VARIANTS, len(VARIANTS))) for t in targets]
    rng.shuffle(plan)
    done = 0

    async def target(t, order):
        nonlocal done
        ep = t["endpoint"]
        async with sem:
            for v in order:
                await pacer.wait(ep["address"])
                start = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                r = await (run_q(a, v, ep, ep["id"] in qlog_ids) if v[0] == "Q" else run_a(a, v, ep))
                out.write(json.dumps({"round": a.round, "group": t["group"], "id": ep["id"], "domain": ep["domain"],
                                      "address": ep["address"], "url": ep["request_url"], "variant": v,
                                      "order": order.index(v), "time": start, **r}) + "\n")
            out.flush()
            done += 1
            if done % 50 == 0:
                print(f"  round {a.round}: {done}/{len(plan)} targets", file=sys.stderr, flush=True)

    await asyncio.gather(*(target(t, o) for t, o in plan))


def run(a):
    import logging
    logging.getLogger("quic").setLevel(logging.CRITICAL)
    logging.getLogger("asyncio").setLevel(logging.CRITICAL)
    from diagnose_probe import load_exclude
    skip = load_exclude(a.exclude)
    targets = [t for t in stream(os.path.join(a.dir, "targets.jsonl"))
               if not (skip(t["endpoint"]["domain"]) or skip(t["endpoint"]["origin_host"]))]
    qlog_targets = [t for t in targets if t["group"] == "G1"][:a.qlog]
    qlog_ids = {t["endpoint"]["id"] for t in qlog_targets}
    print(f"{len(targets)} targets, {a.rounds} rounds, qlog for {len(qlog_ids)}", file=sys.stderr, flush=True)
    pcap = None
    if a.pcap and qlog_targets:
        hosts = " or ".join(f"host {t['endpoint']['address']}" for t in qlog_targets)
        path = os.path.join(a.dir, "qlog-targets.pcap")
        pcap = subprocess.Popen(["sudo", "-n", "tcpdump", "-i", "any", "-w", path, f"udp and ({hosts})"],
                                stderr=subprocess.DEVNULL)
        time.sleep(2)
        if pcap.poll() is not None:
            print("warning: tcpdump did not start (sudo -n tcpdump); continuing without a capture",
                  file=sys.stderr)
            pcap = None
    with open(os.path.join(a.dir, "results.jsonl"), "a") as out:
        for r in range(1, a.rounds + 1):
            a.round = r
            if r > 1:
                print(f"waiting {a.gap} min before round {r}", file=sys.stderr, flush=True)
                time.sleep(a.gap * 60)
            t0 = time.monotonic()
            asyncio.run(one_round(a, targets, qlog_ids, out))
            print(f"round {r} done in {(time.monotonic() - t0) / 60:.1f} min", file=sys.stderr, flush=True)
    if pcap:
        subprocess.run(["sudo", "-n", "kill", str(pcap.pid)], check=False)
        pcap.wait(timeout=10)
    # The capture belongs to root; make it readable for the archive.
    if a.pcap and os.path.exists(os.path.join(a.dir, "qlog-targets.pcap")):
        subprocess.run(["sudo", "-n", "chown", f"{os.getuid()}", os.path.join(a.dir, "qlog-targets.pcap")],
                       check=False)


# ---- summary ----

def pattern(per):
    """per: variant -> list of ok booleans (one per round)."""
    def mark(v):
        oks = per.get(v, [])
        return "+" if oks and all(oks) else "-" if not any(oks) else "~"
    return " ".join(v + mark(v) for v in VARIANTS)


def reading(sig):
    m = dict((s[:2], s[2]) for s in sig.split())
    if all(x == "+" for x in m.values()):
        return "all work now (transient)"
    if all(x == "-" for x in m.values()):
        return "all fail now"
    if m["Q0"] == "-" and m["Q1"] == "+" and m["A0"] == "+" and m["A1"] != "+":
        return "request headers"
    if m["Q0"] == "-" and m["Q2"] == "+" and m["Q1"] == "-":
        return "packets or key share"
    if m["Q0"] == m["Q1"] == m["Q2"] == "-" and m["A0"] == m["A1"] == "+":
        return "quic-go only (check qlogs)"
    return "other / mixed"


def summary(a):
    rows = list(stream(os.path.join(a.dir, "results.jsonl")))
    by = collections.defaultdict(lambda: collections.defaultdict(list))
    group = {}
    for r in rows:
        by[r["id"]][r["variant"]].append(r["ok"])
        group[r["id"]] = r["group"]
    print(f"{len(rows)} probes, {len(by)} targets, rounds {sorted({r['round'] for r in rows})}\n")
    print("Success rate per variant (all rounds)\n")
    print("| Group | Targets | " + " | ".join(VARIANTS) + " |")
    print("|---|---|" + "---|" * len(VARIANTS))
    for g in ("G1", "G2", "G3"):
        ids = [i for i in by if group[i] == g]
        cells = []
        for v in VARIANTS:
            oks = [o for i in ids for o in by[i][v]]
            cells.append(f"{sum(oks)}/{len(oks)}" if oks else "-")
        print(f"| {g} | {len(ids)} | " + " | ".join(cells) + " |")
    print("\nPer-target pattern (+ every round, ~ some rounds, - never)\n")
    for g in ("G1", "G2", "G3"):
        ids = [i for i in by if group[i] == g]
        sigs = collections.Counter(pattern(by[i]) for i in ids)
        reads = collections.Counter(reading(pattern(by[i])) for i in ids)
        print(f"{g}: " + ", ".join(f"{k} {v}" for k, v in reads.most_common()))
        for s, n in sigs.most_common(8):
            print(f"    {n:4}  {s}")
    errs = collections.Counter((r["variant"], r["stage"], (r.get("error") or "")[:60])
                               for r in rows if r["group"] == "G1" and not r["ok"])
    print("\nG1 failures by variant and error (top 12)\n")
    for (v, st, e), n in errs.most_common(12):
        print(f"    {n:4}  {v} {st}: {e}")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("select")
    s.add_argument("recheck")
    s.add_argument("diag")
    s.add_argument("-o", default="data/l3check")
    s.add_argument("-n", type=int, default=50, help="size of G2 and G3")
    r = sub.add_parser("run")
    r.add_argument("dir")
    r.add_argument("--user-agent", required=True)
    r.add_argument("--h3variant", default="./h3variant")
    r.add_argument("--exclude", default="lists/exclude.txt")
    r.add_argument("--ca", help="trust only this CA (local test server)")
    r.add_argument("--timeout", type=float, default=10)
    r.add_argument("--rounds", type=int, default=2)
    r.add_argument("--gap", type=float, default=30, help="minutes between rounds")
    r.add_argument("--workers", type=int, default=50, help="targets probed at a time")
    r.add_argument("--qlog", type=int, default=10, help="G1 targets with qlogs")
    r.add_argument("--pcap", action="store_true", help="capture the qlog targets' packets (sudo tcpdump)")
    r.add_argument("--seed", default="1")
    m = sub.add_parser("summary")
    m.add_argument("dir")
    a = ap.parse_args()
    {"select": select, "run": run, "summary": summary}[a.cmd](a)


if __name__ == "__main__":
    main()
