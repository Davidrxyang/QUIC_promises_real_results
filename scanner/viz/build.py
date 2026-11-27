#!/usr/bin/env python3
"""Build an HTML page of charts for one scan run. Standard library only.

usage: python3 -I viz/build.py data/<run> [--test data/<test-run>] [-o viz/<name>.html]

The page is self-contained (data embedded, no network) and opens from disk.
"""
import argparse
import json
import os
import statistics
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
MAX_DOMAIN_ROWS = 150

# Expected outcome per test-server port; keep in sync with testserver/main.go.
TEST_EXPECT = {
    8443: ("ok", "L5"),
    8444: ("h3_500", "L4 status_differs"),
    8445: ("wrong_cert", "L2 cert_hostname"),
    8446: ("wrong_alpn", "L1 tls_alert"),
    8447: ("no_udp", "L0 icmp_unreachable"),
    8448: ("draft_only", "skipped draft_alpn"),
    8449: ("malformed", "L5 + altsvc_malformed"),
    8450: ("wrong_port", "L0 icmp_unreachable"),
    8451: ("blackhole", "L0 timeout"),
    8452: ("bot_filter_h2", "L4 bot_filter_h2"),
    8453: ("token_redirect", "L5"),
}


def load(run, name):
    path = os.path.join(run, name)
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def summarize(run):
    targets = load(run, "targets.jsonl")
    fetches = load(run, "fetch.jsonl")
    dns = load(run, "dns.jsonl")
    cl = load(run, "classified.jsonl")
    probed = [c for c in cl if c["level"] >= 0]

    by_dom = defaultdict(list)
    for c in cl:
        by_dom[c["domain"]].append(c)
    responded = {f["domain"] for f in fetches if not f.get("error")}
    adv = [d for d in by_dom]
    best = {d: max((c["level"] for c in eps), default=-1) for d, eps in by_dom.items()}
    probed_doms = [d for d in adv if best[d] >= 0]

    funnel = [
        {"label": "Targets", "n": len(targets)},
        {"label": "TCP response", "n": len(responded)},
        {"label": "Advertise h3", "n": len(adv)},
        {"label": "HTTP/3 response (L4+)", "n": sum(1 for d in probed_doms if best[d] >= 4)},
        {"label": "Matches HTTP/2 (L5)", "n": sum(1 for d in probed_doms if best[d] == 5)},
    ]

    ladder = {s: [0] * 6 for s in ("altsvc", "https_rr")}
    for c in probed:
        ladder[c["source"]][c["level"]] += 1
    skipped = Counter(c["reason"].removeprefix("skipped: ") for c in cl if c["level"] < 0)

    # Per-domain charts: every domain below L5 first, then L5 domains, capped
    # so the page stays readable for a large run.
    ordered = sorted(probed_doms, key=lambda d: (best[d] == 5, -best[d], d))
    shown = ordered[:MAX_DOMAIN_ROWS]
    domains = []
    for d in sorted(shown, key=lambda d: (-best[d], d)):
        cells = defaultdict(lambda: {"n": 0, "reasons": Counter()})
        for c in by_dom[d]:
            if c["level"] < 0:
                continue
            k = (c["source"], c["level"])
            cells[k]["n"] += 1
            cells[k]["reasons"][c["reason"]] += 1
        domains.append({
            "domain": d,
            "best": best[d],
            "cells": [
                {"source": s, "level": lv, "n": v["n"],
                 "reasons": ", ".join(f"{r} ×{n}" for r, n in v["reasons"].most_common())}
                for (s, lv), v in sorted(cells.items())
            ],
        })

    hs = []
    for d in [x["domain"] for x in domains]:
        vals = sorted({round(c["result"]["handshake_ms"], 1) for c in by_dom[d]
                       if c["level"] >= 0 and c["result"].get("handshake_ms")})
        if vals:
            hs.append({"domain": d, "ms": vals})

    alt_tok, rr_tok = Counter(), Counter()
    for f in fetches:
        for h in f.get("hops") or []:
            for e in (h.get("alt_svc") or {}).get("entries") or []:
                alt_tok[e["alpn"]] += 1
    for h in dns:
        for r in h.get("https") or []:
            for t in r.get("alpn") or []:
                rr_tok[t] += 1
    order = sorted(set(alt_tok) | set(rr_tok), key=lambda t: (-(alt_tok[t] + rr_tok[t]), t))
    tokens = [{"token": t, "altsvc": alt_tok[t], "https_rr": rr_tok[t]} for t in order]

    fail = defaultdict(lambda: {"n": 0, "domains": set(), "example": ""})
    for c in probed:
        if c["level"] == 5:
            continue
        k = (c["level"], c["reason"])
        fail[k]["n"] += 1
        fail[k]["domains"].add(c["domain"])
        fail[k]["example"] = fail[k]["example"] or (c["result"].get("error") or "")[:110]
    def some(ds, k=15):
        ds = sorted(ds)
        return ", ".join(ds[:k]) + (f" (+{len(ds) - k} more)" if len(ds) > k else "")
    failures = [{"level": lv, "reason": r, "n": v["n"], "domains": some(v["domains"]),
                 "example": v["example"]} for (lv, r), v in sorted(fail.items())]

    hs_all = [c["result"]["handshake_ms"] for c in probed if c["result"].get("handshake_ms")]
    retried = [c for c in probed if len(c["attempts"]) > 1]
    tiles = [
        {"label": "Domains advertising h3", "value": f"{len(adv)} of {len(targets)}"},
        {"label": "Reach an HTTP/3 response", "value": f"{funnel[3]['n']} of {len(probed_doms)}"},
        {"label": "Endpoints probed", "value": str(len(probed)),
         "note": ", ".join(f"{n} skipped ({r})" for r, n in skipped.most_common())},
        {"label": "Median handshake", "value": f"{statistics.median(hs_all):.0f} ms" if hs_all else "n/a"},
        {"label": "Retries that changed the outcome",
         "value": f"{sum(1 for c in retried if c['attempts'][0]['stage'] != c['attempts'][-1]['stage'])} of {len(retried)}"},
    ]
    v = load(run, "vantage.jsonl")
    vp = next((x for x in v if x["stage"] == "probe"), v[0] if v else None)
    if vp:
        def asn(s):
            return "AS" + s.split("|")[0].strip() if s and "|" in s else ""
        where = f"Vantage {vp['label']} ({asn(vp.get('asn_v4'))}, IPv6 {'yes' if vp.get('ipv6') else 'no'})"
    else:
        where = "Vantage not recorded"
    omitted = len(probed_doms) - len(shown)
    return {"run": os.path.basename(os.path.normpath(run)), "where": where, "omitted": omitted,
            "tiles": tiles, "funnel": funnel,
            "ladder": ladder, "skipped": dict(skipped), "domains": domains, "handshakes": hs,
            "tokens": tokens, "failures": failures}


def test_cases(run):
    rows = []
    for c in load(run, "classified.jsonl"):
        if c["family"] == "ipv6":
            continue
        try:
            port = int(c["domain"].rsplit(":", 1)[1])
        except (IndexError, ValueError):
            raise SystemExit(f"{run} is not a test-server run (domain {c['domain']!r} has no port)")
        name, expect = TEST_EXPECT.get(port, ("?", "?"))
        got = ("skipped " + c["reason"].removeprefix("skipped: ")) if c["level"] < 0 else f"L{c['level']} {c['reason']}"
        if "altsvc_malformed" in (c.get("flags") or []):
            got = f"L{c['level']} + altsvc_malformed"
        if c["level"] == 5 and expect == "L5":
            got = "L5"
        rows.append({"case": name, "port": port, "expect": expect, "got": got, "ok": got == expect})
    return sorted(rows, key=lambda r: r["port"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("run")
    ap.add_argument("--test", help="test-server run to show as a validation table")
    ap.add_argument("-o", "--out")
    a = ap.parse_args()

    data = summarize(a.run)
    data["test"] = test_cases(a.test) if a.test else []
    data["test_run"] = os.path.basename(os.path.normpath(a.test)) if a.test else ""
    out = a.out or os.path.join(HERE, data["run"] + ".html")

    with open(os.path.join(HERE, "template.html")) as f:
        page = f.read()
    blob = json.dumps(data).replace("</", "<\\/")
    page = page.replace("/*DATA*/null", blob)
    with open(out, "w") as f:
        f.write(page)
    print(out)


if __name__ == "__main__":
    main()
