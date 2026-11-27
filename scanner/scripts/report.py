#!/usr/bin/env python3
"""Summarize one scan run. Standard library only.

usage: python3 -I scripts/report.py data/<run-id>

Prints the summary and writes it to data/<run-id>/report.txt.
"""
import json
import os
import statistics
import sys
from collections import Counter, defaultdict

TIERS = ["control", "top10k", "10k-100k", "100k-1m", "test"]


def load(run, name):
    path = os.path.join(run, name)
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def tier_order(t):
    return TIERS.index(t) if t in TIERS else len(TIERS)


def pct(n, d):
    return f"{n}/{d} ({100 * n / d:.0f}%)" if d else f"{n}/0"


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    run = sys.argv[1]
    targets = load(run, "targets.jsonl")
    fetches = load(run, "fetch.jsonl")
    dns = load(run, "dns.jsonl")
    classified = load(run, "classified.jsonl")

    out = []
    p = out.append
    p(f"Run {run}")
    p(f"targets {len(targets)}, fetches {len(fetches)}, hosts in DNS {len(dns)}, "
      f"endpoints classified {len(classified)}")

    # Per-tier funnel: targets -> TCP response -> advertises h3 -> any endpoint L4+ -> L5.
    by_tier = defaultdict(set)
    for t in targets:
        by_tier[t["tier"]].add(t["domain"])
    responded = {f["domain"] for f in fetches if not f.get("error")}
    dom_eps = defaultdict(list)
    for c in classified:
        dom_eps[c["domain"]].append(c)

    def best(d):
        return max((c["level"] for c in dom_eps.get(d, [])), default=None)

    p("\n== Funnel by tier (domains) ==")
    p(f"{'tier':10} {'targets':>8} {'tcp resp':>14} {'adv h3':>14} {'best>=4':>14} {'best=5':>14}")
    for tier in sorted(by_tier, key=tier_order):
        ds = by_tier[tier]
        adv = [d for d in ds if dom_eps.get(d)]
        probed = [d for d in adv if best(d) is not None and best(d) >= 0]
        l4 = [d for d in probed if best(d) >= 4]
        l5 = [d for d in probed if best(d) == 5]
        p(f"{tier:10} {len(ds):8} {pct(len(ds & responded), len(ds)):>14} "
          f"{pct(len(adv), len(ds)):>14} {pct(len(l4), len(probed)):>14} {pct(len(l5), len(probed)):>14}")

    www = sum(1 for f in fetches if f.get("www_fallback") and not f.get("error"))
    p(f"  (TCP responses via www. fallback: {www})")

    p("\n== Advertising signals (domains, any origin) ==")
    sig = Counter()
    for d, eps in dom_eps.items():
        s = {c["signals"] for c in eps}
        sig["both" if "both" in s or len(s) > 1 else s.pop()] += 1
    for k, v in sig.most_common():
        p(f"  {k:16} {v}")

    probed = [c for c in classified if c["level"] >= 0]
    p(f"\n== Ladder levels (probed endpoints: {len(probed)}) ==")
    lv = Counter(c["level"] for c in probed)
    for k in sorted(lv):
        p(f"  L{k}  {lv[k]}")
    skipped = Counter(c["reason"].removeprefix("skipped: ") for c in classified if c["level"] < 0)
    if skipped:
        p("  skipped: " + ", ".join(f"{k} {v}" for k, v in skipped.most_common()))

    p("\n== Ladder levels by source (endpoints) ==")
    src = defaultdict(Counter)
    for c in probed:
        src[c["source"]][c["level"]] += 1
    for s, cnt in sorted(src.items()):
        p(f"  {s:10} " + "  ".join(f"L{k}:{cnt[k]}" for k in sorted(cnt)))

    p("\n== Domain inconsistency (some endpoints work, some fail) ==")
    mixed = [d for d, eps in dom_eps.items()
             if len({c["level"] for c in eps if c["level"] >= 0}) > 1]
    p(f"  {len(mixed)} domains; e.g. {', '.join(sorted(mixed)[:10])}")

    p("\n== Failure reasons (endpoints below L5) ==")
    rs = Counter((c["level"], c["reason"]) for c in probed if c["level"] < 5)
    for (lvl, r), v in sorted(rs.items()):
        p(f"  L{lvl} {r:28} {v}")
    unknown = sum(1 for c in probed if c["result"].get("error_class") == "unknown")
    p(f"  error_class unknown: {unknown}")

    p("\n== Advertisement flags (endpoints) ==")
    fl = Counter(f for c in classified for f in c.get("flags") or [])
    for k, v in fl.most_common():
        p(f"  {k:28} {v}")

    p("\n== ALPN tokens advertised ==")
    alt_tokens, rr_tokens = Counter(), Counter()
    malformed = []
    for f in fetches:
        for h in f.get("hops") or []:
            a = h.get("alt_svc") or {}
            for e in a.get("entries") or []:
                alt_tokens[e["alpn"]] += 1
            for i in a.get("issues") or []:
                malformed.append((h["url"], i["text"], i["reason"]))
    for h in dns:
        for r in h.get("https") or []:
            for t in r.get("alpn") or []:
                rr_tokens[t] += 1
    p("  Alt-Svc entries:   " + ", ".join(f"{k} {v}" for k, v in alt_tokens.most_common()))
    p("  HTTPS RR alpn:     " + ", ".join(f"{k} {v}" for k, v in rr_tokens.most_common()))
    p(f"\n== Malformed Alt-Svc values ({len(malformed)}) ==")
    for u, t, r in malformed[:15]:
        p(f"  {u}  {t!r}  ({r})")

    p("\n== Retries ==")
    multi = [c for c in probed if len(c["attempts"]) > 1]
    changed = [c for c in multi if c["attempts"][0]["stage"] != c["attempts"][-1]["stage"]]
    p(f"  retried {len(multi)}, retry changed the outcome {len(changed)}")

    p("\n== Timing (ms) ==")
    hs = [c["result"]["handshake_ms"] for c in probed if c["result"].get("handshake_ms")]
    tot = [c["result"]["total_ms"] for c in probed]
    if hs:
        p(f"  handshake median {statistics.median(hs):.0f}, max {max(hs):.0f} (n={len(hs)})")
    if tot:
        p(f"  probe total median {statistics.median(tot):.0f}, sum {sum(tot) / 1000:.0f} s")

    p("\n== QUIC versions ==")
    vs = Counter(c["result"].get("quic_version") for c in probed if c["result"].get("quic_version"))
    p("  " + ", ".join(f"{k} {v}" for k, v in vs.most_common()))

    p("\n== Check by hand (sample of endpoints below L5) ==")
    seen = set()
    for c in sorted(probed, key=lambda c: (c["level"], c["domain"])):
        key = (c["domain"], c["level"], c["reason"])
        if c["level"] == 5 or key in seen:
            continue
        seen.add(key)
        err = (c["result"].get("error") or "")[:80]
        p(f"  L{c['level']} {c['domain']:30} {c['source']:8} {c['alpn']:6} "
          f"{c['alt_host']}:{c['port']} {c['address']}  {c['reason']}  {err}")
        if len(seen) >= 25:
            break

    text = "\n".join(out) + "\n"
    print(text, end="")
    with open(os.path.join(run, "report.txt"), "w") as f:
        f.write(text)


if __name__ == "__main__":
    main()
