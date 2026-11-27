#!/usr/bin/env python3
"""Today's results for imported TUM endpoints, with the TUM outcome as
history (option B: diagnose what we observe today; the TUM record only
picks the targets and adds history).

Reads the imported rows (tum_import.py's before.jsonl) and our run over
the same endpoints (deploy/run_tum.sh: classified.jsonl, same endpoint IDs
through -union). Writes one row per imported endpoint that we probed: our
classified row plus

  tum      the imported level, reason and error
  history  same_failure      failed then, fails now at the same level and reason
           different_failure failed then, fails now differently
           fixed             failed then, works now (L4 or L5)
           origin_down       fails now only because the origin is down (not diagnosed)
           still_works       worked then, works now
           broke_since       worked then, fails now
           not_measured:<x>  we did not probe it (robots_txt, excluded, no_ipv6, ...)

  address_today     current  the TUM address is still in the domain's DNS today
                             (A/AAAA/HTTPS hints) or in our own endpoints for it
                    stale    the domain resolves today, to other addresses
                    no_dns   the domain does not resolve today
  advertises_today  the domain advertises h3 today (our own fetch and DNS)

Old records (the 2021 data) are mostly stale addresses: read the classes
for address_today == current (and advertises_today) only.

The output is the input of diagnose_probe.py (which keeps the rows that
fail today) and of diagnose.py --before. A summary table (imported reason
by today's history) goes to stderr and to <out>.summary.md.

usage: python3 -I scripts/tum_today.py data/tum2021-prep/before.jsonl data/tum2021/classified.jsonl \
           -o data/tum2021/tum_today.jsonl
"""
import argparse
import collections
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from analyze import ep_fails  # noqa: E402


def stream(path):
    with open(path) as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def history(then, now):
    if now is None:
        return "not_measured:not_probed"
    if now["level"] < 0:
        skip = now.get("skip") or now.get("reason") or "unknown"
        return f"not_measured:{skip}"
    failed_then = then["level"] <= 3
    if now["level"] >= 4:
        return "fixed" if failed_then else "still_works"
    if not ep_fails(now):
        return "origin_down"
    if not failed_then:
        return "broke_since"
    if (now["level"], now["reason"]) == (then["level"], then["reason"]):
        return "same_failure"
    return "different_failure"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("imported", help="before.jsonl from tum_import.py")
    ap.add_argument("classified", help="classified.jsonl of our run over the same endpoints")
    ap.add_argument("-o", required=True)
    ap.add_argument("--run", help="run dir with dns.jsonl and endpoints.jsonl (default: classified's dir)")
    a = ap.parse_args()
    run = a.run or os.path.dirname(a.classified)

    # Today's addresses per domain, and which domains advertise h3 today
    # (endpoints we built ourselves, not the ones added from TUM).
    addrs = collections.defaultdict(set)
    if os.path.exists(os.path.join(run, "dns.jsonl")):
        for h in stream(os.path.join(run, "dns.jsonl")):
            s = addrs[h["host"]]
            s.update(h.get("a") or [], h.get("aaaa") or [])
            for r in h.get("https") or []:
                s.update(r.get("ipv4hint") or [], r.get("ipv6hint") or [])
    advertises = set()
    if os.path.exists(os.path.join(run, "endpoints.jsonl")):
        for e in stream(os.path.join(run, "endpoints.jsonl")):
            if "tum-2021" not in (e.get("resolved_by") or []) and not any(
                    str(x).startswith("tum") for x in (e.get("resolved_by") or [])):
                advertises.add(e["domain"])
                if e.get("address"):
                    addrs[e["domain"]].add(e["address"])

    def address_today(t):
        if t["address"] in addrs.get(t["domain"], ()):
            return "current"
        return "stale" if addrs.get(t["domain"]) else "no_dns"

    then = {e["id"]: e for e in stream(a.imported)}
    now = {}
    for e in stream(a.classified):
        if e["id"] in then:
            now[e["id"]] = e

    table = collections.Counter()
    by_addr = collections.Counter()
    n_out = 0
    with open(a.o, "w") as out:
        for i, t in then.items():
            h = history(t, now.get(i))
            at = address_today(t)
            by_addr[(h, at, t["domain"] in advertises)] += 1
            key = f"L{t['level']} {t['reason']}" + (f" ({t['family']})" if t.get("family") else "")
            table[(key, h)] += 1
            if i not in now:
                continue
            row = dict(now[i])
            row["tum"] = {"level": t["level"], "reason": t["reason"],
                          "error": (t.get("result") or {}).get("error", ""), **(t.get("tum") or {})}
            row["history"] = h
            row["address_today"] = at
            row["advertises_today"] = t["domain"] in advertises
            out.write(json.dumps(row) + "\n")
            n_out += 1

    hist = sorted({h for _, h in table})
    rows = sorted({k for k, _ in table})
    md = ["# TUM endpoints today\n",
          f"Imported rows: {len(then):,}; probed in our run: {len(now):,}. "
          "Rows: imported level and reason; columns: what we see today.\n",
          "| Imported | " + " | ".join(hist) + " | Total |",
          "|---|" + "---:|" * (len(hist) + 1)]
    for r in rows:
        tot = sum(table[(r, h)] for h in hist)
        md.append(f"| {r} | " + " | ".join(f"{table[(r, h)]:,}" for h in hist) + f" | {tot:,} |")
    tot = collections.Counter()
    for (r, h), v in table.items():
        tot[h] += v
    md.append("| **Total** | " + " | ".join(f"{tot[h]:,}" for h in hist) + f" | {sum(tot.values()):,} |")
    md += ["", "## History by today's address status\n",
           "current = the TUM address is still in the domain's DNS today; stale = the domain resolves "
           "elsewhere; no_dns = it does not resolve. adv = the domain advertises h3 today.\n",
           "| History | current, adv | current, no adv | stale | no_dns |", "|---|---:|---:|---:|---:|"]
    for h in hist:
        md.append(f"| {h} | {by_addr[(h, 'current', True)]:,} | {by_addr[(h, 'current', False)]:,} | "
                  f"{by_addr[(h, 'stale', True)] + by_addr[(h, 'stale', False)]:,} | "
                  f"{by_addr[(h, 'no_dns', True)] + by_addr[(h, 'no_dns', False)]:,} |")
    text = "\n".join(md) + "\n"
    base = a.o[:-6] if a.o.endswith(".jsonl") else a.o
    with open(base + ".summary.md", "w") as f:
        f.write(text)
    print(text, file=sys.stderr)
    print(f"wrote {a.o} ({n_out:,} rows)", file=sys.stderr)


if __name__ == "__main__":
    main()
