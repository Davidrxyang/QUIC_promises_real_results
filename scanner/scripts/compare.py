#!/usr/bin/env python3
"""Compare scan runs from different vantage points. Standard library only.

usage: python3 -I scripts/compare.py data/<runA> data/<runB> [data/<runC> ...]

Endpoint IDs are the same across runs, so results line up per endpoint.
For a fair same-address comparison, build each run's endpoints with
`-union` of the other runs. Prints the summary and, with -o, writes it.
"""
import argparse
import json
import os
from collections import Counter, defaultdict


def load(run, name):
    path = os.path.join(run, name)
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def label(run):
    v = load(run, "vantage.jsonl")
    return v[0]["label"] if v else os.path.basename(os.path.normpath(run))


def asn(s):
    return "AS" + s.split("|")[0].strip() if s and "|" in s else (s or "-")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", nargs="+")
    ap.add_argument("-o", "--out")
    a = ap.parse_args()
    if len(a.runs) < 2:
        ap.error("need at least two runs")

    out = []
    p = out.append
    labels = [label(r) for r in a.runs]
    if len(set(labels)) < len(labels):
        labels = [f"{l}:{os.path.basename(os.path.normpath(r))}" for l, r in zip(labels, a.runs)]

    p("== Vantage points ==")
    res = {}
    for lab, run in zip(labels, a.runs):
        v = load(run, "vantage.jsonl")
        probe = next((x for x in v if x["stage"] == "probe"), v[0] if v else {})
        p(f"  {lab:24} {run}")
        if probe:
            p(f"  {'':24} v4 {probe.get('public_ipv4') or '-'} {asn(probe.get('asn_v4'))}, "
              f"v6 {probe.get('public_ipv6') or '-'} {asn(probe.get('asn_v6'))}, "
              f"resolver {probe.get('resolver')}, tool {probe.get('tool_version')}, {probe.get('time', '')[:16]}")
        res[lab] = {c["id"]: c for c in load(run, "classified.jsonl") if c["level"] >= 0}

    p("\n== Probed endpoints per vantage (level counts) ==")
    for lab in labels:
        lv = Counter(c["level"] for c in res[lab].values())
        p(f"  {lab:24} n={len(res[lab]):5}  " + "  ".join(f"L{k}:{lv[k]}" for k in sorted(lv)))

    common = set.intersection(*(set(res[l]) for l in labels))
    p(f"\n== Same endpoints probed from every vantage: {len(common)} ==")
    pattern = Counter()
    examples = defaultdict(list)
    for i in common:
        key = tuple(res[l][i]["level"] for l in labels)
        pattern[key] += 1
        if len(set(key)) > 1:
            reasons = " / ".join(f"{l}:{res[l][i]['reason']}" for l in labels)
            c = res[labels[0]][i]
            examples[key].append(f"{c['domain']} {c['address']}:{c['port']} [{reasons}]")
    agree = sum(n for k, n in pattern.items() if len(set(k)) == 1)
    p(f"  same level everywhere: {agree}; differ: {len(common) - agree}")
    p("  " + " | ".join(labels) + "  -> endpoints")
    for k, n in pattern.most_common():
        p(f"  {' | '.join(f'L{x}' for x in k):30} {n}")

    p("\n== Endpoints that differ (examples) ==")
    for k, exs in sorted(examples.items(), key=lambda kv: -len(kv[1])):
        p(f"  {' | '.join(f'L{x}' for x in k)}  ({len(exs)})")
        for e in exs[:6]:
            p(f"    {e}")

    p("\n== Failure reasons below L5, per vantage (common endpoints) ==")
    for lab in labels:
        rs = Counter(res[lab][i]["reason"] for i in common if res[lab][i]["level"] < 5)
        p(f"  {lab:24} " + (", ".join(f"{r} {n}" for r, n in rs.most_common()) or "none"))

    p("\n== Domains: best level per vantage ==")
    best = {}
    for lab in labels:
        b = defaultdict(lambda: -1)
        for c in res[lab].values():
            b[c["domain"]] = max(b[c["domain"]], c["level"])
        best[lab] = b
    doms = set.intersection(*(set(best[l]) for l in labels))
    working = {lab: sum(1 for d in doms if best[lab][d] >= 4) for lab in labels}
    p(f"  domains probed from every vantage: {len(doms)}")
    for lab in labels:
        p(f"  {lab:24} any HTTP/3 response: {working[lab]}/{len(doms)}")
    diff = sorted(d for d in doms if len({best[l][d] >= 4 for l in labels}) > 1)
    p(f"  domains that work from some vantages but not others: {len(diff)}")
    for d in diff[:20]:
        p(f"    {d:32} " + "  ".join(f"{l}:L{best[l][d]}" for l in labels))

    p("\n== Endpoints only one vantage resolved ==")
    for lab, run in zip(labels, a.runs):
        eps = load(run, "endpoints.jsonl")
        own = sum(1 for e in eps if e.get("resolved_by") == [label(run)])
        p(f"  {lab:24} {own} of {len(eps)} endpoints were resolved only here")

    text = "\n".join(out) + "\n"
    print(text, end="")
    if a.out:
        with open(a.out, "w") as f:
            f.write(text)


if __name__ == "__main__":
    main()
