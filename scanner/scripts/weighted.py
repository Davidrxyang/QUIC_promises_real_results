#!/usr/bin/env python3
"""Tier-weighted estimates for the whole Tranco top 1M from the stratified
30k core, next to what the breadth scan measured. Checks that the core
represents the full list (methods section: "Measurement Target Selection").

The core samples 10,000 domains from each tier; the tiers cover rank ranges
of 10,000, 90,000 and 900,000 domains. A tier's share is scaled by the size
of its range (weights 1 : 9 : 90). 95% intervals use the normal
approximation with the finite-population correction (the top-10k tier is a
census, so it adds no sampling error).

Estimates, per core scan and for all three together:
  advertising   domains advertising h3 by either signal (any endpoint,
                probed or not), out of all list domains
  failing       share of probed advertising domains whose outcome is
                failing (analyze.FAILING), weighted by the estimated number
                of probed advertising domains per tier
  stable        the same with stable-failing over all scans (domains probed
                in every scan)

usage: python3 -I scripts/weighted.py data/scan1 data/scan2 data/scan3 --breadth data/breadth1
"""
import argparse
import collections
import json
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from analyze import FAILING, Run, load  # noqa: E402

RANGE = {"top10k": 10_000, "10k-100k": 90_000, "100k-1m": 900_000}


def estimate(shares, sample, denom=RANGE):
    """Weighted total and 95% half-width: sum of N_h * p_h, with
    Var = sum N_h^2 p_h (1 - p_h) / n_h * (1 - n_h / N_h)."""
    total, var = 0.0, 0.0
    for t, n_pop in denom.items():
        p, n = shares[t], sample[t]
        total += n_pop * p
        if n:
            var += n_pop ** 2 * p * (1 - p) / n * max(0.0, 1 - n / RANGE[t])
    return total, 1.96 * math.sqrt(var)


def ratio(num, den):
    """Weighted ratio estimate: sum N_h p_num / sum N_h p_den (no interval)."""
    return sum(RANGE[t] * num[t] for t in RANGE) / sum(RANGE[t] * den[t] for t in RANGE)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", nargs="+")
    ap.add_argument("--breadth", default="data/breadth1")
    a = ap.parse_args()

    tier = {t["domain"]: t["tier"] for t in load(a.runs[0], "targets.jsonl") if t["tier"] in RANGE}
    sample = collections.Counter(tier.values())
    runs = [Run(r) for r in a.runs]

    print(f"Core sample per tier: {dict(sample)}; rank ranges {RANGE}\n")
    print("| Scan | Advertising, estimate for top 1M (95% CI) | Failing, weighted share of probed advertisers |")
    print("|---|---|---|")
    adv_all, fail_all = [], []
    for r in runs:
        adv = collections.Counter(tier[d] for d in {e["domain"] for e in r.rows} if d in tier)
        probed = collections.Counter(tier[d] for d in r.outcome if d in tier)
        failing = collections.Counter(tier[d] for d, o in r.outcome.items() if d in tier and o in FAILING)
        est, hw = estimate({t: adv[t] / sample[t] for t in RANGE}, sample)
        share = ratio({t: failing[t] / sample[t] for t in RANGE}, {t: probed[t] / sample[t] for t in RANGE})
        adv_all.append(est)
        fail_all.append(share)
        print(f"| {r.name} | {est:,.0f} (+/- {hw:,.0f}) | {100 * share:.2f}% |")
        print(f"|   per tier | adv {dict(adv)} | probed {dict(probed)}, failing {dict(failing)} |")

    common = set.intersection(*(set(r.outcome) for r in runs)) & set(tier)
    stab = {d: all(r.outcome[d] in FAILING for r in runs) for d in common}
    n_common = collections.Counter(tier[d] for d in common)
    n_stable = collections.Counter(tier[d] for d, f in stab.items() if f)
    stable = ratio({t: n_stable[t] / sample[t] for t in RANGE}, {t: n_common[t] / sample[t] for t in RANGE})
    print(f"\nMean over {len(runs)} scans: advertising {sum(adv_all) / len(adv_all):,.0f}, "
          f"failing {100 * sum(fail_all) / len(fail_all):.2f}%")
    print(f"Stable-failing over all scans, weighted: {100 * stable:.2f}% "
          f"(unweighted {100 * sum(n_stable.values()) / len(common):.2f}%; per tier "
          + ", ".join(f"{t} {n_stable[t]}/{n_common[t]}" for t in RANGE) + ")")

    s = json.load(open(os.path.join(a.breadth, "breadth", "summary.json")))
    f = s["funnel"]
    fail_b = sum(v for k, v in s["outcomes"].items() if k in FAILING)
    print(f"\nBreadth scan ({os.path.basename(os.path.normpath(a.breadth))}, one pass): advertising "
          f"{f['advertising']:,} (robots.txt-disallowed domains included, HTTPS record only for them; "
          f"{f['advertising_not_robots']:,} of the {f['targets'] - f['robots_disallowed']:,} others); "
          f"failing {fail_b:,} of {f['probed']:,} probed ({100 * fail_b / f['probed']:.2f}%)")


if __name__ == "__main__":
    main()
