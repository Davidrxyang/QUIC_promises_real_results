#!/usr/bin/env python3
"""Analysis of one large scan (the full Tranco top 1M). Standard library only.

analyze.py holds every row in memory, which does not fit for a breadth scan
(millions of endpoints). This script streams fetch.jsonl and
classified.jsonl once each and keeps a few fields per domain. It uses the
same outcome, failure and "where" definitions as analyze.py (imported from
it), so its numbers on a 30k scan match analyze.py's.

usage: python3 -I scripts/breadth.py data/<run> [--asdate YYYYMMDD] [-o DIR]

Writes <out>/report.md and <out>/summary.json (default out: <run>/breadth).
"""
import argparse
import collections
import json
import math
import os
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from analyze import (FAILING, LABEL, OUTCOMES, PRIOR, TAXONOMY, WHERE,  # noqa: E402
                     WHERE_CATEGORY, ASMap, pct, table)

ROBOTS = "disallowed by robots.txt"  # fetch.ErrRobots

RANK_BINS = [(1, 1_000), (1_001, 10_000), (10_001, 30_000), (30_001, 100_000),
             (100_001, 300_000), (300_001, 1_000_000)]


def stream(path):
    with open(path) as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def wilson(k, n, z=1.96):
    """95% Wilson interval for k successes out of n, in percent."""
    if n == 0:
        return "-"
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return f"{100 * p:.1f}% [{100 * max(c - h, 0):.1f}, {100 * min(c + h, 1):.1f}]"


def rank_bin(rank):
    for lo, hi in RANK_BINS:
        if rank and lo <= rank <= hi:
            return f"{lo:,}-{hi:,}"
    return None


class Domain:
    """What the report needs per domain, accumulated while streaming."""
    __slots__ = ("best", "reasons", "origins", "sigs", "fail_as", "all_as")

    def __init__(self):
        self.best, self.reasons, self.origins = -1, set(), set()
        self.sigs, self.fail_as, self.all_as = set(), set(), set()

    @property
    def signals(self):
        """As analyze.py: "both" if any origin has both or origins differ."""
        return "both" if "both" in self.sigs or len(self.sigs) > 1 else next(iter(self.sigs), "")

    def add(self, e, asm):
        self.sigs.add(e["signals"])
        lvl = e["level"]
        if lvl < 0:
            return  # skipped (draft token, excluded, ...): advertises, not probed
        self.origins.add(e["origin_host"])
        if lvl > self.best:
            self.best, self.reasons = lvl, {e["reason"]}
        elif lvl == self.best:
            self.reasons.add(e["reason"])
        if asm:
            lab = asm.label(asm.asn(e["address"]))
            self.all_as.add(lab)
            if lvl <= 3:
                self.fail_as.add(lab)

    def outcome(self):
        """Same as analyze.outcome, from the best level and its reasons."""
        if self.best < 0:
            return None
        if self.best == 5:
            return "works_challenged" if self.reasons == {"equivalent_challenged"} else "works"
        if self.best == 4:
            return "bot_filter" if all(r.startswith("bot_filter") for r in self.reasons) else "differs"
        if self.best == 3:
            return "origin_down" if self.reasons == {"origin_unresponsive"} else "no_response"
        return {2: "bad_cert", 1: "handshake_fails", 0: "no_udp"}[self.best]


def find_asdata(asdate):
    asdir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lists", "asdata")
    if not os.path.isdir(asdir):
        return None
    files = sorted(os.listdir(asdir))
    v4 = [f for f in files if f.startswith(f"routeviews-rv2-{asdate}")]
    v6 = [f for f in files if f.startswith(f"routeviews-rv6-{asdate}")]
    orgs = [f for f in files if f.endswith("as-org2info.txt.gz") and f[:8] <= asdate]
    if not (v4 and v6 and orgs):
        return None
    return [os.path.join(asdir, f) for f in (v4[-1], v6[-1], orgs[-1])]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("run")
    ap.add_argument("--asdate")
    ap.add_argument("-o")
    a = ap.parse_args()
    out = a.o or os.path.join(a.run, "breadth")
    name = os.path.basename(os.path.normpath(a.run))

    # Pass 1: targets and HTTP/2 baselines.
    rank, tier, final, server = {}, {}, {}, {}
    robots = set()  # robots.txt disallowed the domain's page: no HTTP/2 request, so no Alt-Svc seen
    started = ""
    for f in stream(os.path.join(a.run, "fetch.jsonl")):
        d = f["domain"]
        if f.get("tier") == "control":
            continue
        rank[d], tier[d] = f.get("rank") or 0, f.get("tier", "")
        started = started or f.get("time", "")
        if f.get("error") == ROBOTS:
            robots.add(d)
        if f.get("final_status") is not None:
            final[d] = urllib.parse.urlsplit(f.get("final_url") or "").hostname
        s = ((f.get("server_headers") or {}).get("Server") or "").split("/")[0].strip()[:24]
        if s:
            server[d] = s
    print(f"fetch: {len(rank):,} domains", file=sys.stderr)

    asdate = a.asdate or started[:10].replace("-", "")
    files = find_asdata(asdate)
    asm = ASMap(*files) if files else None

    # Pass 2: classified endpoints, plus per-target rates as in analyze.py.
    doms = collections.defaultdict(Domain)
    hs, resp, strict = (collections.defaultdict(dict) for _ in range(3))
    n = 0
    for e in stream(os.path.join(a.run, "classified.jsonl")):
        if e["tier"] == "control":
            continue
        n += 1
        doms[e["domain"]].add(e, asm)
        if e["level"] >= 0:
            k, src, r = (e["address"], e["origin_host"]), e["source"], e["result"]
            h = e["level"] >= 2 or r.get("stage") == "alpn"
            got = e["level"] >= 4
            clean = got and e["reason"] != "bot_filter_h3" and not r.get("challenge")
            hs[src][k] = hs[src].get(k, False) or h
            resp[src][k] = resp[src].get(k, False) or got
            strict[src][k] = strict[src].get(k, False) or clean
        if n % 500_000 == 0:
            print(f"classified: {n:,} endpoints", file=sys.stderr)

    outcome = {d: o for d, s in doms.items() if (o := s.outcome())}
    where = {}
    for d in outcome:
        if d not in final:
            where[d] = "no_baseline"
        elif final[d] in doms[d].origins:
            where[d] = "final"
        else:
            where[d] = "redirect_hop"

    md, summary = [], {"run": name, "endpoints": n}
    p = md.append
    p(f"# Breadth scan: {name}\n")
    p("Control domains excluded. Definitions as in analyze.py: a domain's outcome is the best level "
      "any of its probed endpoints reaches; one scan, so no stability labels.\n")

    # 1. Funnel
    adv = set(doms)
    sig = collections.Counter(doms[d].signals for d in adv)
    seen = len(rank) - len(robots)  # domains whose advertisements we could see in full
    adv_seen = sum(1 for d in adv if d not in robots)
    p("## Funnel\n")
    p("Domains whose robots.txt disallows their page were not requested, so only their HTTPS "
      "records were seen; adoption is also given without them.\n")
    p(table(["Step", "Domains"], [
        ["targets", f"{len(rank):,}"],
        ["disallowed by robots.txt (no HTTP/2 or HTTP/3 request)", pct(len(robots), len(rank))],
        ["HTTPS baseline over TCP works", pct(len(final), len(rank))],
        ["advertise h3 (Alt-Svc or HTTPS record)", pct(len(adv), len(rank))],
        ["advertise h3, robots.txt-disallowed domains left out", pct(adv_seen, seen)],
        ["- disallowed by robots.txt, HTTPS record advertises h3 (not probed)",
         f"{sum(1 for d in adv if d in robots):,}"],
        ["- both signals", pct(sig["both"], len(adv))],
        ["- Alt-Svc only", pct(sig["altsvc_only"], len(adv))],
        ["- HTTPS record only", pct(sig["https_rr_only"], len(adv))],
        ["at least one endpoint probed", pct(len(outcome), len(adv))],
    ]) + "\n")
    summary["funnel"] = {"targets": len(rank), "robots_disallowed": len(robots), "baseline": len(final),
                         "advertising": len(adv), "advertising_not_robots": adv_seen,
                         "probed": len(outcome), "signals": dict(sig)}

    # 2. Outcomes
    oc = collections.Counter(outcome.values())
    failing = {d for d, o in outcome.items() if o in FAILING}
    finals = [d for d in outcome if where[d] == "final"]
    rows = [[lab, pct(oc[k], len(outcome)), TAXONOMY.get(k, "")] for k, lab in OUTCOMES]
    rows.append(["**failing (L0-L3, not origin down)**", pct(len(failing), len(outcome)), ""])
    for k, lab in WHERE:
        rows.append([f"- failing, {lab}", pct(sum(1 for d in failing if where[d] == k), len(outcome)),
                     WHERE_CATEGORY.get(k, "")])
    rows.append(["domains whose final site advertises h3", f"{len(finals):,}", ""])
    rows.append(["**failing, share of those**",
                 pct(sum(1 for d in finals if d in failing), len(finals)), ""])
    p("## Outcomes (domains)\n")
    p(table(["Outcome", "Domains", "Proposal category"], rows) + "\n")
    summary["outcomes"] = dict(oc)
    summary["failing_where"] = dict(collections.Counter(where[d] for d in failing))

    # 3. Rank
    p("## Adoption and failure by rank\n")
    p("Wilson 95% intervals in brackets. Adoption among domains not disallowed by robots.txt; "
      "failure rate among domains with a probed endpoint.\n")
    tb = collections.Counter(rank_bin(rank[d]) for d in rank)
    rb = collections.Counter(rank_bin(rank[d]) for d in robots)
    ab = collections.Counter(rank_bin(rank[d]) for d in adv if d in rank and d not in robots)
    pb = collections.Counter(rank_bin(rank[d]) for d in outcome if d in rank)
    fb = collections.Counter(rank_bin(rank[d]) for d in failing if d in rank)
    rows = []
    for lo, hi in RANK_BINS:
        b = f"{lo:,}-{hi:,}"
        rows.append([b, f"{tb[b]:,}", pct(rb[b], tb[b]), wilson(ab[b], tb[b] - rb[b]),
                     f"{pb[b]:,}", wilson(fb[b], pb[b])])
    p(table(["Rank", "Targets", "Disallowed by robots.txt", "Advertise h3", "Probed", "Failing"], rows) + "\n")
    summary["rank_bins"] = {b: {"targets": tb[b], "robots_disallowed": rb[b], "advertising": ab[b],
                                "probed": pb[b], "failing": fb[b]} for b in tb if b}

    # 4. Signals and server software
    p("## Failure by advertising signal\n")
    ps = collections.Counter(doms[d].signals for d in outcome)
    fs = collections.Counter(doms[d].signals for d in failing)
    p(table(["Signal", "Probed", "Failing"], [[k, f"{ps[k]:,}", wilson(fs[k], ps[k])]
                                              for k in ("both", "altsvc_only", "https_rr_only")]) + "\n")
    p("## Failure by HTTP/2 Server header (30+ probed domains)\n")
    sv = collections.Counter(server.get(d, "-") for d in outcome)
    sf = collections.Counter(server.get(d, "-") for d in failing)
    p(table(["Server", "Probed", "Failing"], [[k, f"{v:,}", wilson(sf[k], v)]
                                              for k, v in sv.most_common() if v >= 30][:25]) + "\n")

    # 5. Providers
    if asm:
        p(f"## Networks ({', '.join(os.path.basename(f) for f in files)})\n")
        fa, aa = collections.Counter(), collections.Counter()
        for d in outcome:
            for lab in doms[d].all_as:
                aa[lab] += 1
            if d in failing:
                for lab in doms[d].fail_as:
                    fa[lab] += 1
        p("Networks of the failing endpoints of failing domains:\n")
        p(table(["Network (origin AS)", "Failing domains", "Probed domains there", "Rate"],
                [[k, f"{v:,}", f"{aa[k]:,}", f"{100 * v / aa[k]:.1f}%"] for k, v in fa.most_common(30)]) + "\n")
        summary["networks_failing"] = fa.most_common(100)
    else:
        p(f"## Networks\n\nNo CAIDA files for {asdate} in lists/asdata (scripts/fetch_asdata.sh {asdate}).\n")

    # 6. Then and now
    p("## Then and now: per-target rates\n")
    rows = []
    for when, src, hsr, rsr in PRIOR:
        rows.append([when, src, hsr.get("altsvc", "-"), hsr.get("https_rr", "-"), "-", rsr.get("https_rr", "-"), "-"])
    rate = {}
    for s in ("altsvc", "https_rr"):
        t = len(hs[s])
        rate[s] = {"targets": t, "handshake": sum(hs[s].values()) / t if t else 0,
                   "response": sum(resp[s].values()) / t if t else 0,
                   "response_no_challenge": sum(strict[s].values()) / t if t else 0}
    f1 = lambda x: f"{100 * x:.1f}%"
    rows.append([started[:10], f"ours, {name} ({rate['altsvc']['targets']:,} Alt-Svc / "
                 f"{rate['https_rr']['targets']:,} HTTPS-record targets)",
                 f1(rate["altsvc"]["handshake"]), f1(rate["https_rr"]["handshake"]),
                 f"{f1(rate['altsvc']['response'])} / {f1(rate['altsvc']['response_no_challenge'])}",
                 f1(rate["https_rr"]["response"]), f1(rate["https_rr"]["response_no_challenge"])])
    p(table(["When", "Source", "Handshake, Alt-Svc", "Handshake, HTTPS record",
             "Response, Alt-Svc (all / no challenge)", "Response, HTTPS record",
             "Response, HTTPS record, no challenge"], rows) + "\n")
    summary["target_rates"] = rate

    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "report.md"), "w") as f:
        f.write("\n".join(md))
    with open(os.path.join(out, "summary.json"), "w") as f:
        json.dump(summary, f, indent=2)
    print("\n".join(md))
    print(f"\nwrote {out}/report.md, summary.json", file=sys.stderr)


if __name__ == "__main__":
    main()
