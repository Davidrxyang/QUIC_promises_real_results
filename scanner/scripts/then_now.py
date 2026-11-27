#!/usr/bin/env python3
"""Then and now: HTTP/3 advertisement and delivery in 2026 next to the
published 2020-2026 numbers (Trevisan 2021, Zirngibl 2021, Zirngibl 2023,
Dong 2024, Kempf 2026). No new traffic: it reads a breadth scan of the Tranco top 1M.

Measures, each on the closest unit to the prior study it is compared with:
  adoption   apex domains of the list with an HTTPS record; with h3 in its
             alpn; domains whose homepage sends Alt-Svc h3; any h3
             advertisement
  delivery   per (address, domain) target, by source (from breadth.py's
             summary.json)
  drafts     domains still advertising draft (h3-29, ...) or Google QUIC
             tokens
  2023 case  Zirngibl 2023 found 23.0k domains whose HTTPS records came from
             Cloudflare name servers, hosted outside Cloudflare, all with
             alpn "h3,h3-29,h2", that timed out on QUIC. We did not query NS
             records, so the closest 2026 view is: domains whose HTTPS
             record advertises h3 but whose HTTPS-record endpoints are all
             outside Cloudflare's networks, and how many of those fail.

The published numbers are in PRIOR below with their section or table;
checked against the published papers on 2026-11-01.

usage: python3 -I scripts/then_now.py data/breadth1 [--asdate 20261028] [-o DIR]
Writes <out>/report.md and <out>/summary.json (default out: <run>/then_now).
"""
import argparse
import collections
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from analyze import ASMap, pct, table  # noqa: E402
from breadth import find_asdata  # noqa: E402

CLOUDFLARE = {13335, 209242}
DRAFT = re.compile(r"^h3-\d+$")
GQUIC = re.compile(r"^(h3-Q\d+|h3-T\d+|quic)$", re.I)

# Published numbers: (year, study, measure, value, where in the paper).
PRIOR = [
    ("2020", "Trevisan et al. 2021", "homepages announcing h3 via Alt-Svc (HTTPArchive)",
     "max 4.8% (Oct 2020); 14,707 sites after Cloudflare's rollback (Dec 2020)", "Sec. IV"),
    ("2021", "Zirngibl et al. IMC '21", "top-list domains with an HTTPS record",
     "up to 8% (Mar-May 2021)", "Sec. 4, Fig. 3"),
    ("2021", "Zirngibl et al. IMC '21", "handshake success, Alt-Svc / HTTPS-record targets",
     "~85% / ~77% (calendar week 18)", "Sec. 5, Table 4"),
    ("2023", "Zirngibl et al. WTMC '23", "top-1M domains with an HTTPS record",
     "Alexa 14.7%, Majestic 16.9%, Umbrella 8.1% (Feb-Mar 2023)", "Sec. 4.1"),
    ("2023", "Zirngibl et al. WTMC '23", "HTTPS records with h3 in alpn (all >400M domains scanned)",
     "9.72M of 10.56M (92%)", "Table 3"),
    ("2023", "Zirngibl et al. WTMC '23", "HTTPS-record targets: QUIC handshake / HTTP HEAD success",
     "93.64% / 87.01%", "Sec. 4.3, Table 5"),
    ("2023", "Zirngibl et al. WTMC '23", "Cloudflare-NS domains hosted elsewhere, alpn h3,h3-29,h2, QUIC timeouts",
     "23.0k domains in >1.3k ASes", "Sec. 4.3"),
    ("2021-26", "Kempf et al. IMC '26", "addresses with a successful QUIC handshake, IPv4 (ASes)",
     "246,111 (4,426) Apr 2021 -> 1,509,735 (10,898) Feb 2026", "Sec. 5.2, Fig. 2"),
    ("2021-26", "Kempf et al. IMC '26", "addresses with a successful QUIC handshake, IPv6 (ASes)",
     "89,605 (540) -> 4,785,067 (3,494)", "Sec. 5.2, Fig. 2"),
    ("2023-24", "Dong et al. 2024", "Tranco 1M apex domains with an HTTPS record",
     "20-27% (May 2023 - Mar 2024)", "Sec. 4.2.1, Fig. 2"),
    ("2023-24", "Dong et al. 2024", "apex domains with HTTPS records that list h3 (overlapping set)",
     "78.42% (daily average)", "Table 8"),
    ("2023-24", "Dong et al. 2024", "h3-29 in alpn after Cloudflare dropped it (31 May 2023)",
     "< 0.01%", "Table 8"),
]


def stream(path):
    with open(path) as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("run")
    ap.add_argument("--asdate", default="20261028")
    ap.add_argument("-o")
    a = ap.parse_args()
    out = a.o or os.path.join(a.run, "then_now")
    os.makedirs(out, exist_ok=True)

    targets = {t["domain"] for t in stream(os.path.join(a.run, "targets.jsonl")) if t.get("tier") != "control"}
    n = len(targets)

    # DNS: HTTPS records of the apex domains.
    rr, rr_h3, rr_draft, rr_alias, resolves = set(), set(), set(), set(), set()
    rr_alpn = {}
    for h in stream(os.path.join(a.run, "dns.jsonl")):
        d = h["host"]
        if d not in targets:
            continue
        if h.get("a") or h.get("aaaa"):
            resolves.add(d)
        recs = h.get("https") or []
        if not recs:
            continue
        rr.add(d)
        alpn = set()
        for r in recs:
            alpn.update(r.get("alpn") or [])
            if r.get("priority") == 0:
                rr_alias.add(d)
        rr_alpn[d] = alpn
        if "h3" in alpn:
            rr_h3.add(d)
        if any(DRAFT.match(x) for x in alpn):
            rr_draft.add(d)
    print(f"dns: {len(rr):,} apex domains with HTTPS records", file=sys.stderr, flush=True)

    # Fetch: Alt-Svc on the homepage (any hop), robots.txt skips left out.
    https_ok, alt_h3, alt_draft, alt_gquic = set(), set(), set(), set()
    for f in stream(os.path.join(a.run, "fetch.jsonl")):
        d = f["domain"]
        if d not in targets or f.get("final_status") is None:
            continue
        https_ok.add(d)
        for hop in f.get("hops") or []:
            for e in (hop.get("alt_svc") or {}).get("entries") or []:
                al = e.get("alpn") or ""
                if al == "h3":
                    alt_h3.add(d)
                elif DRAFT.match(al):
                    alt_draft.add(d)
                elif GQUIC.match(al):
                    alt_gquic.add(d)
    print(f"fetch: {len(https_ok):,} domains answered over TCP", file=sys.stderr, flush=True)

    # Classified: the 2023 case, and any h3 advertisement.
    files = find_asdata(a.asdate)
    asm = ASMap(*files) if files else None
    adv = set()
    rr_eps = collections.defaultdict(lambda: {"cf": False, "other": False, "best": -1, "fail": False})
    for e in stream(os.path.join(a.run, "classified.jsonl")):
        d = e["domain"]
        if d not in targets:
            continue
        adv.add(d)
        if e["source"] != "https_rr" or e["level"] < 0 or not asm:
            continue
        s = rr_eps[d]
        if asm.asn(e["address"]) in CLOUDFLARE:
            s["cf"] = True
        else:
            s["other"] = True
        s["best"] = max(s["best"], e["level"])
    print(f"classified: {len(adv):,} advertising domains", file=sys.stderr, flush=True)

    elsewhere = {d for d, s in rr_eps.items() if s["other"] and not s["cf"] and d in rr_h3}
    on_cf = {d for d, s in rr_eps.items() if s["cf"] and not s["other"] and d in rr_h3}
    fail = lambda ds: sum(1 for d in ds if 0 <= rr_eps[d]["best"] <= 3)
    sig2023 = {d for d in elsewhere if rr_alpn.get(d, set()) >= {"h3", "h3-29", "h2"}}

    tr = json.load(open(os.path.join(a.run, "breadth", "summary.json")))["target_rates"]

    md = []
    p = md.append
    p("# Then and now: HTTP/3 advertisement and delivery\n")
    p(f"Ours: {os.path.basename(os.path.normpath(a.run))}, Tranco top 1M ({n:,} domains), October 2026, "
      "one vantage point (AWS us-east-1). Prior numbers as published (sections in the last column of "
      "the second table). Populations and methods differ between studies; compare direction and size.\n")

    p("## 2026 measurements (ours)\n")
    rows = [
        ["apex domains with an HTTPS record", pct(len(rr), n), "Dong (20-27%), Zirngibl 2021 (<= 8%), 2023 (8-17%)"],
        ["- whose HTTPS record lists h3", pct(len(rr_h3), len(rr)), "Dong (78.42%), Zirngibl 2023 (92%)"],
        ["apex domains whose HTTPS record lists h3", pct(len(rr_h3), n), "-"],
        ["- HTTPS record in AliasMode", pct(len(rr_alias), len(rr)), "Zirngibl 2023 (0.02%)"],
        ["domains answering over TCP whose homepage sends Alt-Svc h3 (any hop)", pct(len(alt_h3), len(https_ok)),
         "Trevisan (max 4.8%, HTTPArchive 2020)"],
        ["domains advertising h3 by either signal (probed set)", pct(len(adv), n), "-"],
        ["Alt-Svc with a draft token (h3-29, ...)", pct(len(alt_draft), len(https_ok)), "-"],
        ["Alt-Svc with a Google QUIC token", pct(len(alt_gquic), len(https_ok)), "-"],
        ["HTTPS record with a draft token in alpn", pct(len(rr_draft), len(rr)), "Dong (< 0.01% after May 2023)"],
    ]
    p(table(["Measure", "2026 (ours)", "Compare with"], rows) + "\n")
    p(f"Denominators: all {n:,} list domains ({len(resolves):,} resolve); "
      f"{len(https_ok):,} that answered over TCP (robots.txt skips excluded) for Alt-Svc.\n")

    p("## Delivery per target (ours; from breadth.py)\n")
    p(table(["Source", "Targets", "Handshake", "Any HTTP/3 response", "Response, no bot challenge"],
            [[k, f"{v['targets']:,}", f"{100 * v['handshake']:.1f}%", f"{100 * v['response']:.1f}%",
              f"{100 * v['response_no_challenge']:.1f}%"] for k, v in tr.items()]) + "\n")

    p("## The 2023 Cloudflare case, now\n")
    p("Zirngibl 2023: 23.0k domains with HTTPS records from Cloudflare name servers, hosted outside "
      "Cloudflare, alpn h3,h3-29,h2, QUIC timeouts. We have no NS records; closest view: domains whose "
      "HTTPS record lists h3 and whose HTTPS-record endpoints are all outside Cloudflare (AS13335, "
      "AS209242).\n")
    p(table(["Group", "Domains", "Failing (L0-L3)"], [
        ["HTTPS record lists h3, all its endpoints in Cloudflare", f"{len(on_cf):,}", pct(fail(on_cf), len(on_cf))],
        ["HTTPS record lists h3, all its endpoints outside Cloudflare", f"{len(elsewhere):,}",
         pct(fail(elsewhere), len(elsewhere))],
        ["- of those, alpn still has h3,h3-29,h2 (the 2023 signature)", f"{len(sig2023):,}",
         pct(fail(sig2023), len(sig2023))],
    ]) + "\n")
    cc = collections.Counter(",".join(sorted(rr_alpn[d])) for d in elsewhere)
    p("ALPN sets outside Cloudflare (top 8): " + "; ".join(f"`{k}` {v:,}" for k, v in cc.most_common(8)) + "\n")

    p("## Prior numbers (as published)\n")
    p(table(["When", "Study", "Measure", "Value", "Where"], [list(r) for r in PRIOR]) + "\n")

    with open(os.path.join(out, "report.md"), "w") as f:
        f.write("\n".join(md) + "\n")
    summary = {"domains": n, "resolve": len(resolves), "https_ok": len(https_ok), "https_rr": len(rr),
               "https_rr_h3": len(rr_h3), "https_rr_alias": len(rr_alias), "https_rr_draft": len(rr_draft),
               "altsvc_h3": len(alt_h3), "altsvc_draft": len(alt_draft), "altsvc_gquic": len(alt_gquic),
               "advertising": len(adv), "target_rates": tr,
               "case2023": {"on_cloudflare": len(on_cf), "on_cloudflare_failing": fail(on_cf),
                            "elsewhere": len(elsewhere), "elsewhere_failing": fail(elsewhere),
                            "signature": len(sig2023), "signature_failing": fail(sig2023)}}
    with open(os.path.join(out, "summary.json"), "w") as f:
        json.dump(summary, f, indent=1)
    print(f"wrote {out}/report.md", file=sys.stderr)


if __name__ == "__main__":
    main()
