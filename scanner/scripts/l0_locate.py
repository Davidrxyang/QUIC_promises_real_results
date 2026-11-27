#!/usr/bin/env python3
"""Where is UDP 443 lost? Localization of L0 failures (no UDP reply) from
the contrast probes of diagnose_probe.py with --trace, plus the version
negotiation and no-SNI results. No new traffic.

For every address with an L0 endpoint that still fails, two hop-limited
traces were sent (same 5-tuple per trace): UDP 443 carrying a QUIC-shaped
datagram, and the same datagram to the closed port 33434. Each gives the
hops that answered with ICMP time exceeded, and whether the destination
itself answered (port unreachable or another ICMP error).

Location, per address (first match):
  host_rejects_443      the destination itself answers on 443 with ICMP
                        (port unreachable: nothing listens; or admin
                        prohibited): server side, host
  dropped_at_host       443 gets as far as the closed-port trace (within
                        MARGIN hops of the host or of the closed trace's
                        last router) but no further: dropped at or right
                        before the host (host or edge firewall): server side
  dropped_in_dst_network  443 stops at least MARGIN hops earlier than the
                        closed-port trace, and the next router the closed
                        trace shows is in the destination's AS: server side,
                        hosting network
  dropped_in_transit    as above, but that router is in another AS: network
                        side (path)
  dropped_on_path       as above, AS unknown
  both_stop             neither trace reaches the host and both stop at the
                        same point: not 443-specific (all UDP, or ICMP
                        suppressed beyond it); split by the AS of the last
                        router (destination network or transit)
  no_icmp               no hop answered on either trace
Groups: server side (the first three), network side (transit), not
443-specific / inconclusive (the rest).

MARGIN (default 2) absorbs routers that rate-limit ICMP and skip a reply.

usage: python3 -I scripts/l0_locate.py data/diag-nov/diag.jsonl \
           [--diagnosis data/diagnosis/endpoints.jsonl] [--fetch data/recheck-prep/recheck/fetch.jsonl] \
           [--asdate 20261028] -o data/l0-nov
Writes <out>/addresses.jsonl, <out>/report.md.
"""
import argparse
import collections
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from analyze import ASMap, pct, table  # noqa: E402
from breadth import find_asdata  # noqa: E402

SERVER = ("host_rejects_443", "dropped_at_host", "dropped_in_dst_network")
NETWORK = ("dropped_in_transit",)
GROUPS = [("server side", SERVER), ("network side", NETWORK + ("dropped_on_path",)),
          ("not 443-specific / inconclusive", ("both_stop_in_dst_network", "both_stop_in_transit",
                                                "both_stop", "no_icmp", "trace_error"))]
CAUSE_LABEL = {"udp_dropped": "1 dropped at the server side", "network_wide": "2 network-wide",
               "no_quic_listener": "3 nothing listens", "host_not_serving": "4 host not serving"}


def stream(path):
    with open(path) as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def group_of(loc):
    for g, locs in GROUPS:
        if loc in locs:
            return g
    return "not 443-specific / inconclusive"


def locate(tr, addr, asm, margin):
    """(location, detail dict) for one address's pair of traces."""
    t4, tc = (tr or {}).get("udp443") or {}, (tr or {}).get("closed") or {}
    if not t4 or not tc or "error" in t4 or "error" in tc:
        return "trace_error", {}
    dst_as = asm.asn(addr) if asm else None

    def as_of(ip):
        return asm.asn(ip) if asm and ip else None

    def next_router_after(ttl):
        for h in tc.get("hops") or []:
            if h["ttl"] > ttl and h.get("from") and h["from"] != addr:
                return h["from"]
        return None

    det = {"dst_as": dst_as, "l443": t4.get("last_router_ttl"), "lclosed": tc.get("last_router_ttl"),
           "closed_reached": tc.get("reached"), "closed_dst_ttl": tc.get("dst_ttl"),
           "closed_dst_icmp": tc.get("dst_icmp")}
    if t4.get("reached"):
        det["icmp"] = t4.get("dst_icmp")
        return "host_rejects_443", det
    l4, lc = t4.get("last_router_ttl"), tc.get("last_router_ttl")
    ref = tc["dst_ttl"] - 1 if tc.get("reached") and tc.get("dst_ttl") else lc
    if l4 is None and ref is None:
        return "no_icmp", det
    if ref is not None and (l4 is None or l4 <= ref - margin):
        # 443 stops clearly earlier than the closed port: dropped between
        # hop l4 and the next router the closed-port trace shows.
        r = next_router_after(l4 or 0)
        det["drop_after_ttl"], det["drop_before"] = l4, r
        ra = as_of(r)
        det["drop_before_as"] = ra
        if r is None or not asm or ra is None or dst_as is None:
            return "dropped_on_path", det
        return ("dropped_in_dst_network" if ra == dst_as else "dropped_in_transit"), det
    if tc.get("reached"):
        return "dropped_at_host", det
    last = next((h["from"] for h in (t4.get("hops") or []) if h["ttl"] == l4), None) if l4 else None
    la = as_of(last)
    det["last_router"], det["last_router_as"] = last, la
    if not asm or la is None or dst_as is None:
        return "both_stop", det
    return ("both_stop_in_dst_network" if la == dst_as else "both_stop_in_transit"), det


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("diag", help="diag.jsonl from diagnose_probe.py --trace")
    ap.add_argument("--diagnosis", help="endpoints.jsonl of an earlier diagnose.py run (framework class per id)")
    ap.add_argument("--fetch", help="fetch.jsonl with the HTTP/2 baseline (Server header)")
    ap.add_argument("--asdate", default="20261028")
    ap.add_argument("--margin", type=int, default=2)
    ap.add_argument("-o", required=True)
    a = ap.parse_args()
    os.makedirs(a.o, exist_ok=True)

    files = find_asdata(a.asdate)
    asm = ASMap(*files) if files else None
    if not asm:
        print("warning: no AS data; locations are not split by network", file=sys.stderr)
    cause = {}
    if a.diagnosis and os.path.exists(a.diagnosis):
        for r in stream(a.diagnosis):
            cause[r["id"]] = r["cause"]
    server = {}
    if a.fetch and os.path.exists(a.fetch):
        for f in stream(a.fetch):
            server[f["domain"]] = ((f.get("server_headers") or {}).get("Server") or "").split("/")[0].strip()[:24]

    # One record per address with an L0 endpoint today; L1 rows for no-SNI.
    by_addr, l1 = {}, []
    vn_by_level = collections.Counter()
    for r in stream(a.diag):
        lv = {b.split()[0] for b in r.get("before") or []}
        vn = (r.get("vn") or {}).get("result")
        for x in lv:
            if x in ("L0", "L1") and vn:
                vn_by_level[(x, vn)] += 1
        if "L1" in lv and r.get("nosni"):
            l1.append(r)
        if "L0" not in lv:
            continue
        d = by_addr.setdefault(r["address"], {"address": r["address"], "ids": [], "domains": set(),
                                             "tcp_ok": False, "vn": set(), "trace": None})
        d["ids"] += r["ids"]
        d["domains"].add(r["sni"])
        d["tcp_ok"] = d["tcp_ok"] or (r.get("tcp") or {}).get("ok") is True
        if vn:
            d["vn"].add(vn)
        if r.get("trace") and not d["trace"]:
            d["trace"] = r["trace"]

    rows = []
    for addr, d in by_addr.items():
        if not d["trace"]:
            continue
        loc, det = locate(d["trace"], addr, asm, a.margin)
        cc = collections.Counter(cause.get(i) for i in d["ids"] if cause.get(i))
        rows.append({"address": addr, "location": loc, "group": group_of(loc), **det,
                     "dst_as_label": asm.label(det.get("dst_as")) if asm else None,
                     "tcp_ok": d["tcp_ok"], "vn": sorted(d["vn"]), "endpoints": len(d["ids"]),
                     "domains": sorted(d["domains"])[:5], "n_domains": len(d["domains"]),
                     "cause_oct": cc.most_common(1)[0][0] if cc else None,
                     "server": collections.Counter(server.get(x, "") for x in d["domains"]).most_common(1)[0][0]})
    with open(os.path.join(a.o, "addresses.jsonl"), "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")

    md = []
    p = md.append
    n = len(rows)
    p("# Where UDP 443 is lost (L0 localization)\n")
    p(f"Input: `{a.diag}`. {len(by_addr):,} addresses with an L0 endpoint that still fails; {n:,} traced. "
      f"Margin {a.margin} hops. Rules in `scripts/l0_locate.py`.\n")
    lc = collections.Counter(r["location"] for r in rows)
    gc = collections.Counter(r["group"] for r in rows)
    p("## Location (addresses)\n")
    p(table(["Group", "Location", "Addresses"],
            [[g, loc, pct(lc[loc], n)] for g, locs in GROUPS for loc in locs if lc[loc]]) + "\n")
    p("Groups: " + ", ".join(f"{g} {pct(gc[g], n)}" for g, _ in GROUPS) + ".\n")
    tcp = collections.Counter((r["group"], r["tcp_ok"]) for r in rows)
    p("TCP 443 answers at the same address (server up): " +
      ", ".join(f"{g} {tcp[(g, True)]:,}/{gc[g]:,}" for g, _ in GROUPS if gc[g]) + ".\n")

    if cause:
        p("## By the October framework class\n")
        kc = collections.Counter((r["cause_oct"], r["group"]) for r in rows)
        ks = sorted({r["cause_oct"] for r in rows}, key=lambda k: -sum(kc[(k, g)] for g, _ in GROUPS))
        p(table(["October class"] + [g for g, _ in GROUPS],
                [[CAUSE_LABEL.get(k, k or "-")] + [f"{kc[(k, g)]:,}" for g, _ in GROUPS] for k in ks]) + "\n")

    if asm:
        p("## Destination networks (top 15 by traced addresses)\n")
        nc = collections.Counter(r["dst_as_label"] for r in rows)
        ng = collections.Counter((r["dst_as_label"], r["group"]) for r in rows)
        p(table(["Network", "Addresses"] + [g for g, _ in GROUPS],
                [[k, f"{v:,}"] + [f"{ng[(k, g)]:,}" for g, _ in GROUPS] for k, v in nc.most_common(15)]) + "\n")
        tr = collections.Counter(asm.label(r.get("drop_before_as")) for r in rows
                                 if r["location"] == "dropped_in_transit")
        if tr:
            p("Transit networks where 443 is dropped (AS of the next router the closed-port trace shows): " +
              "; ".join(f"{k} {v:,}" for k, v in tr.most_common(10)) + ".\n")

    sc = collections.Counter(r["server"] or "-" for r in rows)
    sg = collections.Counter((r["server"] or "-", r["group"]) for r in rows)
    p("## Server software (HTTP/2 Server header, top 10)\n")
    p(table(["Server", "Addresses"] + [g for g, _ in GROUPS],
            [[k, f"{v:,}"] + [f"{sg[(k, g)]:,}" for g, _ in GROUPS] for k, v in sc.most_common(10)]) + "\n")

    p("## Forced version negotiation (QUIC targets)\n")
    p("Does any QUIC stack answer a 1,200-byte datagram with an unknown version at the endpoint "
      "(vn), or is it silent, or does ICMP come back?\n")
    res = sorted({k[1] for k in vn_by_level})
    p(table(["Level today"] + res, [[lvl] + [f"{vn_by_level[(lvl, x)]:,}" for x in res] for lvl in ("L0", "L1")])
      + "\n")
    va = collections.Counter(("vn" in r["vn"], r["group"]) for r in rows)
    p("L0 addresses where version negotiation answers although our handshake got nothing: " +
      ", ".join(f"{g} {va[(True, g)]:,}" for g, _ in GROUPS if gc[g]) + ".\n")

    if l1:
        p("## Handshake without SNI (L1 endpoints)\n")
        p("Completes without SNI but fails with the name: the server refuses the name, not QUIC.\n")
        nc = collections.Counter()
        for r in l1:
            why = sorted({b.split(" ", 1)[1] for b in r["before"] if b.startswith("L1")})
            nc[(", ".join(why), (r["nosni"] or {}).get("ok") is True)] += 1
        ks = sorted({k for k, _ in nc}, key=lambda k: -(nc[(k, True)] + nc[(k, False)]))
        p(table(["Today's reason", "No-SNI completes", "No-SNI fails"],
                [[k, f"{nc[(k, True)]:,}", f"{nc[(k, False)]:,}"] for k in ks]) + "\n")

    with open(os.path.join(a.o, "report.md"), "w") as f:
        f.write("\n".join(md) + "\n")
    print("\n".join(md[:8]), file=sys.stderr)
    print(f"wrote {a.o}/report.md, addresses.jsonl ({n:,})", file=sys.stderr)


if __name__ == "__main__":
    main()
