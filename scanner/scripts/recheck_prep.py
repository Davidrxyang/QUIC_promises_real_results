#!/usr/bin/env python3
"""Prepares the recheck and diagnosis run from a breadth scan.

Picks every domain with at least one failing endpoint (below L4, origin not
down; analyze.ep_fails) plus the control domains, and writes two small run
directories that h3scan can probe without the fetch, dns and endpoints
stages (same endpoints, same addresses as the breadth scan):

  <out>/recheck/  every endpoint of those domains; probed again (with a
                  longer timeout) from each vantage point
  <out>/repeat/   failing endpoints whose error may be intermittent
                  (stateless resets, transport errors, errors after the
                  handshake) or whose origin has working endpoints too;
                  probed several times from one vantage point

Each holds targets.jsonl, endpoints.jsonl, fetch.jsonl (the breadth scan's
HTTP/2 baseline, for classify) and before.jsonl (the breadth scan's
classified rows for the same endpoints). diagnose_probe.py reads
recheck/before.jsonl. Tar <out> and copy it to the VMs (small; the breadth
scan itself is not needed there).

usage: python3 -I scripts/recheck_prep.py data/breadth1 [-o data/recheck-prep]
"""
import argparse
import collections
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from analyze import ep_fails  # noqa: E402

# Failure reasons worth repeating: they may depend on which server behind a
# load balancer answers, or come and go.
REPEAT = {(1, "transport_error"), (1, "timeout"), (1, "timeout_no_server_initial"),
          (3, "stateless_reset"), (3, "transport_error"), (3, "tls_alert"),
          (3, "http_error"), (3, "unknown")}


def stream(path):
    with open(path) as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def subset(src, dst, keep):
    """Copies the rows of src for which keep(row) is true; returns the count."""
    n = 0
    with open(dst, "w") as out:
        for line in open(src):
            if line.strip() and keep(json.loads(line)):
                out.write(line)
                n += 1
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("run")
    ap.add_argument("-o", default="data/recheck-prep")
    a = ap.parse_args()
    cls = os.path.join(a.run, "classified.jsonl")

    # Pass 1: which domains fail somewhere, and which origins also work.
    failing, control = set(), set()
    works_origin = set()  # (domain, origin_host) with an endpoint at L4 or above
    reasons = collections.Counter()
    for e in stream(cls):
        if e.get("tier") == "control":
            control.add(e["domain"])
        if e["level"] >= 4:
            works_origin.add((e["domain"], e["origin_host"]))
        elif e["level"] >= 0 and ep_fails(e):
            failing.add(e["domain"])
            reasons[(e["level"], e["reason"])] += 1
    domains = failing | control

    # Pass 2: before.jsonl (classified rows) and the repeat selection.
    rdir, pdir = os.path.join(a.o, "recheck"), os.path.join(a.o, "repeat")
    os.makedirs(rdir, exist_ok=True)
    os.makedirs(pdir, exist_ok=True)
    repeat_ids, why = set(), collections.Counter()
    n_before = 0
    with open(os.path.join(rdir, "before.jsonl"), "w") as out:
        for e in stream(cls):
            if e["domain"] not in domains:
                continue
            out.write(json.dumps(e) + "\n")
            n_before += 1
            if e.get("tier") == "control":
                repeat_ids.add(e["id"])
            elif e["level"] >= 0 and ep_fails(e):
                if (e["level"], e["reason"]) in REPEAT:
                    repeat_ids.add(e["id"])
                    why[f"L{e['level']} {e['reason']}"] += 1
                elif (e["domain"], e["origin_host"]) in works_origin:
                    repeat_ids.add(e["id"])
                    why["origin works on another endpoint"] += 1
    repeat_domains = {e["domain"] for e in stream(os.path.join(rdir, "before.jsonl"))
                      if e["id"] in repeat_ids}

    counts = {}
    for name, d, keep_dom, keep_ep in (
            ("recheck", rdir, domains, None),
            ("repeat", pdir, repeat_domains, repeat_ids)):
        counts[name] = {
            "targets": subset(os.path.join(a.run, "targets.jsonl"), os.path.join(d, "targets.jsonl"),
                              lambda r: r["domain"] in keep_dom),
            "fetch": subset(os.path.join(a.run, "fetch.jsonl"), os.path.join(d, "fetch.jsonl"),
                            lambda r: r["domain"] in keep_dom),
            "endpoints": subset(os.path.join(a.run, "endpoints.jsonl"), os.path.join(d, "endpoints.jsonl"),
                                lambda r: r["domain"] in keep_dom and (keep_ep is None or r["id"] in keep_ep)),
        }
    subset(os.path.join(rdir, "before.jsonl"), os.path.join(pdir, "before.jsonl"),
           lambda r: r["id"] in repeat_ids)

    meta = {"source": os.path.normpath(a.run), "failing_domains": len(failing),
            "control_domains": len(control), "before_rows": n_before, "counts": counts,
            "failing_endpoints_by_reason": {f"L{k[0]} {k[1]}": v for k, v in sorted(reasons.items())},
            "repeat_selection": dict(why)}
    with open(os.path.join(a.o, "meta-prep.json"), "w") as f:
        json.dump(meta, f, indent=1)
    json.dump(meta, sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()
