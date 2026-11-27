#!/usr/bin/env python3
"""Splits a breadth run into chunks and merges them back (deploy/run_breadth.sh
CHUNK=N).

Why: in one big pass, fetch takes about 10.6 h for the top 1M before any
probe starts, so a domain's advertisement can be up to about 17 h old when
it is probed (breadth1). Running fetch, dns, endpoints, probe and classify
per chunk of N domains keeps that gap to about one chunk's run time.

split <run> <N>   reads <run>/targets.jsonl, shuffles the non-control
                  targets with a fixed seed (so every chunk is a random
                  cross-section of ranks, not a rank band, and time of day
                  is not confounded with rank), and writes
                  <run>/chunks/cNNN/targets.jsonl with N domains each plus
                  every control domain (a health check per chunk).
                  Does nothing if the chunks exist.
merge <run>       concatenates the chunks' fetch, endpoints, probes and
                  classified files into <run>/, keeping control domains
                  from the first chunk only; dns.jsonl is deduplicated by
                  host (first chunk wins); vantage.jsonl is concatenated.
                  Checks every non-control target appears once in
                  fetch.jsonl, then deletes the chunks' data files (they
                  are copies; scan.log, vantage.jsonl and meta files stay).

usage: python3 -I scripts/chunks.py split data/core1 50000
       python3 -I scripts/chunks.py merge data/core1
"""
import glob
import json
import os
import random
import sys

DATA = ["fetch.jsonl", "endpoints.jsonl", "probes.jsonl", "classified.jsonl"]
SEED = 20261108


def rows(path):
    with open(path) as f:
        for line in f:
            if line.strip():
                yield line, json.loads(line)


def split(run, n):
    out = os.path.join(run, "chunks")
    if glob.glob(os.path.join(out, "c*", "targets.jsonl")):
        print(f"{out}: chunks exist, not split again", file=sys.stderr)
        return
    targets, controls = [], []
    for line, t in rows(os.path.join(run, "targets.jsonl")):
        (controls if t.get("tier") == "control" else targets).append(line)
    random.Random(SEED).shuffle(targets)
    k = 0
    for i in range(0, len(targets), n):
        d = os.path.join(out, f"c{k:03d}")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "targets.jsonl"), "w") as f:
            f.writelines(controls + targets[i:i + n])
        k += 1
    print(f"{len(targets):,} targets in {k} chunks of up to {n:,} (+{len(controls)} controls each)",
          file=sys.stderr)


def merge(run):
    chunks = sorted(glob.glob(os.path.join(run, "chunks", "c*")))
    if not chunks:
        sys.exit(f"{run}: no chunks")
    for c in chunks:
        if not os.path.exists(os.path.join(c, ".done-classify")):
            sys.exit(f"{c}: not finished (no .done-classify)")
    first = chunks[0]
    counts = {}
    for name in DATA:
        n = 0
        with open(os.path.join(run, name), "w") as out:
            for c in chunks:
                for line, r in rows(os.path.join(c, name)):
                    if r.get("tier") == "control" and c != first:
                        continue
                    out.write(line)
                    n += 1
        counts[name] = n
    seen, n = set(), 0
    with open(os.path.join(run, "dns.jsonl"), "w") as out:
        for c in chunks:
            for line, r in rows(os.path.join(c, "dns.jsonl")):
                if r["host"] not in seen:
                    seen.add(r["host"])
                    out.write(line)
                    n += 1
    counts["dns.jsonl"] = n
    with open(os.path.join(run, "vantage.jsonl"), "w") as out:
        for c in chunks:
            p = os.path.join(c, "vantage.jsonl")
            if os.path.exists(p):
                out.write(open(p).read())

    # Check: every non-control target fetched exactly once.
    want = {r["domain"] for _, r in rows(os.path.join(run, "targets.jsonl")) if r.get("tier") != "control"}
    got = {}
    for _, r in rows(os.path.join(run, "fetch.jsonl")):
        got[r["domain"]] = got.get(r["domain"], 0) + 1
    missing = [d for d in want if d not in got]
    dup = [d for d, k in got.items() if k > 1]
    if missing or dup:
        sys.exit(f"merge check failed: {len(missing)} targets missing, {len(dup)} fetched twice; chunks kept")
    for c in chunks:
        for name in DATA + ["dns.jsonl"]:
            p = os.path.join(c, name)
            if os.path.exists(p):
                os.remove(p)
    print(json.dumps({"chunks": len(chunks), **counts}), file=sys.stderr)


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "split":
        split(sys.argv[2], int(sys.argv[3]))
    elif len(sys.argv) == 3 and sys.argv[1] == "merge":
        merge(sys.argv[2])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
