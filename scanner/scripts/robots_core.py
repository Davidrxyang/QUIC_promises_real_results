#!/usr/bin/env python3
"""Lists the domains of earlier runs that a later run found disallowed by
robots.txt, for the robots.txt sensitivity check: scan1-scan3 did not read
robots.txt, breadth1 did, and covers every domain they scanned.

usage: python3 -I scripts/robots_core.py data/breadth1 data/scan1 [data/scan2 ...] > robots.txt-list

Prints the disallowed domains (one per line) for analyze.py --skip-domains,
and a summary on stderr. Then compare:
    python3 -I scripts/analyze.py data/scan1 data/scan2 data/scan3 -o data/analysis
    python3 -I scripts/analyze.py data/scan1 data/scan2 data/scan3 \\
        --skip-domains <list> -o data/analysis-robots
"""
import json
import sys

ROBOTS = "disallowed by robots.txt"  # fetch.ErrRobots


def fetches(run):
    with open(f"{run}/fetch.jsonl") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    breadth, runs = sys.argv[1], sys.argv[2:]
    core = set()
    for run in runs:
        core |= {f["domain"] for f in fetches(run) if f.get("tier") != "control"}
    seen, blocked = set(), set()
    for f in fetches(breadth):
        d = f["domain"]
        if d in core:
            seen.add(d)
            if f.get("error") == ROBOTS:
                blocked.add(d)
    for d in sorted(blocked):
        print(d)
    print(f"{len(core):,} domains in {', '.join(runs)}; {len(seen):,} also in {breadth}; "
          f"{len(blocked):,} ({100 * len(blocked) / max(len(seen), 1):.1f}%) disallowed by robots.txt there",
          file=sys.stderr)


if __name__ == "__main__":
    main()
