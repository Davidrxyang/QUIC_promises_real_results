#!/usr/bin/env python3
"""Builds the public dataset release from the runs in data/ (no traffic).

What is released, per run (each file JSON lines, zstd-compressed):
  targets.jsonl.zst     the sampled domains (rank, tier)
  fetch.jsonl.zst       the HTTP/2 baseline: redirect hops, status codes,
                        raw and parsed Alt-Svc headers, robots.txt result,
                        Server header, body size
  dns.jsonl.zst         A, AAAA and HTTPS records (scans with a dns stage)
  endpoints.jsonl.zst   one row per endpoint: the endpoint fields, the probe
                        result and every attempt, ladder level and reason
                        (the scanner's classified.jsonl)
  vantage.jsonl         label, stage, time, tool version and commit only
plus the contrast probes (diag-*/diag.jsonl), the diagnosis
(diagnosis*/endpoints.jsonl, domains.jsonl), the localization
(l0-nov/addresses.jsonl) and the 2021-target rows (tum2021/tum_today.jsonl).

What is removed:
  - page titles (title, baseline_title) of HTTP/2 and HTTP/3 responses;
    no page bodies are ever stored, only their size
  - details of our own vantage points: public and local addresses,
    hostnames, ASN lookups and interface lists in vantage.jsonl; the home
    vantage label is renamed ("home")
Our own addresses and hostnames inside other fields (e.g. the source
address in an error message such as "read tcp <ours>:port->..." ) are
replaced by "<vantage>". Every output line is checked: the export stops if
a "title" key survives.

Not released: scan0 (superseded), probes.jsonl and endpoints.jsonl (their
content is in classified.jsonl), before.jsonl copies of breadth1 rows.

usage: python3 -I scripts/export_dataset.py [-o data/release] [--runs scan1,eu2,...] [--level 12]
Writes <out>/<run>/..., <out>/MANIFEST.tsv (file, rows, bytes, sha256).
"""
import argparse
import glob
import hashlib
import json
import os
import subprocess
import sys

DATA = "data"

# Runs and the files exported from each.
RUNS = {
    "scan1": ["targets", "fetch", "dns", "classified"],
    "scan2": ["targets", "fetch", "dns", "classified"],
    "scan3": ["targets", "fetch", "dns", "classified"],
    "eu2": ["targets", "fetch", "dns", "classified"],
    "home2": ["targets", "fetch", "dns", "classified"],
    "breadth1": ["targets", "fetch", "dns", "classified"],
    "recheck-us": ["targets", "classified"],
    "recheck-eu": ["targets", "classified"],
    "repeat-us-1": ["classified"],
    "repeat-us-2": ["classified"],
    "repeat-us-3": ["classified"],
    "repeat-us-4": ["classified"],
    "repeat-us-5": ["classified"],
    "recheck-nov": ["targets", "classified"],
    "tum2021": ["targets", "fetch", "dns", "classified", "tum_today"],
}
# Derived files exported as they are (after the same checks).
EXTRA = [
    "diag-us/diag.jsonl",
    "diag-nov/diag.jsonl",
    "diag-tum2021/diag.jsonl",
    "diagnosis/endpoints.jsonl",
    "diagnosis/domains.jsonl",
    "diagnosis-tum2021/endpoints.jsonl",
    "diagnosis-tum2021/domains.jsonl",
    "l0-nov/addresses.jsonl",
]
OUT_NAME = {"classified": "endpoints"}
REPLACED = [0]
DROP_KEYS = {"title", "baseline_title"}
RELABEL = {"home-comcast": "home"}
VANTAGE_KEEP = ("label", "stage", "time", "tool_version", "vcs", "go_version", "ipv6")


def forbidden_strings():
    """Our own vantage addresses and hostnames, from every vantage.jsonl."""
    bad = set()
    for p in glob.glob(os.path.join(DATA, "*", "vantage.jsonl")):
        for line in open(p):
            if not line.strip():
                continue
            v = json.loads(line)
            for k in ("public_ipv4", "public_ipv6", "hostname"):
                if v.get(k):
                    bad.add(str(v[k]))
            if v.get("public_ipv6"):
                # The /64 too: a home host uses several temporary addresses.
                bad.add(":".join(str(v["public_ipv6"]).split(":")[:4]) + ":")
            for a in v.get("local_addrs") or []:
                addr = a.split()[-1].split("/")[0]
                if not addr.startswith(("fe80", "127.", "::1")):
                    bad.add(addr)
    bad.update(RELABEL)  # old labels must not survive
    return sorted(b for b in bad if len(b) >= 6)


def scrub(x):
    if isinstance(x, dict):
        return {k: scrub(v) for k, v in x.items() if k not in DROP_KEYS}
    if isinstance(x, list):
        return [scrub(v) for v in x]
    if isinstance(x, str) and x in RELABEL:
        return RELABEL[x]
    return x


class Writer:
    """Writes JSON lines through zstd and hashes the compressed output."""

    def __init__(self, path, level):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.path, self.rows = path, 0
        self.f = open(path, "wb")
        self.p = subprocess.Popen(["zstd", "-q", f"-{level}", "-T0", "-c"],
                                  stdin=subprocess.PIPE, stdout=self.f)

    def write(self, line):
        self.p.stdin.write(line.encode() + b"\n")
        self.rows += 1

    def close(self):
        self.p.stdin.close()
        if self.p.wait() != 0:
            sys.exit(f"zstd failed for {self.path}")
        self.f.close()


def export_file(src, dst, bad, level, vantage=False):
    w = Writer(dst, level) if not vantage else None
    out = open(dst, "w") if vantage else None
    with open(src) as f:
        for n, line in enumerate(f, 1):
            if not line.strip():
                continue
            r = json.loads(line)
            if vantage:
                r = {k: r[k] for k in VANTAGE_KEEP if k in r}
            r = scrub(r)
            s = json.dumps(r, separators=(",", ":"), ensure_ascii=False)
            if '"title"' in s or '"baseline_title"' in s:
                sys.exit(f"{src}:{n}: a title survived")
            for b in bad:
                if b in s:  # e.g. our source address in an error message
                    s = s.replace(b, "<vantage>")
                    REPLACED[0] += 1
            if vantage:
                out.write(s + "\n")
            else:
                w.write(s)
            if n % 500000 == 0:
                print(f"    {os.path.basename(src)}: {n:,}", file=sys.stderr, flush=True)
    if vantage:
        out.close()
        return sum(1 for _ in open(dst))
    w.close()
    return w.rows


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-o", default=os.path.join(DATA, "release"))
    ap.add_argument("--runs", help="comma-separated subset of runs (default: all)")
    ap.add_argument("--no-extra", action="store_true", help="skip the derived files")
    ap.add_argument("--level", type=int, default=12, help="zstd level")
    a = ap.parse_args()

    bad = forbidden_strings()
    print(f"checking against {len(bad)} vantage strings", file=sys.stderr)
    runs = a.runs.split(",") if a.runs else list(RUNS)
    manifest = []
    for run in runs:
        for name in RUNS[run]:
            src = os.path.join(DATA, run, name + ".jsonl")
            if not os.path.exists(src):
                sys.exit(f"missing {src}")
            dst = os.path.join(a.o, run, OUT_NAME.get(name, name) + ".jsonl.zst")
            print(f"  {src} -> {dst}", file=sys.stderr, flush=True)
            manifest.append((dst, export_file(src, dst, bad, a.level)))
        vsrc = os.path.join(DATA, run, "vantage.jsonl")
        if os.path.exists(vsrc):
            vdst = os.path.join(a.o, run, "vantage.jsonl")
            manifest.append((vdst, export_file(vsrc, vdst, bad, a.level, vantage=True)))
    if not a.no_extra and not a.runs:
        for rel in EXTRA:
            src = os.path.join(DATA, rel)
            dst = os.path.join(a.o, rel + ".zst")
            print(f"  {src} -> {dst}", file=sys.stderr, flush=True)
            manifest.append((dst, export_file(src, dst, bad, a.level)))

    with open(os.path.join(a.o, "MANIFEST.tsv"), "w") as m:
        m.write("file\trows\tbytes\tsha256\n")
        for path, rows in manifest:
            m.write(f"{os.path.relpath(path, a.o)}\t{rows}\t{os.path.getsize(path)}\t{sha256(path)}\n")
    total = sum(os.path.getsize(p) for p, _ in manifest)
    print(f"{len(manifest)} files, {total / 1e6:,.0f} MB -> {a.o}; "
          f"{REPLACED[0]:,} vantage strings replaced", file=sys.stderr)


if __name__ == "__main__":
    main()
