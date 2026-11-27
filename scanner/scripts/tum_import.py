#!/usr/bin/env python3
"""Imports QScanner handshake results from the TUM (Zirngibl et al.) data
and samples them for our contrast probes and diagnosis (system test on the
public 2021 data before the recent weekly scans arrive).

Input: quic_connection_info.csv(.zst) files of QScanner runs on advertised
targets, e.g. the 2021 mediaTUM runs stateful/ipv{4,6}/quicv{4,6}-altsvc-*
(targets from Alt-Svc headers) and -svcb-* (HTTPS DNS records). The source
is read from the path (altsvc -> altsvc, svcb -> https_rr); override with
SOURCE:FAMILY:PATH. The family comes from each address.

Mapping of a row (address, port, hostname, errorMessage) onto our ladder:
  Timeout: No recent network activity     L0 timeout (QScanner cannot tell
                                           ICMP from silence)
  Timeout: Handshake did not complete     L1 timeout
  no compatible QUIC version found        L1 version_negotiation
  CRYPTO_ERROR (0x1NN): ...               L1 tls_alert, alert NN (written as
                                           "(alert NN)" so diagnose.py reads it)
  other QUIC errors                       L1 transport_error
  no error                                L4 tum_ok (handshake completed; a
                                           comparison group, not diagnosed)
  "unknown port" and the like             dropped (scanner-side)
Their client offered h3-29 in 2021; our probes offer h3 (QUIC v1).

Sampling: stratified by (source, family, level, reason): up to --per-stratum
failing (address, domain) targets per stratum, at most --per-address per
address in a stratum, plus --ok per input file from the rows without error.
Reservoir sampling with a fixed seed, so the sample is reproducible.
Stratum sizes (rows, not deduplicated) are written to meta.json for
reweighting.

Output (<out>/):
  tum/endpoints.jsonl   one endpoint per sampled target, in our format and
                        with our endpoint IDs (domain as origin and
                        alternative host, port, ALPN h3, the TUM address)
  tum/targets.jsonl     the sampled domains (tier tum2021)
  tum/vantage.jsonl     label "tum-2021", so -union marks resolved_by
  before.jsonl          the sampled TUM rows as classified rows (level,
                        reason, result.error), the input of
                        diagnose_probe.py and diagnose.py --before
  meta.json             inputs, counts per stratum, sample sizes

usage: python3 -I scripts/tum_import.py <mediaTUM download>/stateful/*/*-{altsvc,svcb}-*/quic_connection_info.csv.zst \
           -o data/tum2021-prep [--per-stratum 600] [--ok 300]
"""
import argparse
import collections
import csv
import hashlib
import io
import ipaddress
import json
import os
import random
import re
import subprocess
import sys

TIER = "tum2021"


def open_rows(path):
    """CSV rows of a plain or zstd-compressed file (zstd via the command)."""
    if path.endswith(".zst"):
        p = subprocess.Popen(["zstd", "-dc", path], stdout=subprocess.PIPE)
        f = io.TextIOWrapper(p.stdout, errors="replace", newline="")
    else:
        p, f = None, open(path, errors="replace", newline="")
    try:
        yield from csv.DictReader(f)
    finally:
        f.close()
        if p:
            p.wait()


def source_family(path):
    s = "altsvc" if "altsvc" in path else "https_rr" if "svcb" in path else None
    if not s:
        sys.exit(f"{path}: cannot tell the source from the path; use SOURCE:FAMILY:PATH (FAMILY is ignored)")
    return s, None


def ladder(err):
    """(level, reason, error text) for a QScanner errorMessage, or None to drop."""
    if not err:
        return 4, "tum_ok", ""
    if err.startswith("Timeout: No recent network activity"):
        return 0, "timeout", err
    if err.startswith("Timeout"):
        return 1, "timeout", err
    if "no compatible QUIC version" in err:
        return 1, "version_negotiation", err
    m = re.match(r"CRYPTO_ERROR \(0x1([0-9a-f]{2})\)", err)
    if m:
        return 1, "tls_alert", f"{err} (alert {int(m.group(1), 16)})"
    if "unknown port" in err or "address" in err.lower() and "udp" in err:
        return None
    return 1, "transport_error", err


def endpoint_id(domain, origin, source, alpn, alt_host, port, address):
    # Same as ladder.id() in internal/ladder/endpoints.go.
    s = "|".join([domain, origin, source, alpn, alt_host, str(port), address])
    return hashlib.sha1(s.encode()).hexdigest()[:16]


class Reservoir:
    def __init__(self, k, rng):
        self.k, self.rng, self.n, self.items = k, rng, 0, []

    def add(self, x):
        self.n += 1
        if len(self.items) < self.k:
            self.items.append(x)
        else:
            j = self.rng.randrange(self.n)
            if j < self.k:
                self.items[j] = x


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("inputs", nargs="+", help="quic_connection_info.csv[.zst] files, or SOURCE:FAMILY:PATH")
    ap.add_argument("-o", required=True)
    ap.add_argument("--per-stratum", type=int, default=600, help="failing targets per (source, family, reason)")
    ap.add_argument("--per-address", type=int, default=2, help="at most this many targets per address in a stratum")
    ap.add_argument("--ok", type=int, default=300, help="targets without error per input file (comparison group)")
    ap.add_argument("--min-stratum", type=int, default=20, help="ignore strata with fewer rows")
    ap.add_argument("--seed", type=int, default=20261109)
    a = ap.parse_args()

    rng = random.Random(a.seed)
    strata = {}          # (source, family, level, reason) -> Reservoir
    population = collections.Counter()
    dropped = collections.Counter()
    inputs = []
    for spec in a.inputs:
        if spec.count(":") >= 2 and not os.path.exists(spec):
            src, fam, path = spec.split(":", 2)
        else:
            path = spec
            src, fam = source_family(path)
        inputs.append({"path": path, "source": src, "family": fam})
        n = 0
        for row in open_rows(path):
            n += 1
            if n % 2_000_000 == 0:
                print(f"  {os.path.basename(os.path.dirname(path))}: {n:,} rows", file=sys.stderr, flush=True)
            domain = (row.get("hostname") or "").strip().rstrip(".").lower()
            addr = (row.get("address") or "").strip().strip("[]")  # IPv6 is written as [addr]
            if not domain or not addr:
                dropped["no domain or address"] += 1
                continue
            try:
                fam = "ipv6" if ipaddress.ip_address(addr).version == 6 else "ipv4"
                port = int(row.get("port") or 443)
            except ValueError:
                dropped["bad address or port"] += 1
                continue
            m = ladder(row.get("errorMessage") or "")
            if m is None:
                dropped["scanner-side error"] += 1
                continue
            level, reason, err = m
            # Stratum label: alerts split by number (40 handshake_failure vs
            # 120 no_application_protocol, mostly the 2021 draft ALPN).
            label = reason
            if reason == "tls_alert":
                label = "tls_alert_" + err.rsplit("(alert ", 1)[1].rstrip(")")
            elif level > 3:
                label = "tum_ok:" + os.path.basename(os.path.dirname(path))
            sk = (src, fam, level, label)
            population[sk] += 1
            if sk not in strata:
                k = a.ok if level > 3 else a.per_stratum
                strata[sk] = Reservoir(k * 3, rng)  # oversample, then apply the per-address cap
            strata[sk].add((addr, port, domain, err, row.get("startTime"), path))
        inputs[-1]["rows"] = n
        print(f"{path}: {n:,} rows", file=sys.stderr, flush=True)
    picked = set()  # (address, port, domain, source): QScanner writes one row per target, but dedupe the sample

    os.makedirs(os.path.join(a.o, "tum"), exist_ok=True)
    eps, before, targets = [], [], {}
    sampled = collections.Counter()
    for sk in sorted(strata, key=str):
        src, fam, level, label = sk
        reason = "tls_alert" if label.startswith("tls_alert") else "tum_ok" if level > 3 else label
        if population[sk] < a.min_stratum:
            continue
        k = a.ok if level > 3 else a.per_stratum
        items = strata[sk].items
        rng.shuffle(items)
        per_addr = collections.Counter()
        for addr, port, domain, err, start, path in items:
            if sampled[sk] >= k:
                break
            if per_addr[addr] >= a.per_address or (addr, port, domain, src) in picked:
                continue
            picked.add((addr, port, domain, src))
            per_addr[addr] += 1
            sampled[sk] += 1
            origin = f"https://{domain}" + ("" if port == 443 else f":{port}")
            e = {"id": endpoint_id(domain, origin, src, "h3", domain, port, addr),
                 "domain": domain, "tier": TIER, "origin": origin, "origin_host": domain,
                 "request_url": origin + "/", "source": src, "alpn": "h3", "alt_host": domain,
                 "port": port, "address": addr, "family": fam,
                 "signals": "altsvc_only" if src == "altsvc" else "https_rr_only", "flags": ["tum_2021"]}
            eps.append(e)
            targets.setdefault(domain, {"domain": domain, "tier": TIER})
            before.append({**e, "level": level, "reason": reason,
                           "result": {"stage": "done" if level > 3 else "udp" if level == 0 else "quic",
                                      "error": err, "error_class": reason},
                           "tum": {"error": err.split(" (alert")[0] if err else "", "start": start,
                                   "file": os.path.relpath(path)}})

    def write(path, rows):
        with open(path, "w") as f:
            for r in rows:
                f.write(json.dumps(r) + "\n")

    write(os.path.join(a.o, "tum", "endpoints.jsonl"), eps)
    write(os.path.join(a.o, "tum", "targets.jsonl"), targets.values())
    write(os.path.join(a.o, "tum", "vantage.jsonl"), [{"label": "tum-2021", "stage": "import"}])
    write(os.path.join(a.o, "before.jsonl"), before)
    meta = {"inputs": inputs, "seed": a.seed, "per_stratum": a.per_stratum, "per_address": a.per_address,
            "ok": a.ok, "dropped": dict(dropped),
            "strata": [{"source": s[0], "family": s[1], "level": s[2], "reason": s[3],
                        "population": population[s], "sampled": sampled[s]}
                       for s in sorted(population, key=str)],
            "endpoints": len(eps), "domains": len(targets),
            "failing_sampled": sum(1 for b in before if b["level"] <= 3)}
    with open(os.path.join(a.o, "meta.json"), "w") as f:
        json.dump(meta, f, indent=1)
    for s in meta["strata"]:
        print(f"  {s['source']:8} {s['family']} L{s['level']} {s['reason']:28} "
              f"{s['population']:>10,} -> {s['sampled']:,}", file=sys.stderr)
    print(f"{len(eps):,} endpoints ({meta['failing_sampled']:,} failing), {len(targets):,} domains -> {a.o}",
          file=sys.stderr)


if __name__ == "__main__":
    main()
