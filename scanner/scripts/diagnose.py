#!/usr/bin/env python3
"""Diagnostic framework: assigns a root cause and a
confidence to every failing endpoint of a breadth scan, and rolls them up
per domain. No new traffic: it reads the breadth scan and the recheck and
diagnosis run (deploy/run_recheck.sh). The rules are in RULES below and in
the paper's Table 10 (ordered rules); keep the two in step.

Per failing endpoint (analyze.ep_fails in the breadth scan):
  where       ladder level and reason (the scan)
  cause       root-cause class from the contrast evidence (first rule that
              matches), or "unexplained"
  confidence  confirmed (lab or operator; none yet) / supported (contrast
              evidence matches the rule) / hypothesized (only the level
              and reason fit, or evidence missing)
  persistence persistent (fails again from both vantage points a day
              later) / vantage-dependent (fails from one) / transient
              (works from both), plus intermittent if the repeats saw both
              success and failure

Per failing domain: outcome and where the advertisement sits (as in
breadth.py), cause = the most common cause among its endpoints at its best
level, its confidence, persistence from the domain outcome in each recheck.

Inputs (defaults as on the laptop):
  data/recheck-us/before.jsonl     breadth1 rows of the selected domains
  data/recheck-us/fetch.jsonl      breadth1 HTTP/2 baseline for them
  data/recheck-{us,eu}/classified.jsonl, data/repeat-us-*/classified.jsonl
  data/diag-us/diag.jsonl
  data/breadth1/classified.jsonl   one streaming pass for per-network rates
  lists/asdata/                    CAIDA prefix2as and as-org2info

usage: python3 -I scripts/diagnose.py [--breadth data/breadth1] [-o data/diagnosis]

External input (e.g. TUM endpoints, deploy/run_tum.sh): --before gives the
rows to diagnose (our own rows from the same day as the contrast probes;
for TUM, tum_today.jsonl, whose "history" field is carried through and
reported), --fetch the HTTP/2 baseline, --rates the rows for per-network
failure rates (default: --before itself when it is given):
  python3 -I scripts/diagnose.py --before data/tum2021/tum_today.jsonl \
      --recheck-us data/tum2021 --recheck-eu data/tum2021-eu --repeats none \
      --diag data/diag-tum2021/diag.jsonl --fetch data/tum2021/fetch.jsonl -o data/diagnosis-tum2021
Writes <out>/endpoints.jsonl, <out>/domains.jsonl, <out>/report.md.
"""
import argparse
import collections
import glob
import gzip
import json
import os
import re
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from analyze import FAILING, ASMap, ep_fails, outcome, pct, table  # noqa: E402
from breadth import find_asdata  # noqa: E402

# Cause classes, in report order: key -> label.
CAUSES = [
    ("network_wide", "UDP dropped across the whole network (provider policy or national path filtering)"),
    ("no_quic_listener", "advertised, but nothing listens for QUIC (ICMP port unreachable)"),
    ("udp_dropped", "UDP 443 dropped at the server side (server up over TCP)"),
    ("host_not_serving", "address does not serve HTTPS at all (stale address)"),
    ("edge_refuses", "server refuses the QUIC handshake for this name (TLS alert 40/120)"),
    ("quic_stack_error", "QUIC or TLS stack error during the handshake"),
    ("load_balancing", "QUIC-unaware load balancing (stateless reset, INVALID_TOKEN, intermittent)"),
    ("handshake_stall", "handshake starts but stalls"),
    ("version_mismatch", "no common QUIC version"),
    ("name_not_served", "address does not serve this name over TCP either (stale or wrong address)"),
    ("split_tls", "QUIC certificate differs from the valid TCP certificate"),
    ("cert_invalid_both", "certificate invalid over TCP too"),
    ("h1_headers_in_h3", "HTTP/1 connection headers forwarded into HTTP/3"),
    ("h3_timeout_intermittent", "HTTP/3 response times out intermittently"),
    ("h3_no_response", "HTTP/3 never answers after a good handshake"),
    ("h3_error", "HTTP/3 stream or connection error"),
    ("artifact", "measurement artifact"),
    ("unexplained", "unexplained"),
]
LABEL = dict(CAUSES)
CONF = ["confirmed", "supported", "hypothesized"]

# A network counts as network-wide failing at this share of failing domains
# over at least NETWORK_MIN probed domains (breadth scan).
NETWORK_SHARE, NETWORK_MIN = 0.9, 20


def stream(path):
    with open(path) as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def alert(err):
    m = re.search(r"\(alert (\d+)", err or "")
    return int(m.group(1)) if m else None


def fails(e):
    return e is not None and 0 <= e["level"] <= 3 and ep_fails(e)


def works(e):
    return e is not None and e["level"] >= 4


# ---- evidence ----

class Evidence:
    """Everything known about one failing endpoint."""

    def __init__(self, b, us, eu, rep, d, net_wide):
        self.b, self.us, self.eu, self.rep, self.d = b, us, eu, rep, d
        r = b["result"]
        self.level, self.reason = b["level"], b["reason"]
        self.err = r.get("error") or ""
        self.net_wide = net_wide
        self.tcp = (d or {}).get("tcp") or {}
        self.quic = dict((d or {}).get("quic") or {})
        # Label fix (diagnose_probe.py before 2026-10-31): a request timeout
        # after a completed handshake was recorded as stage "handshake".
        if self.quic.get("stage") == "handshake" and self.quic.get("handshake_ms") is not None:
            self.quic["stage"] = "http"
        self.closed = ((d or {}).get("closed") or {}).get("result")

    @property
    def has_diag(self):
        return self.d is not None

    @property
    def tcp_ok(self):
        return self.tcp.get("ok") is True

    @property
    def tcp_cert_bad(self):
        return self.tcp.get("stage") == "cert"

    @property
    def tcp_down(self):
        return self.has_diag and self.tcp.get("stage") in ("timeout", "tcp")

    @property
    def aioquic_ok(self):
        return self.quic.get("ok") is True

    @property
    def aioquic_handshake_fails(self):
        return self.has_diag and self.quic.get("stage") == "handshake"

    @property
    def intermittent(self):
        ok, n = self.rep
        return n > 0 and 0 < ok < n

    @property
    def persistence(self):
        if self.us is None and self.eu is None:
            return "unknown"
        f = [fails(x) for x in (self.us, self.eu) if x is not None]
        if all(f):
            return "persistent" if len(f) == 2 else "persistent (one vantage)"
        if any(f):
            return "vantage-dependent"
        return "transient"


# ---- rules ----
# Each rule: (cause, test, confidence when it matches, or a function of the
# evidence giving it). The first match wins.
# A test returns a detail string (truthy) or None. The confidence is
# "supported" only when the test used contrast evidence.

def r_artifact(e):
    if e.reason in ("local_error",):
        return "local error"


def r_network_wide(e):
    if e.level == 0 and e.net_wide:
        return e.net_wide


def network_wide_conf(e):
    """The drop itself is supported when the server is up over TCP and
    aioquic gets nothing either; provider vs path stays a hypothesis."""
    return "supported" if e.tcp_ok and not e.aioquic_ok else "hypothesized"


def r_no_listener(e):
    if e.level == 0 and e.reason == "icmp_unreachable" and e.tcp_ok:
        return "TCP up; closed port " + (e.closed or "not probed")


def r_udp_dropped(e):
    if e.level == 0 and e.reason == "timeout" and e.tcp_ok and not e.aioquic_ok:
        return "UDP 443 only (closed port answers ICMP)" if e.closed == "icmp" else "no ICMP from the host"


def r_host_not_serving(e):
    if e.level == 0 and e.tcp_down:
        return "TCP " + e.tcp.get("stage", "")


def r_edge_refuses(e):
    if e.level == 1 and e.reason == "tls_alert" and alert(e.err) in (40, 120) and e.tcp_ok \
            and e.aioquic_handshake_fails:
        return f"alert {alert(e.err)}; TCP up; aioquic refused too"


def r_lb(e):
    if e.reason == "stateless_reset" or "INVALID_TOKEN" in e.err:
        if e.intermittent or e.aioquic_ok:
            return ("stateless reset" if e.reason == "stateless_reset" else "INVALID_TOKEN") + \
                ("; intermittent in repeats" if e.intermittent else "; aioquic succeeded")


def r_quic_stack(e):
    if e.level == 1 and e.reason in ("tls_alert", "transport_error") and e.aioquic_handshake_fails:
        return (f"alert {alert(e.err)}" if alert(e.err) else e.err[:40]) + "; aioquic fails too"


def r_stall(e):
    if e.level == 1 and e.reason in ("timeout", "timeout_no_server_initial") and e.has_diag:
        return e.reason


def r_version(e):
    if e.reason == "version_negotiation":
        return "version negotiation"


def r_name_not_served(e):
    if e.level == 2 and e.reason == "cert_hostname" and e.tcp_cert_bad:
        return "certificate for another name over TCP too"
    if e.level == 1 and e.reason == "tls_alert" and e.tcp.get("stage") in ("tls", "cert") \
            and e.aioquic_handshake_fails:
        return f"QUIC alert {alert(e.err)}; TLS over TCP fails too ({e.tcp.get('stage')})"


def r_split_tls(e):
    if e.level == 2 and e.tcp_ok:
        return e.reason + " over QUIC only"


def r_cert_both(e):
    if e.level == 2 and e.tcp_cert_bad:
        return e.reason + " over TCP too"


def r_h1_headers(e):
    if e.level == 3 and "invalid header field name" in e.err:
        m = re.search(r'name: "([^"]+)"', e.err)
        return m.group(1) if m else "connection-specific header"


def r_h3_timeout_intermittent(e):
    if e.level == 3 and e.reason == "timeout" and (
            e.intermittent or e.aioquic_ok or e.persistence in ("transient", "vantage-dependent")):
        return "works again in " + ", ".join(
            x for x, ok in (("repeats", e.intermittent), ("aioquic", e.aioquic_ok),
                            ("recheck", e.persistence in ("transient", "vantage-dependent"))) if ok)


def r_h3_no_response(e):
    if e.level == 3 and e.reason == "timeout" and e.persistence == "persistent" and e.has_diag \
            and not e.aioquic_ok:
        return "fails from both vantage points and with aioquic"


def r_h3_error(e):
    if e.level == 3 and e.reason in ("http_error", "transport_error", "tls_alert", "unknown"):
        return e.err[:50]


RULES = [
    ("artifact", r_artifact, "supported"),
    ("network_wide", r_network_wide, network_wide_conf),
    ("no_quic_listener", r_no_listener, "supported"),
    ("udp_dropped", r_udp_dropped, "supported"),
    ("host_not_serving", r_host_not_serving, "supported"),
    ("edge_refuses", r_edge_refuses, "supported"),
    ("name_not_served", r_name_not_served, "supported"),
    ("load_balancing", r_lb, "supported"),
    ("quic_stack_error", r_quic_stack, "supported"),
    ("handshake_stall", r_stall, "hypothesized"),
    ("version_mismatch", r_version, "supported"),
    ("split_tls", r_split_tls, "supported"),
    ("cert_invalid_both", r_cert_both, "supported"),
    ("h1_headers_in_h3", r_h1_headers, "supported"),
    ("h3_timeout_intermittent", r_h3_timeout_intermittent, "supported"),
    ("h3_no_response", r_h3_no_response, "supported"),
    ("h3_error", r_h3_error, "hypothesized"),
]

# Fallback when no rule matched: a cause from the level and reason alone.
FALLBACK = {
    (0, "timeout"): "udp_dropped", (0, "icmp_unreachable"): "no_quic_listener",
    (1, "tls_alert"): "edge_refuses", (1, "transport_error"): "quic_stack_error",
    (2, "cert_hostname"): "name_not_served", (2, "cert_expired"): "cert_invalid_both",
    (2, "cert_unknown_authority"): "cert_invalid_both", (3, "timeout"): "h3_no_response",
    (3, "stateless_reset"): "load_balancing",
}


def diagnose(e):
    for cause, test, conf in RULES:
        detail = test(e)
        if detail:
            return cause, conf(e) if callable(conf) else conf, detail
    if (e.level, e.reason) in FALLBACK:
        return FALLBACK[(e.level, e.reason)], "hypothesized", "level and reason only"
    return "unexplained", "hypothesized", f"L{e.level} {e.reason}"


# ---- networks ----

def org_country(path):
    """AS number -> country code of its organization (CAIDA as-org2info)."""
    country, aut, section = {}, {}, None
    with gzip.open(path, "rt", errors="replace") as f:
        for line in f:
            if line.startswith("# format:org_id"):
                section = "org"
            elif line.startswith("# format:aut"):
                section = "aut"
            elif not line.startswith("#"):
                p = line.rstrip("\n").split("|")
                if section == "org" and len(p) >= 4:
                    country[p[0]] = p[3]
                elif section == "aut" and len(p) >= 4:
                    aut[int(p[0])] = p[3]
    return {a: country.get(o, "") for a, o in aut.items()}


def network_rates(path, asm):
    """Per AS: probed and failing domains in the breadth scan (one pass)."""
    best = {}
    doms_as = collections.defaultdict(set)
    n = 0
    for e in stream(path):
        if e.get("tier") == "control" or e["level"] < 0:
            continue
        d = e["domain"]
        best[d] = max(best.get(d, -1), e["level"])
        doms_as[d].add(asm.asn(e["address"]))
        n += 1
        if n % 1_000_000 == 0:
            print(f"  breadth: {n:,} endpoints", file=sys.stderr, flush=True)
    probed, failing = collections.Counter(), collections.Counter()
    for d, asns in doms_as.items():
        for a in asns:
            probed[a] += 1
            if best[d] <= 3:
                failing[a] += 1
    return probed, failing


# ---- main ----

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--recheck-us", default="data/recheck-us")
    ap.add_argument("--recheck-eu", default="data/recheck-eu")
    ap.add_argument("--repeats", default="data/repeat-us-*")
    ap.add_argument("--diag", default="data/diag-us/diag.jsonl")
    ap.add_argument("--breadth", default="data/breadth1")
    ap.add_argument("--before", help="rows to diagnose (default <recheck-us>/before.jsonl)")
    ap.add_argument("--fetch", help="HTTP/2 baseline (default <recheck-us>/fetch.jsonl)")
    ap.add_argument("--rates", help="classified rows for network rates (default <breadth>/classified.jsonl, "
                    "or --before when given)")
    ap.add_argument("--title", default="breadth1", help="name of the diagnosed scan in the report")
    ap.add_argument("--asdate", default="20261028")
    ap.add_argument("-o", default="data/diagnosis")
    a = ap.parse_args()
    os.makedirs(a.o, exist_ok=True)

    before_path = a.before or os.path.join(a.recheck_us, "before.jsonl")
    before = [e for e in stream(before_path) if e.get("tier") != "control"]

    def optional(path):
        return {e["id"]: e for e in stream(path)} if os.path.exists(path) else {}
    us = optional(os.path.join(a.recheck_us, "classified.jsonl"))
    eu = optional(os.path.join(a.recheck_eu, "classified.jsonl"))
    rep = collections.defaultdict(lambda: [0, 0])
    for path in sorted(glob.glob(os.path.join(a.repeats, "classified.jsonl"))):
        for e in stream(path):
            if e["level"] >= 0:
                rep[e["id"]][1] += 1
                rep[e["id"]][0] += works(e)
    diag = {}
    for r in stream(a.diag):
        for i in r["ids"]:
            diag[i] = r
    print(f"before {len(before):,}, recheck us {len(us):,} eu {len(eu):,}, repeats {len(rep):,}, "
          f"diag {len(diag):,} endpoint ids", file=sys.stderr, flush=True)

    # Networks: AS of every failing endpoint, and network-wide failure.
    files = find_asdata(a.asdate)
    asm = ASMap(*files) if files else None
    net_wide, as_label, country = {}, {}, {}
    a.rates_name = "the rates input"
    if asm:
        country = org_country(files[2])
        rates = a.rates or a.before or os.path.join(a.breadth, "classified.jsonl")
        a.rates_name = os.path.basename(os.path.dirname(os.path.abspath(rates))) or rates
        probed, failing_n = network_rates(rates, asm)
        for asn, n in probed.items():
            if n >= NETWORK_MIN and failing_n[asn] / n >= NETWORK_SHARE:
                net_wide[asn] = f"{asm.label(asn)} ({country.get(asn, '?')}): {failing_n[asn]}/{n} domains fail"
    else:
        print("warning: no AS data; network-wide rule off", file=sys.stderr)

    # Where the advertisement sits, and the Server header (breadth1 baseline).
    final, server = {}, {}
    for f in stream(a.fetch or os.path.join(a.recheck_us, "fetch.jsonl")):
        if f.get("final_status") is not None:
            final[f["domain"]] = urllib.parse.urlsplit(f.get("final_url") or "").hostname
        server[f["domain"]] = ((f.get("server_headers") or {}).get("Server") or "").split("/")[0].strip()[:24]

    # Endpoints.
    rows = []
    by_dom = collections.defaultdict(list)
    for b in before:
        by_dom[b["domain"]].append(b)
        if b["level"] < 0 or not ep_fails(b):
            continue
        asn = asm.asn(b["address"]) if asm else None
        ev = Evidence(b, us.get(b["id"]), eu.get(b["id"]), tuple(rep.get(b["id"], (0, 0))), diag.get(b["id"]),
                      net_wide.get(asn))
        cause, conf, detail = diagnose(ev)
        rows.append({"id": b["id"], "domain": b["domain"], "rank": b.get("rank"), "tier": b.get("tier"),
                     "address": b["address"], "family": b["family"], "origin_host": b["origin_host"],
                     "signals": b["signals"], "level": b["level"], "reason": b["reason"],
                     "as": asm.label(asn) if asm else None, "country": country.get(asn, "") if asm else "",
                     "cause": cause, "confidence": conf, "detail": detail,
                     "persistence": ev.persistence, "repeats": list(ev.rep),
                     "us": us[b["id"]]["level"] if b["id"] in us else None,
                     "eu": eu[b["id"]]["level"] if b["id"] in eu else None,
                     "tcp": ev.tcp.get("stage"), "aioquic": ev.quic.get("stage"), "closed": ev.closed,
                     **({"history": b["history"], "tum": b.get("tum"), "address_today": b.get("address_today"),
                         "advertises_today": b.get("advertises_today")} if "history" in b else {})})
    with open(os.path.join(a.o, "endpoints.jsonl"), "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")

    # Domains.
    ep_by_id = {r["id"]: r for r in rows}
    doms = []
    for d, eps in by_dom.items():
        probed = [e for e in eps if e["level"] >= 0]
        if not probed:
            continue
        oc = outcome(probed)
        if oc not in FAILING:
            continue
        best = max(e["level"] for e in probed)
        top = [ep_by_id[e["id"]] for e in probed if e["level"] == best and e["id"] in ep_by_id]
        cc = collections.Counter(r["cause"] for r in top)
        cause = cc.most_common(1)[0][0] if cc else "unexplained"
        confs = [r["confidence"] for r in top if r["cause"] == cause]
        conf = min(confs, key=CONF.index) if confs else "hypothesized"

        def dom_fails(m):
            got = [m[e["id"]] for e in probed if e["id"] in m and m[e["id"]]["level"] >= 0]
            return None if not got else outcome(got) in FAILING
        fu, fe = dom_fails(us), dom_fails(eu)
        if not eu:
            # No second vantage point at all (e.g. a one-VM test run).
            pers = "unknown" if fu is None else "persistent (one vantage)" if fu else "transient"
        else:
            pers = "unknown" if fu is None and fe is None else \
                "persistent" if fu and fe else "vantage-dependent" if fu or fe else "transient"
        origins = {e["origin_host"] for e in probed}
        where = "no_baseline" if d not in final else "final" if final[d] in origins else "redirect_hop"
        doms.append({"domain": d, "rank": probed[0].get("rank"), "outcome": oc, "where": where,
                     "server": server.get(d, ""), "cause": cause, "confidence": conf,
                     "causes": dict(cc), "persistence": pers})
    with open(os.path.join(a.o, "domains.jsonl"), "w") as f:
        for r in doms:
            f.write(json.dumps(r) + "\n")

    report(a, rows, doms, net_wide)


def report(a, rows, doms, net_wide):
    md = []
    p = md.append
    p(f"# Diagnosis of {a.title} failures\n")
    p("Rules: `scripts/diagnose.py` (RULES), ordered rules in the paper (Table 10). "
      "Evidence: breadth1, recheck from us-east and eu-central a day later (15 s timeout), five "
      "repeats of possibly intermittent endpoints, and contrast probes from us-east (TCP+TLS at the "
      "same address, aioquic handshake and GET, closed UDP port). Confidence: supported = contrast "
      "evidence matches the rule; hypothesized = level and reason only, or evidence that cannot "
      "separate causes from outside. No class is confirmed yet (lab or operators).\n")

    nd = len(doms)
    p("## Failing domains by cause\n")
    p(f"{nd:,} failing domains (breadth1 outcome L0-L3, origin not down). Cause = most common cause "
      "among the domain's endpoints at its best level.\n")
    cc = collections.Counter(r["cause"] for r in doms)
    conf = collections.Counter((r["cause"], r["confidence"]) for r in doms)
    pers = collections.Counter((r["cause"], r["persistence"]) for r in doms)
    trows = []
    for k, lab in CAUSES:
        if cc[k]:
            trows.append([lab, pct(cc[k], nd), f"{conf[(k, 'supported')]:,}", f"{conf[(k, 'hypothesized')]:,}",
                          f"{pers[(k, 'persistent')]:,}", f"{pers[(k, 'vantage-dependent')]:,}",
                          f"{pers[(k, 'transient')]:,}"])
    p(table(["Cause", "Domains", "Supported", "Hypothesized", "Persistent", "One vantage", "Transient"],
            trows) + "\n")
    sup = sum(1 for r in doms if r["confidence"] in ("confirmed", "supported"))
    une = cc["unexplained"]
    p(f"Coverage: {pct(sup, nd)} of failing domains have a cause at `supported` or better; "
      f"{pct(une, nd)} unexplained.\n")
    pc = collections.Counter(r["persistence"] for r in doms)
    p("Persistence (domain outcome in the recheck): " +
      ", ".join(f"{k} {pct(v, nd)}" for k, v in pc.most_common()) + ".\n")

    p("## Where the advertisement sits, by cause (domains)\n")
    wc = collections.Counter((r["cause"], r["where"]) for r in doms)
    p(table(["Cause", "Final site", "Redirect hop only", "No HTTPS site over TCP"],
            [[LABEL[k], f"{wc[(k, 'final')]:,}", f"{wc[(k, 'redirect_hop')]:,}", f"{wc[(k, 'no_baseline')]:,}"]
             for k, _ in CAUSES if cc[k]]) + "\n")

    ne = len(rows)
    p("## Failing endpoints: ladder reason -> cause\n")
    p(f"{ne:,} failing endpoints.\n")
    lr = collections.Counter((f"L{r['level']} {r['reason']}", r["cause"], r["confidence"]) for r in rows)
    p(table(["Level and reason", "Cause", "Confidence", "Endpoints"],
            [[k[0], LABEL[k[1]], k[2], f"{v:,}"] for k, v in sorted(lr.items(), key=lambda x: (x[0][0], -x[1]))
             if v >= 5]) + "\n")
    p("Rows with fewer than 5 endpoints are left out of this table (all are in endpoints.jsonl).\n")

    p("## Details within causes (endpoints, top 6 each)\n")
    det = collections.defaultdict(collections.Counter)
    for r in rows:
        det[r["cause"]][r["detail"]] += 1
    for k, lab in CAUSES:
        if det[k]:
            p(f"- **{lab}**: " + "; ".join(f"{d} ({n:,})" for d, n in det[k].most_common(6)))
    p("")

    p("## Server software by cause (domains, top 4 each)\n")
    sc = collections.defaultdict(collections.Counter)
    for r in doms:
        sc[r["cause"]][r["server"] or "-"] += 1
    for k, lab in CAUSES:
        if sc[k]:
            p(f"- {lab}: " + ", ".join(f"{s} {n:,}" for s, n in sc[k].most_common(4)))
    p("")

    hc = collections.Counter((r["cause"], r["history"]) for r in rows if r.get("history"))
    if hc:
        hs = sorted({h for _, h in hc})
        p("## Failing endpoints by cause and history (imported outcome vs today)\n")
        p(table(["Cause"] + hs, [[LABEL[k]] + [f"{hc[(k, h)]:,}" for h in hs]
                                 for k, _ in CAUSES if any(hc[(k, h)] for h in hs)]) + "\n")
        ac = collections.Counter((r["cause"], r.get("address_today"), bool(r.get("advertises_today")))
                                 for r in rows if r.get("history"))
        p("## Failing endpoints by cause and today's address status\n")
        p("current = the imported address is still in the domain's DNS today (only these describe a "
          "current deployment); adv = the domain advertises h3 today.\n")
        cols = [("current", True), ("current", False), ("stale", None), ("no_dns", None)]

        def cnt(k, s, adv):
            return sum(v for (c, ss, aa), v in ac.items() if c == k and ss == s and (adv is None or aa == adv))
        p(table(["Cause", "current, adv", "current, no adv", "stale", "no_dns"],
                [[LABEL[k]] + [f"{cnt(k, s, adv):,}" for s, adv in cols]
                 for k, _ in CAUSES if any(cnt(k, s, adv) for s, adv in cols)]) + "\n")

    p(f"## Networks with network-wide failure (>= {int(NETWORK_SHARE * 100)}% of >= {NETWORK_MIN} "
      f"probed domains fail in {a.rates_name})\n")
    for v in sorted(net_wide.values()):
        p(f"- {v}")
    p("")
    with open(os.path.join(a.o, "report.md"), "w") as f:
        f.write("\n".join(md) + "\n")
    print(f"wrote {a.o}/report.md, endpoints.jsonl ({ne:,}), domains.jsonl ({nd:,})", file=sys.stderr)


if __name__ == "__main__":
    main()
