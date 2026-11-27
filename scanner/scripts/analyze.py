#!/usr/bin/env python3
"""Cross-scan analysis for the paper. Standard library only.

usage: python3 -I scripts/analyze.py data/scan1 data/scan2 [data/scan3 ...]
           [--asdate YYYYMMDD] [--skip-domains FILE] [-o data/analysis]

Reads each run's classified.jsonl, fetch.jsonl and dns.jsonl and writes
<out>/report.md (all tables), <out>/domains.csv (one row per domain) and
<out>/summary.json. Control domains are left out of every count.

Provider attribution needs scripts/fetch_asdata.sh <YYYYMMDD>; --asdate
picks those files (default: the date of the last run).

--skip-domains leaves the listed domains (one per line) out of every count,
e.g. the robots.txt sensitivity check (scripts/robots_core.py).
"""
import argparse
import bisect
import collections
import csv
import gzip
import ipaddress
import json
import os
import re
import sys
import urllib.parse

# Domain outcome = the best level any of the domain's probed endpoints
# reaches, with measurement artifacts split out.
OUTCOMES = [
    ("works", "HTTP/3 works fully (L5)"),
    ("works_challenged", "HTTP/3 answers like HTTP/2, but both got a bot-filter page (L5)"),
    ("bot_filter", "HTTP/3 answers; differs only through bot filtering (L4)"),
    ("differs", "HTTP/3 answers; differs otherwise (L4)"),
    ("origin_down", "handshake ok; origin down over both protocols (L3)"),
    ("no_response", "handshake ok; no HTTP/3 response (L3)"),
    ("bad_cert", "certificate invalid (L2)"),
    ("handshake_fails", "QUIC answers; handshake fails (L1)"),
    ("no_udp", "advertised, no UDP reply (L0)"),
]
LABEL = dict(OUTCOMES)
FAILING = {"no_response", "bad_cert", "handshake_fails", "no_udp"}

# Where a domain's advertisement sits, relative to its HTTP/2 baseline. The
# proposal classifies each site by its final origin; the other two groups
# are reported next to it instead of being dropped.
WHERE = [
    ("final", "the final site advertises h3"),
    ("redirect_hop", "only a redirect hop advertises (the final site does not)"),
    ("no_baseline", "no working HTTPS site over TCP (TLS error, refused, or redirect to http://)"),
]
WHERE_LABEL = dict(WHERE)
WHERE_CATEGORY = {"redirect_hop": "advertisement on a redirector (our addition)",
                  "no_baseline": "stale advertisement"}

# Failure categories named in the proposal (Classification and Release):
# unresponsive endpoints, version mismatches, certificate errors,
# application-layer errors, stale or malformed advertisements, and Alt-Svc
# vs HTTPS record disagreement. IPv4 vs IPv6 is our addition. L1 handshake
# failures go under version mismatches, the proposal's L1 category, but
# are in practice TLS alerts: no version negotiation was seen (drafts are
# not probed).
TAXONOMY = {
    "no_udp": "unresponsive endpoint",
    "handshake_fails": "version mismatch / handshake error",
    "bad_cert": "certificate error",
    "no_response": "application-layer error",
    "differs": "application-layer error",
    "draft_alpn": "stale advertisement",
    "gquic_alpn": "stale advertisement",
    "draft_only": "stale advertisement",
    "altsvc_malformed": "malformed advertisement",
    "https_rr_hint_mismatch": "stale advertisement",
    "https_rr_hint_only": "malformed advertisement",
    "https_rr_mixed_modes": "malformed advertisement",
    "signals_disagree": "Alt-Svc vs HTTPS record disagreement",
    "family_disagree": "IPv4 vs IPv6 disagreement (not in the proposal list)",
}


def load(run, name):
    path = os.path.join(run, name)
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def outcome(eps):
    best = max(e["level"] for e in eps)
    if best == 5:
        l5 = {e["reason"] for e in eps if e["level"] == 5}
        return "works_challenged" if l5 == {"equivalent_challenged"} else "works"
    if best == 4:
        l4 = {e["reason"] for e in eps if e["level"] == 4}
        return "bot_filter" if all(r.startswith("bot_filter") for r in l4) else "differs"
    if best == 3:
        l3 = {e["reason"] for e in eps if e["level"] == 3}
        return "origin_down" if l3 == {"origin_unresponsive"} else "no_response"
    return {2: "bad_cert", 1: "handshake_fails", 0: "no_udp"}[best]


def works(eps):
    return any(e["level"] >= 4 for e in eps)


def ep_fails(e):
    """An endpoint failure, as for domains: below L4, origin not down."""
    return e["level"] <= 3 and e["reason"] != "origin_unresponsive"


# Published per-target figures for advertised endpoints, for the
# then-and-now table (values as published in the cited papers).
PRIOR = [
    ("2021", "Zirngibl et al., IMC '21, Sec. 5 / Table 4 (calendar week 18, drafts 29-34)",
     {"altsvc": "~85%", "https_rr": "~77%"}, {}),
    ("2023", "Zirngibl et al., WTMC '23, Sec. 4.3 / Table 5 (Feb-Mar 2023, HTTP HEAD)",
     {"https_rr": "93.64%"}, {"https_rr": "87.01%"}),
]


def target_rates(run):
    """Per (address, origin host) target and source, like the 2021 and 2023
    studies: handshake completed (any ALPN, certificate valid or not), any
    HTTP/3 response, and any response with bot challenges counted as errors.
    A target counts as a success if any of its endpoints succeeds."""
    hs, resp, strict = (collections.defaultdict(dict) for _ in range(3))
    for e in run.rows:
        if e["level"] < 0:
            continue
        k = (e["address"], e["origin_host"])
        src = e["source"]
        r = e["result"]
        h = e["level"] >= 2 or r.get("stage") == "alpn"
        got = e["level"] >= 4
        # Only a challenge on the HTTP/3 response itself counts; bot_filter_h2
        # means the HTTP/2 baseline was challenged and HTTP/3 answered.
        clean = got and e["reason"] != "bot_filter_h3" and not r.get("challenge")
        hs[src][k] = hs[src].get(k, False) or h
        resp[src][k] = resp[src].get(k, False) or got
        strict[src][k] = strict[src].get(k, False) or clean
    out = {}
    for src in ("altsvc", "https_rr"):
        n = len(hs[src])
        out[src] = {"targets": n,
                    "handshake": sum(hs[src].values()) / n if n else 0,
                    "response": sum(resp[src].values()) / n if n else 0,
                    "response_no_challenge": sum(strict[src].values()) / n if n else 0}
    return out


class Run:
    def __init__(self, path, skip=frozenset()):
        self.path = path
        self.name = os.path.basename(os.path.normpath(path))
        self.rows = [r for r in load(path, "classified.jsonl") if r["tier"] != "control" and r["domain"] not in skip]
        self.started, self.commit = "", ""
        log = os.path.join(path, "scan.log")
        if os.path.exists(log):
            with open(log) as f:
                m = re.match(r"== scan \S+ at (\S+), commit (\S+)", f.readline())
                if m:
                    self.started, self.commit = m.groups()
        self.by_domain = collections.defaultdict(list)
        for r in self.rows:
            if r["level"] >= 0:
                self.by_domain[r["domain"]].append(r)
        self.outcome = {d: outcome(e) for d, e in self.by_domain.items()}
        self.advertising = {r["domain"] for r in self.rows}
        self.server, final = {}, {}
        for f in load(path, "fetch.jsonl"):
            if f["domain"] in skip:
                continue
            s = (f.get("server_headers") or {}).get("Server") or ""
            self.server[f["domain"]] = s.split("/")[0].strip()[:24] or "-"
            if f.get("final_status") is not None:
                final[f["domain"]] = urllib.parse.urlsplit(f.get("final_url") or "").hostname
        self.where = {}
        for d, eps in self.by_domain.items():
            if d not in final:
                self.where[d] = "no_baseline"
            elif final[d] in {e["origin_host"] for e in eps}:
                self.where[d] = "final"
            else:
                self.where[d] = "redirect_hop"
        self.cnames = {h["host"]: h.get("cnames") or [] for h in load(path, "dns.jsonl")}


class ASMap:
    """Longest-prefix match over CAIDA prefix2as files, plus AS names."""

    def __init__(self, v4, v6, org):
        self.tables = {4: self._load(v4, 32), 6: self._load(v6, 128)}
        self.names = self._names(org)

    @staticmethod
    def _load(path, bits):
        by_len = collections.defaultdict(dict)
        with gzip.open(path, "rt") as f:
            for line in f:
                net, length, asns = line.split()
                length = int(length)
                asn = re.split(r"[_,]", asns)[0]  # first origin if MOAS or AS set
                key = int(ipaddress.ip_address(net)) >> (bits - length)
                by_len[length][key] = int(asn)
        return sorted(by_len.items(), reverse=True), bits

    @staticmethod
    def _names(path):
        org_name, aut = {}, {}
        section = None
        with gzip.open(path, "rt", errors="replace") as f:
            for line in f:
                if line.startswith("# format:org_id"):
                    section = "org"
                elif line.startswith("# format:aut"):
                    section = "aut"
                elif not line.startswith("#"):
                    p = line.rstrip("\n").split("|")
                    if section == "org" and len(p) >= 3:
                        org_name[p[0]] = p[2]
                    elif section == "aut" and len(p) >= 4:
                        aut[int(p[0])] = (p[2], p[3])
        return {a: org_name.get(o) or n for a, (n, o) in aut.items()}

    def asn(self, addr):
        ip = ipaddress.ip_address(addr)
        table, bits = self.tables[ip.version]
        n = int(ip)
        for length, nets in table:
            a = nets.get(n >> (bits - length))
            if a is not None:
                return a
        return None

    def label(self, asn):
        if asn is None:
            return "unrouted"
        return f"AS{asn} {self.names.get(asn, '?')[:40]}"


def pct(n, d):
    return f"{n:,} ({100 * n / d:.1f}%)" if d else f"{n:,}"


def table(head, rows):
    out = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", nargs="+")
    ap.add_argument("--asdate", help="YYYYMMDD of the prefix2as files (default: last run's date)")
    ap.add_argument("--skip-domains", help="file with domains to leave out, one per line")
    ap.add_argument("-o", "--out", default="data/analysis")
    a = ap.parse_args()

    skip = frozenset()
    if a.skip_domains:
        with open(a.skip_domains) as f:
            skip = frozenset(line.strip() for line in f if line.strip())
    runs = [Run(p, skip) for p in a.runs]
    last = runs[-1]
    os.makedirs(a.out, exist_ok=True)
    md, summary = [], {"runs": []}
    p = md.append
    p("# Cross-scan analysis\n")
    if skip:
        p(f"**{len(skip):,} domains from {a.skip_domains} left out of every count.**\n")
    p("Control domains excluded. A domain's outcome is the best level any of its "
      "probed endpoints reaches; bot filtering and origins that are down over both "
      "protocols are kept apart from HTTP/3 failures.\n")

    # 1. Per-run outcomes
    p("## Outcomes per scan\n")
    head = ["Outcome"] + [r.name for r in runs]
    rows = []
    for key, lab in OUTCOMES:
        rows.append([lab] + [pct(sum(1 for o in r.outcome.values() if o == key), len(r.outcome)) for r in runs])
    rows.append(["**failing (L0-L3, not origin down)**"] +
                [pct(sum(1 for o in r.outcome.values() if o in FAILING), len(r.outcome)) for r in runs])
    for key, lab in WHERE:
        rows.append([f"- failing, {lab}"] +
                    [pct(sum(1 for d, o in r.outcome.items() if o in FAILING and r.where[d] == key),
                         len(r.outcome)) for r in runs])
    rows.append(["domains probed"] + [f"{len(r.outcome):,}" for r in runs])
    rows.append(["domains whose final site advertises h3"] +
                [f"{sum(1 for w in r.where.values() if w == 'final'):,}" for r in runs])
    rows.append(["**failing, share of those**"] +
                [pct(sum(1 for d, o in r.outcome.items() if o in FAILING and r.where[d] == "final"),
                     sum(1 for w in r.where.values() if w == "final")) for r in runs])
    rows.append(["scan started (UTC)"] + [r.started[:16] for r in runs])
    rows.append(["commit"] + [r.commit for r in runs])
    p(table(head, rows) + "\n")
    for r in runs:
        summary["runs"].append({"name": r.name, "started": r.started, "commit": r.commit,
                                "probed_domains": len(r.outcome),
                                "outcomes": collections.Counter(r.outcome.values())})

    # 2. Stability across scans
    common = set.intersection(*(set(r.outcome) for r in runs))
    stab = {}
    for d in common:
        f = [r.outcome[d] in FAILING for r in runs]
        stab[d] = "stable-failing" if all(f) else "stable-working" if not any(f) else "intermittent"
    sc = collections.Counter(stab.values())
    p(f"## Stability across {len(runs)} scans\n")
    p(f"Domains probed in every scan: {len(common):,}.\n")
    p(table(["Label", "Domains"], [[k, pct(sc[k], len(common))] for k in
                                   ("stable-working", "stable-failing", "intermittent")]) + "\n")
    failing = sorted(d for d, s in stab.items() if s == "stable-failing")
    ft = collections.Counter(last.outcome[d] for d in failing)
    p("Stable-failing domains by failure type (last scan):\n")
    p(table(["Failure", "Domains", "Proposal category"],
            [[LABEL[k], pct(n, len(failing)), TAXONOMY.get(k, "")] for k, n in ft.most_common()]) + "\n")
    p("Stable-failing domains by where the advertisement sits (last scan):\n")
    wt = {k: collections.Counter(last.outcome[d] for d in failing if last.where[d] == k) for k, _ in WHERE}
    p(table(["Where", "Domains", "No UDP reply (L0)", "Handshake fails (L1)", "Invalid certificate (L2)",
             "No HTTP/3 response (L3)", "Proposal category", "Examples"],
            [[lab, pct(sum(wt[k].values()), len(failing))] +
             [wt[k][o] for o in ("no_udp", "handshake_fails", "bad_cert", "no_response")] +
             [WHERE_CATEGORY.get(k, "by failure type (above)"),
              ", ".join(sorted(d for d in failing if last.where[d] == k)[:6])]
             for k, lab in WHERE]) + "\n")
    summary["stable_failing_where"] = {k: dict(v) for k, v in wt.items()}
    inter = sorted(d for d, s in stab.items() if s == "intermittent")
    p(f"Intermittent domains ({len(inter)}): " +
      ", ".join(f"{d} [{' '.join(r.outcome[d] for r in runs)}]" for d in inter[:30]) +
      (" ..." if len(inter) > 30 else "") + "\n")
    summary["stability"] = dict(sc)

    # Endpoint-level stability
    ep = [ {r2["id"]: r2 for r2 in r.rows if r2["level"] >= 0} for r in runs]
    ecommon = set.intersection(*(set(e) for e in ep))
    efail = lambda r2: r2["level"] <= 3 and r2["reason"] != "origin_unresponsive"
    es = collections.Counter("stable-failing" if all(efail(e[i]) for e in ep) else
                             "stable-working" if not any(efail(e[i]) for e in ep) else "intermittent"
                             for i in ecommon)
    p(f"Endpoints probed in every scan: {len(ecommon):,}; " +
      ", ".join(f"{k} {pct(es[k], len(ecommon))}" for k in ("stable-working", "stable-failing", "intermittent")) + ".\n")

    # Partial failures: domains whose outcome is not failing, but with some
    # failing endpoints (a client may still land on a broken address).
    def partial(run):
        out = {}
        for d, eps in run.by_domain.items():
            if run.outcome[d] in FAILING:
                continue
            bad = [e for e in eps if ep_fails(e)]
            if bad:
                out[d] = bad
        return out
    parts = [partial(r) for r in runs]
    lp = parts[-1]
    p("## Partial failures\n")
    p("Domains that deliver HTTP/3 on some endpoints but have other advertised "
      "endpoints that fail (below L4, origin not down). A client may be sent to "
      "a failing one.\n")
    p(table(["Scan", "Partially failing domains (share of domains not failing)"],
            [[r.name, pct(len(pt), sum(1 for o in r.outcome.values() if o not in FAILING))]
             for r, pt in zip(runs, parts)]) + "\n")
    stable_p = set(lp)
    for pt in parts[:-1]:
        stable_p &= set(pt)
    p(f"Partially failing in every scan: {len(stable_p):,}.\n")
    kind = collections.Counter()
    for d, bad in lp.items():
        eps = last.by_domain[d]
        fams = {e["family"] for e in bad}
        srcs = {e["source"] for e in bad}
        good_fams = {e["family"] for e in eps if not ep_fails(e)}
        good_srcs = {e["source"] for e in eps if not ep_fails(e)}
        if fams - good_fams:
            kind["a whole address family fails (e.g. all IPv6)"] += 1
        elif srcs - good_srcs:
            kind["all endpoints from one signal fail"] += 1
        else:
            kind["some addresses fail within a family and signal"] += 1
    p(f"What fails ({last.name}):\n")
    p(table(["Pattern", "Domains"], [[k, f"{n:,}"] for k, n in kind.most_common()]) + "\n")
    lv = collections.Counter(e["level"] for bad in lp.values() for e in bad)
    share = sorted(len(b) / len(last.by_domain[d]) for d, b in lp.items())
    med = share[len(share) // 2] if share else 0
    p(f"Failing endpoints of these domains by level: " +
      ", ".join(f"L{k} {n:,}" for k, n in sorted(lv.items())) +
      f". Median share of a domain's endpoints that fail: {100 * med:.0f}%.\n")
    summary["partial"] = {r.name: len(pt) for r, pt in zip(runs, parts)}
    summary["partial_stable"] = len(stable_p)

    # Then and now: per-target rates comparable with 2021 and 2023
    p("## Then and now: per-target rates\n")
    p("Target = (address, domain) pair, per advertisement source, as in the 2021 and "
      "2023 studies. Handshake = handshake completed (certificate not checked). "
      "Response = any HTTP/3 response (2023 used HEAD, we use GET). "
      "\"No challenge\" also counts bot challenges as errors, as both studies did.\n")
    rows = []
    for year, src_text, hsr, rsr in PRIOR:
        rows.append([year, src_text, hsr.get("altsvc", "-"), hsr.get("https_rr", "-"),
                     "-", rsr.get("https_rr", "-"), "-"])
    tr = {r.name: target_rates(r) for r in runs}
    for r in runs:
        t = tr[r.name]
        rows.append([r.started[:10], f"ours, {r.name} ({t['altsvc']['targets']:,} Alt-Svc / "
                     f"{t['https_rr']['targets']:,} HTTPS-record targets)",
                     f"{100 * t['altsvc']['handshake']:.1f}%", f"{100 * t['https_rr']['handshake']:.1f}%",
                     f"{100 * t['altsvc']['response']:.1f}% / {100 * t['altsvc']['response_no_challenge']:.1f}%",
                     f"{100 * t['https_rr']['response']:.1f}%",
                     f"{100 * t['https_rr']['response_no_challenge']:.1f}%"])
    p(table(["When", "Source", "Handshake, Alt-Svc", "Handshake, HTTPS record",
             "Response, Alt-Svc (all / no challenge)", "Response, HTTPS record",
             "Response, HTTPS record, no challenge"], rows) + "\n")
    p("Caveats: different populations (Internet-wide lists per IP and domain in 2021/2023, "
      "a Tranco sample here), draft QUIC in 2021, HEAD vs GET. Compare direction and size, "
      "not exact values.\n")
    summary["target_rates"] = tr

    # 3. By tier and by signal
    def signal(eps_all):
        s = {e["signals"] for e in eps_all}
        return "both" if "both" in s or len(s) > 1 else s.pop()
    all_eps = collections.defaultdict(list)
    for r2 in last.rows:
        all_eps[r2["domain"]].append(r2)
    tier = {d: e[0]["tier"] for d, e in all_eps.items()}
    sig = {d: signal(e) for d, e in all_eps.items()}
    for title, key, order in (("popularity tier", tier, ("top10k", "10k-100k", "100k-1m")),
                              ("advertising signal", sig, ("both", "altsvc_only", "https_rr_only"))):
        p(f"## Stable failures by {title}\n")
        rows = []
        for k in order:
            ds = [d for d in common if key.get(d) == k]
            nf = sum(1 for d in ds if stab[d] == "stable-failing")
            rows.append([k, f"{len(ds):,}", pct(nf, len(ds))])
        p(table([title.capitalize(), "Domains in every scan", "Stable-failing"], rows) + "\n")

    # 4. IPv4 vs IPv6, last scan
    fam = collections.Counter()
    c2 = []
    for d, eps in last.by_domain.items():
        v4 = [e for e in eps if e["family"] == "ipv4"]
        v6 = [e for e in eps if e["family"] == "ipv6"]
        if not v4 or not v6:
            fam["one family probed"] += 1
            continue
        w4, w6 = works(v4), works(v6)
        k = "both work" if w4 and w6 else "IPv4 only works" if w4 else "IPv6 only works" if w6 else "both fail"
        fam[k] += 1
        if w4 != w6:
            c2.append(d)
    p(f"## IPv4 vs IPv6 ({last.name})\n")
    p(table(["Domains", "Count"], [[k, f"{n:,}"] for k, n in fam.most_common()]) + "\n")
    p("Examples: " + ", ".join(sorted(c2)[:20]) + "\n")

    # 5. Alt-Svc vs HTTPS record, last scan
    c1 = collections.Counter()
    c1ex = []
    for d, eps in last.by_domain.items():
        a_ = [e for e in eps if e["source"] == "altsvc"]
        h_ = [e for e in eps if e["source"] == "https_rr"]
        if not a_ or not h_:
            continue
        wa, wh = works(a_), works(h_)
        k = "both work" if wa and wh else "Alt-Svc endpoints only" if wa else "HTTPS-record endpoints only" if wh else "both fail"
        c1[k] += 1
        if wa != wh:
            c1ex.append(d)
    flags = collections.Counter()
    fdom = collections.defaultdict(set)
    for r2 in last.rows:
        for fl in r2.get("flags") or []:
            fdom[fl].add(r2["domain"])
    p(f"## Alt-Svc vs HTTPS record ({last.name})\n")
    p("Domains with probed endpoints from both signals:\n")
    p(table(["Which endpoints work", "Domains"], [[k, f"{n:,}"] for k, n in c1.most_common()]) + "\n")
    p(f"Advertisement disagreement flags: h3 port differs on {len(fdom['signals_port_disagree']):,} domains, "
      f"h3 only in one signal on {len(fdom['signals_alpn_disagree']):,}. Examples of different outcomes: "
      + ", ".join(sorted(c1ex)[:15]) + "\n")

    # 6. Advertisement findings, last scan
    p(f"## Advertisement findings ({last.name})\n")
    names = [("draft_alpn", "draft ALPN token (h3-29, h3-27, ...)"), ("gquic_alpn", "Google QUIC token (h3-Q050, ...)"),
             ("draft_only", "no plain h3, only draft or gQUIC tokens"), ("altsvc_malformed", "malformed Alt-Svc value"),
             ("altsvc_alt_host", "Alt-Svc names a different host"), ("https_rr_alias", "HTTPS record in AliasMode"),
             ("https_rr_hint_mismatch", "HTTPS address hints differ from DNS"), ("https_rr_hint_only", "only hints, no A/AAAA"),
             ("https_rr_mixed_modes", "AliasMode and ServiceMode mixed")]
    p(table(["Finding", "Domains", "Proposal category"],
            [[lab, f"{len(fdom[k]):,}", TAXONOMY.get(k, "")] for k, lab in names if fdom[k]]) + "\n")

    # 7. Providers
    asdate = a.asdate or last.started[:10].replace("-", "")
    asdir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lists", "asdata")
    def find(prefix):
        if not os.path.isdir(asdir):
            return None
        m = sorted(f for f in os.listdir(asdir) if f.startswith(prefix))
        return os.path.join(asdir, m[-1]) if m else None
    v4, v6 = find(f"routeviews-rv2-{asdate}"), find(f"routeviews-rv6-{asdate}")
    orgs = sorted(f for f in os.listdir(asdir) if f.endswith("as-org2info.txt.gz") and f[:8] <= asdate) if os.path.isdir(asdir) else []
    domain_as = collections.defaultdict(set)
    if v4 and v6 and orgs:
        asm = ASMap(v4, v6, os.path.join(asdir, orgs[-1]))
        p(f"## Providers ({last.name}; {os.path.basename(v4)}, {os.path.basename(v6)}, {orgs[-1]})\n")
        fail_as = collections.Counter()
        adv_as = collections.defaultdict(set)
        for d, eps in last.by_domain.items():
            for e in eps:
                lab = asm.label(asm.asn(e["address"]))
                domain_as[d].add(lab)
                adv_as[lab].add(d)
        for d in failing:
            bad = {asm.label(asm.asn(e["address"])) for e in last.by_domain[d] if e["level"] <= 3}
            for lab in bad:
                fail_as[lab] += 1
        p("Networks of the failing endpoints of stable-failing domains:\n")
        p(table(["Network (origin AS)", "Stable-failing domains", "Advertising domains there", "Rate"],
                [[k, n, len(adv_as[k]), f"{100 * n / len(adv_as[k]):.1f}%"] for k, n in fail_as.most_common(25)]) + "\n")
        big = [(k, ds) for k, ds in adv_as.items() if len(ds) >= 100]
        p("Large networks (100+ advertising domains): stable-failing share\n")
        p(table(["Network", "Advertising domains", "Stable-failing"],
                [[k, f"{len(ds):,}", pct(sum(1 for d in ds if stab.get(d) == 'stable-failing'), len(ds))]
                 for k, ds in sorted(big, key=lambda kv: -len(kv[1]))]) + "\n")
        summary["providers_failing"] = fail_as.most_common(50)
    else:
        p(f"## Providers\n\nNo AS data for {asdate}: run scripts/fetch_asdata.sh {asdate}.\n")

    srv = collections.Counter(last.server.get(d, "-") for d in failing)
    srv_all = collections.Counter(last.server.get(d, "-") for d in common)
    p("HTTP/2 `Server` header of stable-failing domains (share of all domains with that header):\n")
    p(table(["Server", "Stable-failing", "All domains", "Rate"],
            [[k, n, srv_all[k], f"{100 * n / srv_all[k]:.1f}%"] for k, n in srv.most_common(12)]) + "\n")

    p("## Caveats for reading these tables\n")
    p("- Network rates on small counts (a few domains) are anecdotes, not rates.\n"
      "- A network where every advertising domain fails can be a path effect rather than "
      "a server problem: e.g. national filtering of QUIC/UDP on the way to some countries' "
      "networks. Check those from a second vantage point before calling them site failures.\n"
      "- The `Server` header comes from the HTTP/2 baseline, which can be a CDN or proxy in "
      "front of the HTTP/3 endpoint.\n"
      "- A domain counts once per network it has endpoints in, so network rows can overlap.\n")

    # domains.csv
    with open(os.path.join(a.out, "domains.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["domain", "tier", "signals", "stability"] + [r.name for r in runs] +
                   ["where", "http2_server", "networks"])
        for d in sorted(set().union(*(r.outcome for r in runs))):
            w.writerow([d, tier.get(d, ""), sig.get(d, ""), stab.get(d, "")] +
                       [r.outcome.get(d, "") for r in runs] +
                       [last.where.get(d, ""), last.server.get(d, ""), "; ".join(sorted(domain_as.get(d, ())))])

    with open(os.path.join(a.out, "report.md"), "w") as f:
        f.write("\n".join(md))
    with open(os.path.join(a.out, "summary.json"), "w") as f:
        json.dump(summary, f, indent=2, default=dict)
    print("\n".join(md))
    print(f"\nwrote {a.out}/report.md, domains.csv, summary.json", file=sys.stderr)


if __name__ == "__main__":
    main()
