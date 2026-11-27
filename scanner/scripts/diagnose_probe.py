#!/usr/bin/env python3
"""Contrast probes for failing endpoints.

Reads before.jsonl from recheck_prep.py and, for every failing endpoint
(analyze.ep_fails), collects evidence the QUIC probe alone cannot give:

  tcp     TCP+TLS to the same address and the origin's port, origin
          hostname as SNI, certificate verified: is the server up there,
          and does its TCP certificate verify?
  quic    a QUIC handshake with aioquic (an independent QUIC stack) to the
          advertised address, port and ALPN; if it completes, one HTTP/3
          GET of the same URL (status only)
  closed  for L0 endpoints: one small UDP datagram to port 33434 (closed
          on almost every host; the traceroute port). ICMP port unreachable
          there while UDP 443 stays silent means UDP 443 is filtered (or
          ignored) specifically; silence on both means all UDP is filtered
          or ICMP is suppressed.
  vn      (added for the 1M rescans) for L0 and L1 endpoints: a QUIC
          Initial-sized datagram (1200 bytes) with the reserved version
          0x1a1a1a1a to the advertised address and port, as the TUM ZMap
          module sends. A Version Negotiation reply means a QUIC stack
          listens there, whatever happens to our handshake.
  nosni   (1M rescans) for L1 endpoints: an aioquic handshake without SNI
          and without certificate verification, as QScanner's first
          stage. Completes without SNI but fails with it: the server
          refuses the name, not QUIC.
  trace   (1M rescans, --trace) for L0 addresses: hop-limited copies of the
          vn datagram to UDP 443 and the same datagram to the closed port,
          TTL 1..--trace-max-ttl, ICMP read with IP_RECVERR (no root
          needed). The last hop that answers on each port shows where UDP
          443 stops: at the destination's last hop (server side) or
          earlier on the path (network side).

Each probe is done once per distinct target (TCP per address, port and SNI;
QUIC per address, port, SNI and ALPN; closed port per address) and shared by
the endpoints that need it. Politeness as in the scans: at most one
connection start per second per address and ten per /24 (IPv4) or /48
(IPv6), one address's probes one after another, the do-not-scan list, the
study's User-Agent.

setup (once):  python3 -m venv .venv && .venv/bin/pip install aioquic
usage: .venv/bin/python -I scripts/diagnose_probe.py data/recheck-us/before.jsonl \
           -o data/diag-us/diag.jsonl --user-agent "..." [--workers 200]
Test against the local test server (testserver/testserver running):
       .venv/bin/python -I scripts/diagnose_probe.py data/selftest-X/classified.jsonl \
           -o /tmp/diag.jsonl --ca testserver/certs/ca.pem --all
"""
import argparse
import asyncio
import concurrent.futures
import hashlib
import ipaddress
import json
import logging
import os
import random
import socket
import ssl
import struct
import sys
import time
import urllib.parse

from aioquic.asyncio import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated, HandshakeCompleted

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from analyze import ep_fails  # noqa: E402

CLOSED_PORT = 33434
BROWSER_HEADERS = [(b"accept", b"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
                   (b"accept-language", b"en-US,en;q=0.9"), (b"accept-encoding", b"gzip")]
ADDR_INTERVAL = 1.0    # seconds between connection starts to one address
PREFIX_INTERVAL = 0.1  # ... to one /24 or /48


def stream(path):
    with open(path) as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def load_exclude(path):
    try:
        lines = open(path).read().splitlines()
    except FileNotFoundError:
        return lambda d: False
    names = [ln.split("#")[0].strip().lower() for ln in lines]
    names = [n for n in names if n]
    return lambda d: any(d.lower() == n or d.lower().endswith("." + n) for n in names)


def prefix(addr):
    ip = ipaddress.ip_address(addr)
    bits = 24 if ip.version == 4 else 48
    return str(ipaddress.ip_network(f"{addr}/{bits}", strict=False))


def ms(start):
    return round((time.monotonic() - start) * 1000)


class Pacer:
    """Spaces connection starts per address and per prefix. Single event
    loop, so no lock is needed."""

    def __init__(self, addr_interval=ADDR_INTERVAL, prefix_interval=PREFIX_INTERVAL):
        self.next = {}
        self.addr_interval, self.prefix_interval = addr_interval, prefix_interval

    async def wait(self, addr):
        loop = asyncio.get_running_loop()
        p = prefix(addr)
        now = loop.time()
        t = max(now, self.next.get(addr, 0), self.next.get(p, 0))
        self.next[addr], self.next[p] = t + self.addr_interval, t + self.prefix_interval
        if t > now:
            await asyncio.sleep(t - now)


async def tcp_probe(addr, port, sni, ctx, timeout):
    start = time.monotonic()
    r = {"port": port}
    try:
        _, w = await asyncio.wait_for(
            asyncio.open_connection(addr, port, ssl=ctx, server_hostname=sni), timeout)
    except ssl.SSLCertVerificationError as e:
        r.update(ok=False, stage="cert", error=e.verify_message or str(e), ms=ms(start))
        return r
    except ssl.SSLError as e:
        r.update(ok=False, stage="tls", error=f"{e.reason or e}", ms=ms(start))
        return r
    except (asyncio.TimeoutError, TimeoutError):
        r.update(ok=False, stage="timeout", error="timeout", ms=ms(start))
        return r
    except OSError as e:
        r.update(ok=False, stage="tcp", error=f"{type(e).__name__}: {e.strerror or e}", ms=ms(start))
        return r
    s = w.get_extra_info("ssl_object")
    cert = s.getpeercert() or {}
    der = s.getpeercert(binary_form=True) or b""
    r.update(ok=True, stage="done", ms=ms(start), tls=s.version(), alpn=s.selected_alpn_protocol(),
             not_after=cert.get("notAfter"),
             issuer=dict(x[0] for x in cert.get("issuer", ())).get("organizationName"),
             cert_sha256=hashlib.sha256(der).hexdigest()[:16])
    w.close()
    try:
        await asyncio.wait_for(w.wait_closed(), 2)
    except Exception:
        pass
    return r


class Probe(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.alpn, self.term, self.h3 = None, None, None
        self.sid, self.resp = None, None

    def quic_event_received(self, ev):
        if isinstance(ev, HandshakeCompleted):
            self.alpn = ev.alpn_protocol
        elif isinstance(ev, ConnectionTerminated):
            self.term = ev
            if self.resp and not self.resp.done():
                self.resp.set_exception(ConnectionError("connection closed"))
        if self.h3 is not None:
            for h in self.h3.handle_event(ev):
                if isinstance(h, HeadersReceived) and h.stream_id == self.sid and not self.resp.done():
                    self.resp.set_result(dict(h.headers).get(b":status", b"").decode())

    async def get(self, authority, path, ua, browser_headers=False):
        self.h3 = H3Connection(self._quic)
        self.sid = self._quic.get_next_available_stream_id()
        self.resp = asyncio.get_running_loop().create_future()
        headers = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", authority.encode()),
                   (b":path", path.encode()), (b"user-agent", ua.encode())]
        # browser_headers: what h3scan sends (fetch.SetHeaders, plus the gzip
        # the quic-go http3 transport adds); for the L3 client check.
        headers += BROWSER_HEADERS if browser_headers else [(b"accept", b"*/*")]
        self.h3.send_headers(self.sid, headers, end_stream=True)
        self.transmit()
        return await self.resp


def term_info(t):
    if t is None:
        return {}
    return {"close_code": t.error_code, "close_frame": t.frame_type, "close_reason": (t.reason_phrase or "")[:120]}


async def quic_probe(addr, port, sni, alpn, url, ca, ua, timeout, browser_headers=False, request=True):
    cfg = QuicConfiguration(is_client=True, alpn_protocols=[alpn], server_name=sni, idle_timeout=timeout)
    if ca:
        cfg.load_verify_locations(cafile=ca)
    held = []

    def make(*a, **k):
        held.append(Probe(*a, **k))
        return held[-1]

    r = {"port": port, "alpn_offered": alpn}
    start = time.monotonic()
    try:
        async with asyncio.timeout(timeout):
            async with connect(addr, port, configuration=cfg, create_protocol=make, wait_connected=True) as p:
                r.update(handshake_ms=ms(start), alpn=p.alpn, version=hex(p._quic._version or 0))
                if not request:
                    # robots.txt disallows the page: handshake only.
                    r.update(ok=True, stage="handshake_only", ms=ms(start))
                    return r
                u = urllib.parse.urlsplit(url)
                try:
                    async with asyncio.timeout(timeout):
                        status = await p.get(u.netloc, (u.path or "/") + (f"?{u.query}" if u.query else ""), ua,
                                             browser_headers)
                    r.update(ok=True, stage="done", status=status, ms=ms(start))
                except (asyncio.TimeoutError, TimeoutError):
                    r.update(ok=False, stage="http", error="timeout", ms=ms(start), **term_info(p.term))
                except Exception as e:  # malformed responses, resets: record and go on
                    r.update(ok=False, stage="http", error=f"{type(e).__name__}: {e}"[:160], ms=ms(start),
                             **term_info(p.term))
    except (asyncio.TimeoutError, TimeoutError):
        # The outer timeout covers the request too and usually fires first;
        # after a completed handshake it is a request timeout.
        if "stage" not in r:
            stage = "http" if "handshake_ms" in r else "handshake"
            r.update(ok=False, stage=stage, error="timeout", ms=ms(start))
    except Exception as e:
        if "stage" not in r:
            r.update(ok=False, stage="handshake", error=f"{type(e).__name__}: {e}"[:160], ms=ms(start))
    if "stage" not in r:
        r.update(ok=False, stage="handshake", error="no result", ms=ms(start))
    if held and not r["ok"] and "close_code" not in r:
        r.update(term_info(held[-1].term))
    return r


class Closed(asyncio.DatagramProtocol):
    def __init__(self):
        self.err = asyncio.get_running_loop().create_future()

    def error_received(self, exc):
        if not self.err.done():
            self.err.set_result(exc)


async def closed_probe(addr, wait):
    """One datagram to CLOSED_PORT; Linux reports ICMP errors on a
    connected UDP socket (port unreachable -> ConnectionRefusedError)."""
    loop = asyncio.get_running_loop()
    fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
    tr, pr = await loop.create_datagram_endpoint(Closed, remote_addr=(addr, CLOSED_PORT), family=fam)
    start = time.monotonic()
    try:
        tr.sendto(b"http3-scan research probe; see the opt-out page at the scanning address")
        try:
            exc = await asyncio.wait_for(pr.err, wait)
            name = type(exc).__name__
            return {"port": CLOSED_PORT, "result": "icmp", "error": f"{name}: {exc.strerror or exc}", "ms": ms(start)}
        except (asyncio.TimeoutError, TimeoutError):
            return {"port": CLOSED_PORT, "result": "silent", "ms": ms(start)}
    finally:
        tr.close()


VN_VERSION = 0x1A1A1A1A  # reserved "greased" version (RFC 9000 15), as the TUM ZMap module uses
VN_SIZE = 1200            # servers answer only Initial-sized datagrams


def vn_packet(marker=0):
    """A long-header datagram with an unsupported version, padded to
    VN_SIZE. The first DCID byte carries marker (the TTL in traces)."""
    dcid = bytes([marker & 0xFF]) + os.urandom(7)
    scid = os.urandom(8)
    pkt = bytes([0xC0 | (os.urandom(1)[0] & 0x0F)]) + struct.pack("!I", VN_VERSION)
    pkt += bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid
    return pkt + b"\x00" * (VN_SIZE - len(pkt))


def parse_vn(b):
    """Versions listed in a Version Negotiation packet, or None."""
    if len(b) < 7 or not b[0] & 0x80 or b[1:5] != b"\x00\x00\x00\x00":
        return None
    i = 5
    i += 1 + b[i]
    if i >= len(b):
        return None
    i += 1 + b[i]
    return [b[j:j + 4].hex() for j in range(i, len(b) - 3, 4)]


class Datagrams(asyncio.DatagramProtocol):
    def __init__(self):
        self.got = asyncio.get_running_loop().create_future()

    def datagram_received(self, data, addr):
        if not self.got.done():
            self.got.set_result(data)

    def error_received(self, exc):
        if not self.got.done():
            self.got.set_exception(exc)


async def vn_probe(addr, port, wait):
    """One forced version negotiation: vn (versions listed), other (some
    other reply), icmp, or silent."""
    loop = asyncio.get_running_loop()
    fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
    tr, pr = await loop.create_datagram_endpoint(Datagrams, remote_addr=(addr, port), family=fam)
    start = time.monotonic()
    try:
        tr.sendto(vn_packet())
        try:
            data = await asyncio.wait_for(pr.got, wait)
        except (asyncio.TimeoutError, TimeoutError):
            return {"port": port, "result": "silent", "ms": ms(start)}
        except OSError as e:
            return {"port": port, "result": "icmp", "error": f"{type(e).__name__}: {e.strerror or e}",
                    "ms": ms(start)}
        versions = parse_vn(data)
        if versions is not None:
            return {"port": port, "result": "vn", "versions": versions, "ms": ms(start)}
        return {"port": port, "result": "other", "bytes": len(data), "first": data[:1].hex(), "ms": ms(start)}
    finally:
        tr.close()


async def nosni_probe(addr, port, alpn, timeout):
    """QUIC handshake without SNI and without certificate verification
    (QScanner's first stage). Records whether it completes, the ALPN and
    the certificate the server picks without a name."""
    cfg = QuicConfiguration(is_client=True, alpn_protocols=[alpn], server_name=None, idle_timeout=timeout,
                            verify_mode=ssl.CERT_NONE)
    held = []

    def make(*a, **k):
        held.append(Probe(*a, **k))
        return held[-1]

    r = {"port": port, "alpn_offered": alpn}
    start = time.monotonic()
    try:
        async with asyncio.timeout(timeout):
            # server_name None -> aioquic uses the IP literal, which it never
            # sends as SNI.
            async with connect(addr, port, configuration=cfg, create_protocol=make, wait_connected=True) as p:
                r.update(ok=True, stage="done", handshake_ms=ms(start), alpn=p.alpn)
                cert = getattr(p._quic.tls, "_peer_certificate", None)
                if cert is not None:
                    try:
                        r["cert_subject"] = cert.subject.rfc4514_string()[:160]
                    except Exception:
                        pass
    except (asyncio.TimeoutError, TimeoutError):
        if "stage" not in r:
            r.update(ok=False, stage="handshake", error="timeout", ms=ms(start))
    except Exception as e:
        if "stage" not in r:
            r.update(ok=False, stage="handshake", error=f"{type(e).__name__}: {e}"[:160], ms=ms(start))
    if not r.get("ok") and held and "close_code" not in r:
        r.update(term_info(held[-1].term))
    return r


# Linux error-queue constants (socket may not define them all).
IP_RECVERR = getattr(socket, "IP_RECVERR", 11)
IPV6_RECVERR = getattr(socket, "IPV6_RECVERR", 25)
MSG_ERRQUEUE = getattr(socket, "MSG_ERRQUEUE", 0x2000)
SO_EE_ORIGIN_ICMP, SO_EE_ORIGIN_ICMP6 = 2, 3


def icmp_name(origin, typ, code):
    if origin == SO_EE_ORIGIN_ICMP:
        if typ == 11:
            return "time_exceeded"
        if typ == 3:
            return "port_unreachable" if code == 3 else f"unreachable_{code}"
    elif origin == SO_EE_ORIGIN_ICMP6:
        if typ == 3:
            return "time_exceeded"
        if typ == 1:
            return "port_unreachable" if code == 4 else f"unreachable_{code}"
    return f"origin{origin}_type{typ}_code{code}"


def offender(cmsg_data, v6):
    """Address of the router or host that sent the ICMP error: the
    sockaddr after struct sock_extended_err (16 bytes)."""
    sa = cmsg_data[16:]
    try:
        if v6 and len(sa) >= 24:
            return socket.inet_ntop(socket.AF_INET6, sa[8:24])
        if not v6 and len(sa) >= 8:
            return socket.inet_ntop(socket.AF_INET, sa[4:8])
    except (OSError, ValueError):
        pass
    return None


def trace_once(addr, port, max_ttl, gap, wait):
    """Blocking: sends vn_packet(ttl) with TTL/hop limit ttl for ttl in
    1..max_ttl on one connected socket (same 5-tuple, so per-flow load
    balancing keeps one path), then reads ICMP errors from the error queue.
    Returns the hops that answered and whether the destination did."""
    v6 = ":" in addr
    s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM)
    hops, sent_at = {}, {}
    try:
        if v6:
            s.setsockopt(socket.IPPROTO_IPV6, IPV6_RECVERR, 1)
        else:
            s.setsockopt(socket.IPPROTO_IP, IP_RECVERR, 1)
        s.connect((addr, port))
        s.setblocking(False)

        def drain():
            while True:
                try:
                    data, anc, _, _ = s.recvmsg(2048, 512, MSG_ERRQUEUE)
                except (BlockingIOError, InterruptedError):
                    return
                except OSError:
                    return
                for level, typ, cdata in anc:
                    if len(cdata) < 16:
                        continue
                    _errno, origin, ityp, icode, _pad, _info, _data = struct.unpack_from("=IBBBBII", cdata)
                    if origin not in (SO_EE_ORIGIN_ICMP, SO_EE_ORIGIN_ICMP6):
                        continue
                    # The error returns our payload; byte 6 is the DCID's
                    # first byte, which holds the TTL.
                    ttl = data[6] if len(data) > 6 else None
                    if ttl is None or ttl in hops:
                        continue
                    hops[ttl] = {"ttl": ttl, "from": offender(cdata, v6),
                                 "icmp": icmp_name(origin, ityp, icode),
                                 "ms": round((time.monotonic() - sent_at.get(ttl, time.monotonic())) * 1000)}

        for ttl in range(1, max_ttl + 1):
            if v6:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, ttl)
            else:
                s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
            sent_at[ttl] = time.monotonic()
            for _ in range(2):  # a queued ICMP error can fail the send once
                try:
                    s.send(vn_packet(ttl))
                    break
                except OSError:
                    drain()
            time.sleep(gap)
            drain()
        end = time.monotonic() + wait
        while time.monotonic() < end:
            time.sleep(0.05)
            drain()
    finally:
        s.close()
    out = sorted(hops.values(), key=lambda h: h["ttl"])
    dst = [h for h in out if h["from"] == addr]
    last_router = max((h["ttl"] for h in out if h["from"] != addr), default=None)
    return {"port": port, "hops": out, "reached": bool(dst),
            "dst_ttl": dst[0]["ttl"] if dst else None,
            "dst_icmp": dst[0]["icmp"] if dst else None,
            "last_router_ttl": last_router,
            "last_router": next((h["from"] for h in out if h["ttl"] == last_router), None)}


TRACE_POOL = concurrent.futures.ThreadPoolExecutor(max_workers=32)


async def trace_probe(addr, port, a):
    """Traces to the advertised port and to the closed port, one after the
    other. Compare last_router_ttl / reached between the two."""
    loop = asyncio.get_running_loop()
    res = {}
    for name, p in (("udp443", port), ("closed", CLOSED_PORT)):
        try:
            res[name] = await loop.run_in_executor(TRACE_POOL, trace_once, addr, p, a.trace_max_ttl,
                                                   a.trace_gap, a.trace_wait)
        except OSError as e:
            res[name] = {"port": p, "error": str(e)}
    return res


def port_of(url):
    u = urllib.parse.urlsplit(url)
    return u.port or 443


async def run(a):
    skip = load_exclude(a.exclude)
    # Endpoints whose page robots.txt disallows (skip robots_txt in an h3scan
    # run over the same endpoints): handshake only, no HTTP/3 GET.
    no_get = set()
    if a.robots_from:
        for e in stream(a.robots_from):
            if e.get("skip") == "robots_txt":
                no_get.add(e["id"])
        print(f"{len(no_get):,} endpoints disallowed by robots.txt: handshake only", file=sys.stderr)
    # Targets, grouped by address.
    quic, tcp, closed = {}, {}, set()
    vn, nosni, trace = set(), set(), set()  # (addr, port), (addr, port, alpn), addr
    for e in stream(a.before):
        if e.get("level", -1) < 0 or not (a.all or ep_fails(e)):
            continue
        if skip(e["domain"]) or skip(e["origin_host"]) or skip(e.get("alt_host", "")):
            continue
        addr = e["address"]
        qk = (addr, e["port"], e["origin_host"], e["alpn"])
        q = quic.setdefault(qk, {"url": e["request_url"], "ids": [], "before": [], "get": True})
        q["get"] = q["get"] and e["id"] not in no_get
        q["ids"].append(e["id"])
        q["before"].append(f"L{e['level']} {e['reason']}")
        tcp.setdefault((addr, port_of(e["request_url"]), e["origin_host"]), None)
        if e["level"] == 0:
            closed.add(addr)
            if a.trace:
                trace.add((addr, e["port"]))
        if e["level"] in (0, 1) and not a.no_vn:
            vn.add((addr, e["port"]))
        if e["level"] == 1 and not a.no_nosni:
            nosni.add((addr, e["port"], e["alpn"]))
    by_addr = {}
    for k in quic:
        by_addr.setdefault(k[0], []).append(k)
    addrs = sorted(by_addr)
    random.Random(1).shuffle(addrs)  # spread one provider's addresses over the run
    if a.trace and a.trace_max:
        keep = sorted(trace)
        random.Random(2).shuffle(keep)
        trace = set(keep[:a.trace_max])
    trace_by_addr = {}
    for x, p in trace:
        trace_by_addr.setdefault(x, p)  # one trace per address (first port)
    print(f"{len(quic)} QUIC targets, {len(tcp)} TCP targets, {len(closed)} closed-port probes, "
          f"{len(vn)} vn probes, {len(nosni)} no-SNI handshakes, {len(trace_by_addr)} traces, "
          f"{len(addrs)} addresses", file=sys.stderr, flush=True)

    ctx = ssl.create_default_context(cafile=a.ca) if a.ca else ssl.create_default_context()
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    pacer = Pacer()
    out = open(a.o, "a" if a.resume else "w")
    done = set()
    if a.resume:
        for r in stream(a.o):
            done.add(r["address"])
    sem = asyncio.Semaphore(a.workers)
    finished, t0 = 0, time.monotonic()

    async def one(addr):
        nonlocal finished
        async with sem:
            res_tcp, rows = {}, []
            cl = None
            if addr in closed:
                await pacer.wait(addr)
                try:
                    cl = await closed_probe(addr, a.closed_wait)
                except OSError as e:
                    cl = {"port": CLOSED_PORT, "result": "local_error", "error": str(e)}
            res_vn, res_nosni, tr = {}, {}, None
            if addr in trace_by_addr:
                await pacer.wait(addr)
                tr = await trace_probe(addr, trace_by_addr[addr], a)
            for k in by_addr[addr]:
                _, port, sni, alpn = k
                if (addr, port) in vn and (addr, port) not in res_vn:
                    await pacer.wait(addr)
                    try:
                        res_vn[(addr, port)] = await vn_probe(addr, port, a.closed_wait)
                    except OSError as e:
                        res_vn[(addr, port)] = {"port": port, "result": "local_error", "error": str(e)}
                if (addr, port, alpn) in nosni and (addr, port, alpn) not in res_nosni:
                    await pacer.wait(addr)
                    res_nosni[(addr, port, alpn)] = await nosni_probe(addr, port, alpn, a.timeout)
                q = quic[k]
                tk = (addr, port_of(q["url"]), sni)
                if tk not in res_tcp:
                    await pacer.wait(addr)
                    res_tcp[tk] = await tcp_probe(addr, tk[1], sni, ctx, a.timeout)
                await pacer.wait(addr)
                rq = await quic_probe(addr, port, sni, alpn, q["url"], a.ca, a.user_agent, a.timeout,
                                      request=q["get"])
                rows.append({"address": addr, "port": port, "sni": sni, "alpn": alpn, "url": q["url"],
                             "ids": q["ids"], "before": sorted(set(q["before"])), "vantage": a.vantage,
                             "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                             "tcp": res_tcp[tk], "quic": rq, "closed": cl,
                             "vn": res_vn.get((addr, port)), "nosni": res_nosni.get((addr, port, alpn)),
                             "trace": tr})
            for r in rows:
                out.write(json.dumps(r) + "\n")
            out.flush()
            finished += 1
            if finished % 500 == 0:
                el = time.monotonic() - t0
                left = el / finished * (len(todo) - finished)
                print(f"  {finished}/{len(todo)} addresses, about {left / 60:.0f} min left",
                      file=sys.stderr, flush=True)

    todo = [x for x in addrs if x not in done]
    await asyncio.gather(*(one(x) for x in todo))
    out.close()
    print(f"done: {len(todo)} addresses in {(time.monotonic() - t0) / 60:.1f} min", file=sys.stderr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("before", help="before.jsonl from recheck_prep.py (or any classified.jsonl)")
    ap.add_argument("-o", required=True)
    ap.add_argument("--user-agent", default="Mozilla/5.0 (compatible; http3-scan/0.3; HTTP/3 deployment research)")
    ap.add_argument("--vantage", default=socket.gethostname())
    ap.add_argument("--exclude", default="lists/exclude.txt")
    ap.add_argument("--ca", help="trust only this CA (local test server)")
    ap.add_argument("--timeout", type=float, default=10)
    ap.add_argument("--closed-wait", type=float, default=3)
    ap.add_argument("--workers", type=int, default=200, help="addresses probed at a time")
    ap.add_argument("--all", action="store_true", help="probe every endpoint, not only failing ones (testing)")
    ap.add_argument("--resume", action="store_true", help="append; skip addresses already in -o")
    ap.add_argument("--robots-from", help="classified.jsonl of an h3scan run over the same endpoints; those "
                    "skipped for robots_txt get a handshake only, no HTTP/3 GET")
    ap.add_argument("--no-vn", action="store_true", help="skip the forced version negotiation probe")
    ap.add_argument("--no-nosni", action="store_true", help="skip the handshake without SNI")
    ap.add_argument("--trace", action="store_true", help="hop-limited traces for L0 addresses (UDP 443 vs closed port)")
    ap.add_argument("--trace-max", type=int, default=0, help="trace at most this many addresses (random); 0 = all")
    ap.add_argument("--trace-max-ttl", type=int, default=30)
    ap.add_argument("--trace-gap", type=float, default=0.05, help="seconds between hop-limited datagrams")
    ap.add_argument("--trace-wait", type=float, default=2, help="seconds to wait for ICMP after the last datagram")
    a = ap.parse_args()
    # aioquic logs every failed connection, and futures of aborted handshakes
    # end with unretrieved ConnectionErrors; the results hold all of it.
    logging.getLogger("quic").setLevel(logging.CRITICAL)
    logging.getLogger("asyncio").setLevel(logging.CRITICAL)
    asyncio.run(run(a))


if __name__ == "__main__":
    main()
