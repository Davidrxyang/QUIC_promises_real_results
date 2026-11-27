#!/usr/bin/env python3
"""Cross-check QUIC handshakes with aioquic, an independent QUIC stack.

The system curl has no HTTP/3, so this is the second opinion on endpoints the
Go prober reports as failing. Handshake only (ALPN h3, full certificate check).

setup (once):  python3 -m venv .venv && .venv/bin/pip install aioquic
usage:         .venv/bin/python -I scripts/crosscheck_aioquic.py host@ip[:port] ...
"""
import asyncio
import sys
import time

from aioquic.asyncio import connect
from aioquic.quic.configuration import QuicConfiguration

TIMEOUT = 5


async def handshake(host, ip, port):
    cfg = QuicConfiguration(is_client=True, alpn_protocols=["h3"], server_name=host)
    start = time.monotonic()
    async with connect(ip, port, configuration=cfg, wait_connected=True):
        return (time.monotonic() - start) * 1000


async def main(args):
    for arg in args:
        host, _, addr = arg.partition("@")
        ip, _, port = addr.rpartition(":") if addr.count(":") == 1 else (addr, "", "443")
        try:
            ms = await asyncio.wait_for(handshake(host, ip, int(port or 443)), TIMEOUT)
            print(f"OK    {host} {ip}:{port or 443} {ms:.0f} ms")
        except asyncio.TimeoutError:
            print(f"FAIL  {host} {ip}:{port or 443} timeout after {TIMEOUT}s")
        except Exception as e:  # report every failure, keep going
            print(f"FAIL  {host} {ip}:{port or 443} {type(e).__name__}: {e}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    asyncio.run(main(sys.argv[1:]))
