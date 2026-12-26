"""Asynchronous TCP port scanning with lightweight banner grabbing.

Uses non-blocking ``asyncio`` connections rather than a thread pool, so a wide
port sweep stays fast and cheap. For each open port it attempts a short,
passive banner read — many services (SSH, FTP, SMTP, Redis) announce themselves
on connect, which turns a bare "port 22 open" into "OpenSSH 8.9 on port 22" and
feeds the technology/CVE correlation downstream.

Scanning defaults to a curated top-ports set; ``--ports all`` sweeps the full
service map and ``--ports 80,443,8080`` scans an explicit list.
"""

from __future__ import annotations

import asyncio
import json
import socket

from reconic.core import cdn
from reconic.core.model import Finding, Target
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module
from reconic.paths import data_file

# Common, high-yield ports scanned by default.
_TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 81, 110, 111, 135, 139, 143, 161, 389, 443, 445,
    465, 587, 993, 995, 1025, 1433, 1521, 1723, 2049, 2082, 2083, 2222, 3000,
    3128, 3306, 3389, 4444, 5000, 5432, 5601, 5900, 5984, 6379, 7001, 8000,
    8008, 8080, 8081, 8088, 8443, 8888, 9000, 9090, 9200, 9300, 11211, 27017,
]

# Ports where we send a tiny HTTP nudge to coax a banner out.
_HTTP_PORTS = frozenset({80, 81, 443, 591, 2082, 3000, 5000, 8000, 8008, 8080,
                         8081, 8088, 8443, 8888, 9000, 9090})


@register
class PortsModule(Module):
    name = "ports"
    description = "Async TCP port scan with banner grabbing"
    order = 30
    needs_transport = False

    async def run(self, target: Target, transport: Transport | None) -> None:
        # Raw TCP connections cannot be routed through an HTTP/SOCKS proxy, so on
        # an anonymous scan they would open sockets from the operator's real IP.
        # Skip the scan rather than leak it.
        if self.settings.anonymous or self.settings.tor:
            target.meta["ports_skipped"] = "anonymous mode (raw sockets would leak real IP)"
            return
        try:
            host = socket.gethostbyname(target.domain)
        except OSError:
            return
        target.meta.setdefault("ip", host)

        # If the resolved IP is a CDN edge, open ports describe the CDN, not the
        # origin — label them so the result is not read as the target's surface.
        edge = cdn.cdn_for_ip(host)
        if edge:
            target.meta["cdn"] = edge

        services = self._service_map()
        ports = self._ports(services)
        sem = asyncio.Semaphore(max(1, self.settings.concurrency))

        async def scan(port: int):
            async with sem:
                return port, await self._scan_port(host, port)

        results = await asyncio.gather(*(scan(p) for p in ports))
        for port, banner in results:
            if banner is None:
                continue
            data = {"service": services.get(str(port), "unknown")}
            if banner:
                data["banner"] = banner
            if edge:
                data["note"] = f"{edge} edge port (not origin)"
            target.add(
                Finding(module=self.name, kind="open_port", value=str(port), data=data)
            )

    async def _scan_port(self, host: str, port: int) -> str | None:
        """Return a banner string (possibly empty) if open, else None."""
        timeout = min(4.0, self.settings.timeout)
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=timeout
            )
        except (OSError, asyncio.TimeoutError):
            return None

        banner = ""
        try:
            if port in _HTTP_PORTS:
                writer.write(b"HEAD / HTTP/1.0\r\n\r\n")
                await writer.drain()
            data = await asyncio.wait_for(reader.read(256), timeout=2.0)
            banner = data.decode("latin-1", errors="replace").strip()
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
        # Keep only the first line of a banner, trimmed.
        return banner.splitlines()[0][:120] if banner else ""

    def _ports(self, services: dict[str, str]) -> list[int]:
        raw = (self.settings.ports or "top").strip()
        if raw == "all":
            return sorted(int(p) for p in services)
        if raw != "top":
            out = [int(p) for p in (x.strip() for x in raw.split(",")) if p.isdigit()]
            return out or _TOP_PORTS
        return _TOP_PORTS

    @staticmethod
    def _service_map() -> dict[str, str]:
        try:
            return json.loads(data_file("ports.json").read_text(encoding="utf-8"))
        except OSError:
            return {}
