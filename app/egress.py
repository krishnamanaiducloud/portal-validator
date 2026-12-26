"""Per-scan SOCKS5 relay. Only route-approved, DNS-pinned web destinations.

Browser TLS and HTTP stay end to end. No TLS interception, request rewriting,
system proxy settings or second hostname lookup at connect time.
"""
from __future__ import annotations

import asyncio
import ipaddress
from contextlib import asynccontextmanager

from app.security import normalized_host, validate_http_url


class BrowserEgress:
    def __init__(self, resolver, allow_private: bool, timeout_ms: int):
        self.resolver = resolver
        self.allow_private = allow_private
        self.timeout = timeout_ms / 1000
        self.destinations: dict[tuple[str, int], list[str]] = {}
        self.tasks: set[asyncio.Task] = set()
        self.proxy = None

    async def approve(self, url: str) -> None:
        host, port = validate_http_url(url)
        key = (host.encode("idna").decode("ascii"), port or (443 if url.lower().startswith("https:") else 80))
        if key not in self.destinations:
            async with asyncio.timeout(self.timeout):
                addresses = await self.resolver(key[0], self.allow_private)
            # Only literal IP addresses may reach the socket API.
            self.destinations.setdefault(key, [str(ipaddress.ip_address(ip)) for ip in addresses])

    async def _connect(self, reader, writer):
        version, count = await reader.readexactly(2)
        if version != 5 or 0 not in await reader.readexactly(count):
            raise ValueError
        writer.write(b"\x05\x00")
        await writer.drain()
        version, command, reserved, kind = await reader.readexactly(4)
        if (version, command, reserved) != (5, 1, 0):
            raise ValueError
        if kind == 3:
            length = (await reader.readexactly(1))[0]
            host = normalized_host((await reader.readexactly(length)).decode("ascii"))
        elif kind in (1, 4):
            host = str(ipaddress.ip_address(await reader.readexactly(4 if kind == 1 else 16)))
        else:
            raise ValueError
        port = int.from_bytes(await reader.readexactly(2), "big")
        for address in self.destinations.get((host, port), ()):
            try:
                return await asyncio.open_connection(address, port)
            except OSError:
                continue
        raise ConnectionRefusedError

    async def _relay(self, reader, writer):
        async def copy(source, destination):
            while data := await source.read(65536):
                destination.write(data)
                await destination.drain()

        self.tasks.add(asyncio.current_task())
        remote = None
        streams = []
        try:
            async with asyncio.timeout(self.timeout):
                upstream, remote = await self._connect(reader, writer)
            writer.write(b"\x05\x00\x00\x01" + bytes(6))
            streams = [asyncio.create_task(copy(reader, remote)), asyncio.create_task(copy(upstream, writer))]
            await asyncio.wait(streams, return_when=asyncio.FIRST_COMPLETED)
        except (OSError, ValueError, asyncio.IncompleteReadError):
            if not writer.is_closing():
                writer.write(b"\x05\x02\x00\x01" + bytes(6))
        finally:
            writer.close()
            if remote:
                remote.close()
            for stream in streams:
                stream.cancel()
            await asyncio.gather(*streams, return_exceptions=True)
            self.tasks.discard(asyncio.current_task())

    @asynccontextmanager
    async def serve(self):
        async with await asyncio.start_server(self._relay, "127.0.0.1", 0) as server:
            port = server.sockets[0].getsockname()[1]
            self.proxy = {"server": f"socks5://127.0.0.1:{port}"}
            try:
                yield self
            finally:
                server.close()
                for task in tuple(self.tasks):
                    task.cancel()
                await asyncio.gather(*tuple(self.tasks), return_exceptions=True)
