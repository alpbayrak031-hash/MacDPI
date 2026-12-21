"""Minecraft connections through the WARP gateway, and the fallback around it."""
import asyncio
import struct
import unittest

from helpers import ctx, log
from macdpi import proxy as P


def varint(n):
    out = b""
    while True:
        b = n & 0x7F
        n >>= 7
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out


def handshake(host, port):
    body = b"\x00" + varint(767) + varint(len(host)) + host.encode() + struct.pack(">H", port) + b"\x02"
    return varint(len(body)) + body


class LocalResolver:
    async def resolve(self, host, want_v6=False):
        return ["127.0.0.1"]

    async def resolve_service(self, host, port):
        return ["127.0.0.1"], port


class Case:
    """A fake Minecraft server, an optional fake gateway, and the engine between."""

    def __init__(self, gateway_mode):
        self.gateway_mode = gateway_mode      # None, "down" (503) or "up" (forwards)
        self.server_got = b""
        self.gateway_requests = []

    async def __aenter__(self):
        async def server(reader, writer):
            while len(self.server_got) < len(self.expected):
                chunk = await reader.read(4096)
                if not chunk:
                    break
                self.server_got += chunk
            writer.write(b"PONG")
            await writer.drain()
            writer.close()
        self.server = await asyncio.start_server(server, "127.0.0.1", 0)
        self.server_port = self.server.sockets[0].getsockname()[1]
        self.expected = handshake("play.example.net", self.server_port)

        async def gateway(reader, writer):
            head = await reader.readuntil(b"\r\n\r\n")
            self.gateway_requests.append(head.split(b"\r\n")[0].decode())
            if self.gateway_mode == "down":
                writer.write(b"HTTP/1.1 503 WARP unavailable\r\n\r\n")
                writer.close()
                return
            target = head.split()[1].decode()
            ip, port = target.rsplit(":", 1)
            ur, uw = await asyncio.open_connection(ip, int(port))
            writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")

            async def pipe(a, b):
                while True:
                    d = await a.read(4096)
                    if not d:
                        break
                    b.write(d)
                b.close()
            await asyncio.gather(pipe(reader, uw), pipe(ur, writer))
        self.gateway = await asyncio.start_server(gateway, "127.0.0.1", 0)

        try:
            asyncio.get_event_loop()
        except RuntimeError:
            pass
        self.prox = P.Proxy(ctx(), LocalResolver(), log())
        if self.gateway_mode is not None:
            self.prox.warp_gateway_port = self.gateway.sockets[0].getsockname()[1]

        async def engine(reader, writer):
            await self.prox.handle_transparent_raw(reader, writer, None)
        self.engine = await asyncio.start_server(engine, "127.0.0.1", 0)
        return self

    async def ping(self):
        port = self.engine.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(self.expected)
        await writer.drain()
        reply = await asyncio.wait_for(reader.read(100), 5)
        writer.close()
        return reply

    async def __aexit__(self, *exc):
        for srv in (self.server, self.gateway, self.engine):
            srv.close()


class WarpMinecraftTests(unittest.TestCase):
    def run_case(self, mode):
        loop = asyncio.new_event_loop()
        self.addCleanup(loop.close)
        asyncio.set_event_loop(loop)

        async def go():
            async with Case(mode) as case:
                reply = await case.ping()
                await asyncio.sleep(0.05)
                return case, reply
        return loop.run_until_complete(go())

    def test_through_warp_when_up(self):
        case, reply = self.run_case("up")
        self.assertEqual(reply, b"PONG")
        self.assertEqual(case.gateway_requests,
                         [f"CONNECT 127.0.0.1:{case.server_port} HTTP/1.1"])
        self.assertEqual(case.server_got, case.expected)
        self.assertEqual(case.prox.recent[-1]["strategy"], "warp")

    def test_direct_when_warp_is_down(self):
        case, reply = self.run_case("down")
        self.assertEqual(reply, b"PONG")
        self.assertEqual(len(case.gateway_requests), 1)        # asked once, then went direct
        self.assertEqual(case.server_got, case.expected)       # split, but reassembled
        self.assertEqual(case.prox.recent[-1]["strategy"], "mc-split")

    def test_direct_without_gateway(self):
        case, reply = self.run_case(None)
        self.assertEqual(reply, b"PONG")
        self.assertEqual(case.gateway_requests, [])
        self.assertEqual(case.prox.recent[-1]["strategy"], "mc-split")


if __name__ == "__main__":
    unittest.main()
