"""Shared fixtures for the MacDPI tests (standard library only)."""

import asyncio
import os
import ssl
import struct
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
# Keep every test away from the real ~/.macdpi.
os.environ["HOME"] = tempfile.mkdtemp(prefix="macdpi-test-")

from macdpi.config import Context, Log            # noqa: E402


def ctx(**kw):
    c = Context()
    c.learn = False
    for k, v in kw.items():
        setattr(c, k, v)
    return c


def log():
    return Log("error")


def client_hello(host="example.com") -> bytes:
    """A real ClientHello, as Python's own TLS stack would send it."""
    context = ssl.create_default_context()
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing, server_hostname=host)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outgoing.read()


def varint(n: int) -> bytes:
    out = b""
    while True:
        b = n & 0x7F
        n >>= 7
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out


def mc_handshake(host="play.example.net", port=25565, state=2, proto=767) -> bytes:
    addr = host.encode()
    body = (varint(0) + varint(proto) + varint(len(addr)) + addr
            + struct.pack(">H", port) + varint(state))
    return varint(len(body)) + body


def dns_query(name="example.com", qtype=1, edns=None, qid=0x1234) -> bytes:
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    ar = 1 if edns is not None else 0
    msg = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, ar) + q + struct.pack(">HH", qtype, 1)
    if edns is not None:
        msg += b"\x00" + struct.pack(">HHIH", 41, edns, 0, 0)
    return msg


class FakeUp:
    """Stands in for netio.Upstream; records what happens to it."""

    def __init__(self, reply=None):
        self.sent = []
        self.closed = False
        self._reply = reply
        self.sock = None

    async def send(self, data):
        self.sent.append(bytes(data))

    async def recv(self):
        if self._reply is None:
            await asyncio.Event().wait()            # never answers
        return self._reply

    def close(self):
        self.closed = True


def run(coro):
    return asyncio.run(coro)
