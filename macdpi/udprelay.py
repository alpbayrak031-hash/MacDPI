"""Carries Roblox game traffic (UDP) through Cloudflare WARP, past a filter.

Some networks let Roblox's game connection complete its handshake and then
cut it: the filter classifies the flow from its first packets. Local
disguises (decoys, moving the flow, padding) were tried and do not beat it -
RbxTransport will not follow a moved flow, and its packets cannot be padded.

So the relay carries the game connection through WARP instead: pf redirects
it here (see pfgen), and the relay wraps each datagram in an IPv4/UDP packet
inside a WARP MASQUE tunnel (masque.py) - an HTTP/2 connection on port 443,
made through MacDPI's own proxy so its TLS tricks get it past the network.
The game traffic only comes out at Cloudflare's edge. If WARP cannot be
reached the relay sends the traffic direct, as if it were not there.

pf hides the redirected flow's original destination from an unprivileged
process, so the relay takes it from the line the Roblox client writes to its
own log just before it connects ("UDMUX Address = ..., Port = ...").

It runs on its own thread and event loop, so the web traffic the main engine
carries in "cover all apps" mode can never delay a game packet.
"""

import asyncio
import ipaddress
import glob
import os
import random
import re
import socket
import threading
import time
from datetime import datetime, timezone

from . import masque, warp, warptcp
from .netio import SRC_PORT_LOW, SRC_PORT_HIGH

ROBLOX_LOG_DIR = os.path.expanduser("~/Library/Logs/Roblox")
# What pf sends here: Roblox's address block and its game-server port range.
ROBLOX_NETS = ("128.116.0.0/17",)
GAME_PORTS = (49152, 65535)

_UDMUX = re.compile(
    r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?)Z.*?UDMUX Address = "
    r"([0-9.]+), Port = (\d+)", re.M)

DEST_MAX_AGE = 120.0      # a log entry older than this is not a fresh join
DEST_WAIT = 1.5           # how long a new flow may wait for its log entry
FLOW_IDLE = 60.0          # a flow silent this long is dropped


def _parse_ts(text):
    try:
        return datetime.strptime(text[:23], "%Y-%m-%dT%H:%M:%S.%f").replace(
            tzinfo=timezone.utc).timestamp()
    except ValueError:
        return 0.0


def latest_destinations(log_dir=ROBLOX_LOG_DIR, max_age=DEST_MAX_AGE, now=None):
    """Recent game-server addresses from the Roblox client's log, newest first.

    Returns [(timestamp, ip, port)]. Only the newest player log is read, and
    only its tail, so this stays cheap however long the session has run.
    """
    now = time.time() if now is None else now
    logs = [p for p in glob.glob(os.path.join(log_dir, "*_Player_*_last.log"))
            if "CrashHandler" not in p]
    if not logs:
        return []
    newest = max(logs, key=lambda p: os.path.getmtime(p))
    try:
        with open(newest, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - 256 * 1024))
            text = fh.read().decode("utf-8", "replace")
    except OSError:
        return []
    out = []
    for m in _UDMUX.finditer(text):
        ts = _parse_ts(m.group(1))
        if now - ts <= max_age:
            out.append((ts, m.group(2), int(m.group(3))))
    out.sort(reverse=True)
    return out


def _bind_reserved_udp(sock):
    """Bind a UDP socket into the reserved source-port band pf passes through."""
    for _ in range(64):
        port = random.randint(SRC_PORT_LOW, SRC_PORT_HIGH)
        try:
            sock.bind(("0.0.0.0", port))
            return port
        except OSError:
            continue
    raise OSError("no free port in the reserved band")


class _Upstream(asyncio.DatagramProtocol):
    def __init__(self, flow):
        self.flow = flow

    def datagram_received(self, data, addr):
        self.flow.from_server(data)

    def error_received(self, exc):
        pass


class WarpLink:
    """The relay's shared WARP tunnel: opened on first use, reopened if it drops.

    Every game connection rides the one tunnel, told apart by the source port
    of the IPv4/UDP packet built for it inside the tunnel.
    """

    RETRY_AFTER = 30.0        # after a failed open, use direct UDP this long

    def __init__(self, relay, proxy_port):
        self.relay = relay
        self.proxy_port = proxy_port
        self.state = None
        self.tunnel = None
        self.flows = {}                      # inner source port -> Flow (UDP)
        self.tcp = {}                        # inner source port -> TcpConn
        self.stopping = False
        self.ident = 0
        self.failed_at = None
        self.last_error = None
        self.opens = 0
        self._opening = None

    @property
    def up(self):
        return self.tunnel is not None and not self.tunnel.closed.is_set()

    async def ensure(self):
        """The open tunnel, or None if WARP cannot be reached right now."""
        if self.up:
            return self.tunnel
        if self.failed_at is not None and time.monotonic() - self.failed_at < self.RETRY_AFTER:
            return None
        if self._opening is None or self._opening.done():
            self._opening = asyncio.ensure_future(self._open_guarded())
        return await asyncio.shield(self._opening)

    async def _open_guarded(self):
        try:
            tunnel = await self._open()
        except Exception as exc:              # noqa: BLE001 - any failure means "not now"
            self.failed_at = time.monotonic()
            self.last_error = str(exc) or exc.__class__.__name__
            self.relay.log.warn(f"roblox relay: WARP unavailable ({self.last_error}); "
                                "game traffic goes direct")
            return None
        self.failed_at = None
        return tunnel

    async def _open(self):
        loop = asyncio.get_running_loop()
        proxy = f"http://127.0.0.1:{self.proxy_port}" if self.proxy_port else None
        if self.state is None:
            self.state = await loop.run_in_executor(None, masque.load_or_register, proxy)
        last = None
        for host in masque.endpoints(self.state):
            tunnel = masque.MasqueTunnel(self.state, self.relay.log, on_packet=self._on_packet,
                                         proxy_port=self.proxy_port)
            try:
                await tunnel.open(host)
            except (OSError, ConnectionError, asyncio.TimeoutError) as exc:
                tunnel.close()
                last = exc
                if "HTTP 401" in str(exc) or "HTTP 403" in str(exc):
                    # Cloudflare no longer knows this device: start over with a
                    # new one on the next try.
                    masque.forget()
                    self.state = None
                    break
                continue
            self.tunnel = tunnel
            self.opens += 1
            self.last_error = None
            self.relay.log.info(f"roblox relay: WARP tunnel open via {host}")
            return tunnel
        raise ConnectionError(f"no WARP endpoint answered ({last})")

    def _free_port(self):
        while True:
            port = random.randint(20000, 60999)
            if port not in self.flows and port not in self.tcp:
                return port

    def add(self, flow):
        port = self._free_port()
        self.flows[port] = flow
        return port

    def remove(self, port):
        self.flows.pop(port, None)

    def add_tcp(self, conn):
        port = self._free_port()
        self.tcp[port] = conn
        return port

    def remove_tcp(self, port):
        self.tcp.pop(port, None)

    @property
    def address(self):
        return self.state["v4"]

    def next_ident(self):
        self.ident = (self.ident + 1) & 0xFFFF
        return self.ident

    def send_packet(self, packet):
        if not self.up:
            if self.stopping:
                return
            # Dropped meanwhile: reopen in the background, once.
            if self._opening is None or self._opening.done():
                asyncio.ensure_future(self.ensure())
            return
        self.tunnel.send(packet)

    def send(self, flow, data):
        if not self.up:
            self.send_packet(b"")
            return
        self.send_packet(warp.ipv4_udp(self.address, flow.inner_port,
                                       flow.dest[0], flow.dest[1], data, self.next_ident()))

    def _on_packet(self, packet):
        if len(packet) > 9 and packet[9] == 6:
            seg = warptcp.parse(packet)
            if seg is None:
                return
            conn = self.tcp.get(seg.dport)
            if conn is not None and (conn.dst, conn.dport) == (seg.src, seg.sport):
                conn.on_segment(seg)
            return
        parsed = warp.parse_ipv4_udp(packet)
        if parsed is None:
            return
        src, sport, _dst, dport, payload = parsed
        flow = self.flows.get(dport)
        if flow is not None and flow.dest == (src, sport):
            flow.from_server(payload)

    def close(self):
        if self.tunnel is not None:
            self.tunnel.close()

    def report(self):
        t = self.tunnel
        return {"up": self.up, "endpoint": t.endpoint if t else None,
                "opens": self.opens, "error": self.last_error,
                "registered": bool(self.state), "stats": dict(t.stats) if t else None,
                "tcp": [{"server": f"{c.dst}:{c.dport}", "state": c.state, **c.stats}
                        for c in list(self.tcp.values())]}


class Flow:
    """One game connection: a client address on one side, the server on the other."""

    def __init__(self, relay, client):
        self.relay = relay
        self.client = client
        self.dest = None
        self.pending = []                    # client packets waiting for a destination
        self.via = None                      # "warp" or "direct"
        self.inner_port = None               # its source port inside the WARP tunnel
        self.transport = None                # its own socket, when direct
        self.port = None
        self.started = time.monotonic()
        self.last_up = self.last_down = 0.0
        self.total_up = self.total_down = 0
        self.up_bytes = self.down_bytes = 0

    async def resolve(self):
        deadline = time.monotonic() + DEST_WAIT
        taken = {f.dest for f in self.relay.flows.values() if f is not self and f.dest}
        while time.monotonic() < deadline:
            for _ts, ip, port in latest_destinations(self.relay.log_dir):
                if (ip, port) not in taken:
                    self.dest = (ip, port)
                    break
            if self.dest:
                break
            await asyncio.sleep(0.05)
        if not self.dest:
            self.relay.log.debug(f"roblox relay: no destination for {self.client}")
            self.relay.drop(self)
            return
        link = self.relay.warp
        if link is not None and await link.ensure() is not None:
            self.via = "warp"
            self.inner_port = link.add(self)
        else:
            await self._open_direct()
            self.via = "direct"
        if self.relay.flows.get(self.client) is not self:
            self.close()                     # dropped while we were connecting
            return
        self.relay.log.info(f"roblox relay: {self.client[1]} -> "
                            f"{self.dest[0]}:{self.dest[1]} via {self.via}")
        for data in self.pending:
            self.to_server(data)
        self.pending.clear()

    async def _open_direct(self):
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        self.port = _bind_reserved_udp(sock)
        sock.connect(self.dest)
        self.transport, _ = await loop.create_datagram_endpoint(
            lambda: _Upstream(self), sock=sock)

    def from_client(self, data):
        self.last_up = time.monotonic()
        self.total_up += 1
        self.up_bytes += len(data)
        if self.via is None:
            self.pending.append(data)
            return
        self.to_server(data)

    def to_server(self, data):
        if self.via == "warp":
            self.relay.warp.send(self, data)
        elif self.transport is not None:
            try:
                self.transport.sendto(data)
            except OSError:
                pass

    def from_server(self, data):
        self.last_down = time.monotonic()
        self.total_down += 1
        self.down_bytes += len(data)
        self.relay.reply(data, self.client)

    def close(self):
        if self.transport is not None:
            self.transport.close()
        if self.inner_port is not None and self.relay.warp is not None:
            self.relay.warp.remove(self.inner_port)

    def describe(self):
        return dict(client_port=self.client[1],
                    server=f"{self.dest[0]}:{self.dest[1]}" if self.dest else None,
                    via=self.via, up=self.total_up, down=self.total_down,
                    up_bytes=self.up_bytes, down_bytes=self.down_bytes,
                    age=round(time.monotonic() - self.started, 1))


class _Listener(asyncio.DatagramProtocol):
    def __init__(self, relay):
        self.relay = relay

    def connection_made(self, transport):
        self.relay.transport = transport

    def datagram_received(self, data, addr):
        self.relay.from_client(data, addr)


class RobloxRelay:
    """The relay, on its own thread and event loop."""

    def __init__(self, port, log, proxy_port=None, use_warp=True, gateway_port=None):
        self.port = port
        self.gateway_port = gateway_port
        self.gateway = None                  # the TCP-through-WARP gateway (asyncio.Server)
        self._gateway_tasks = set()
        self.log = log
        self.log_dir = ROBLOX_LOG_DIR
        self.proxy_port = proxy_port
        self.warp = WarpLink(self, proxy_port) if use_warp else None
        self.flows = {}
        self.transport = None
        self.loop = None
        self.stats = {"flows": 0, "dropped": 0}
        self._ready = threading.Event()
        self._error = None

    # -- life cycle -------------------------------------------------------------

    def start(self, timeout=5.0):
        """Start the relay thread; returns once it is listening (or failed)."""
        thread = threading.Thread(target=self._thread, name="macdpi-roblox-relay",
                                  daemon=True)
        thread.start()
        self._ready.wait(timeout)
        if self._error is not None:
            raise self._error
        return self

    def _thread(self):
        loop = asyncio.new_event_loop()
        self.loop = loop
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(loop.create_datagram_endpoint(
                lambda: _Listener(self), local_addr=("127.0.0.1", self.port)))
            if self.gateway_port:
                self.gateway = loop.run_until_complete(asyncio.start_server(
                    self._gateway_client, "127.0.0.1", self.gateway_port,
                    reuse_address=True, backlog=128))
        except OSError as exc:
            self._error = exc
            if self.transport is not None:
                self.transport.close()
            self._ready.set()
            return
        self._ready.set()
        self._sweeper = loop.create_task(self._sweep())
        loop.run_forever()
        loop.close()

    async def _sweep(self):
        try:
            await self._sweep_forever()
        except asyncio.CancelledError:
            pass

    async def _sweep_forever(self):
        while True:
            await asyncio.sleep(5)
            now = time.monotonic()
            for key, flow in list(self.flows.items()):
                if now - max(flow.last_up, flow.last_down, flow.started) > FLOW_IDLE:
                    self.drop(flow)

    def stop(self):
        if self.loop is not None:
            self.loop.call_soon_threadsafe(self._shutdown)

    def _shutdown(self):
        for flow in list(self.flows.values()):
            flow.close()
        self.flows.clear()
        if self.warp is not None:
            for conn in list(self.warp.tcp.values()):
                conn.abort()
            self.warp.stopping = True
            self.warp.close()
        if self.transport is not None:
            self.transport.close()
        if self.gateway is not None:
            self.gateway.close()
        for task in list(self._gateway_tasks):
            task.cancel()
        sweeper = getattr(self, "_sweeper", None)
        if sweeper is not None:
            sweeper.cancel()
        # Let the cancellation, the gateway handlers and transport closes run,
        # then stop.
        self.loop.call_later(0.2, self.loop.stop)

    # -- the doctor checks a listener through these, like an asyncio Server --

    def is_serving(self):
        return self.transport is not None and not self.transport.is_closing()

    @property
    def sockets(self):
        sock = self.transport.get_extra_info("socket") if self.transport else None
        return [sock] if sock is not None else []

    # -- TCP through WARP: an HTTP CONNECT gateway for the engine ---------------

    async def _gateway_client(self, reader, writer):
        """`CONNECT ip:port` from the engine -> a TCP connection inside WARP.

        Answers 503 at once when WARP is unavailable, so the caller falls back
        to its own direct route; 502 when the server does not answer.
        """
        conn = None
        task = asyncio.current_task()
        self._gateway_tasks.add(task)
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
            parts = head.split(b"\r\n", 1)[0].decode("latin-1").split()
            if len(parts) < 2 or parts[0] != "CONNECT":
                writer.write(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                return
            host, _, port = parts[1].rpartition(":")
            try:
                ip = str(ipaddress.IPv4Address(host))
                port = int(port)
            except ValueError:
                writer.write(b"HTTP/1.1 400 IPv4 address required\r\n\r\n")
                return
            link = self.warp
            if link is None or await link.ensure() is None:
                writer.write(b"HTTP/1.1 503 WARP unavailable\r\n\r\n")
                return
            conn = warptcp.TcpConn(link, ip, port, writer)
            try:
                await conn.connect()
            except (OSError, asyncio.TimeoutError) as exc:
                writer.write(f"HTTP/1.1 502 {exc.__class__.__name__}\r\n\r\n".encode())
                conn = None
                return
            writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            while True:
                data = await reader.read(65536)
                if not data:
                    conn.shutdown()
                    break
                await conn.write(data)
            await conn.closed.wait()
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        except asyncio.CancelledError:
            pass
        finally:
            self._gateway_tasks.discard(task)
            if conn is not None and conn.state != "CLOSED":
                conn.abort()
            try:
                writer.close()
            except (OSError, RuntimeError):
                pass

    # -- traffic -----------------------------------------------------------------

    def from_client(self, data, addr):
        flow = self.flows.get(addr)
        if flow is None:
            flow = Flow(self, addr)
            self.flows[addr] = flow
            self.stats["flows"] += 1
            flow.from_client(data)
            asyncio.ensure_future(flow.resolve())
            return
        flow.from_client(data)

    def reply(self, data, client):
        if self.transport is not None:
            self.transport.sendto(data, client)

    def drop(self, flow):
        flow.close()
        if self.flows.get(flow.client) is flow:
            del self.flows[flow.client]
            self.stats["dropped"] += 1

    # -- control (called from another thread) -----------------------------------

    def report(self):
        return {"port": self.port, "serving": self.is_serving(),
                "warp": self.warp.report() if self.warp is not None else None,
                "stats": dict(self.stats),
                "flows": [f.describe() for f in list(self.flows.values())]}

    def configure(self, values):
        """{"warp": false} sends new game connections direct; true, through WARP."""
        if "warp" in values:
            def apply():
                if values["warp"] and self.warp is None:
                    self.warp = WarpLink(self, self.proxy_port)
                elif not values["warp"] and self.warp is not None:
                    self.warp.close()
                    self.warp = None
            if self.loop is not None:
                self.loop.call_soon_threadsafe(apply)
            else:
                apply()
