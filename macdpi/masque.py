"""Cloudflare WARP over MASQUE (HTTP/2 on TCP 443), in standard-library Python.

On networks that cut WireGuard (and the games it would carry) once data
starts flowing, WARP's MASQUE transport looks like any HTTPS connection: TLS
on port 443, then one long HTTP/2 stream carrying IP packets as "DATAGRAM
capsules". The TLS connection is made through MacDPI's own proxy, so the same
DPI tricks that already get web traffic past the network apply to it.

The device is an anonymous free WARP registration (see warp.py); MASQUE needs
an ECDSA P-256 key enrolled on it. Keys and certificates are made with the
openssl that ships with macOS.
"""

import asyncio
import base64
import json
import os
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import urllib.request

from . import warp

API = "https://api.cloudflareclient.com/v0a4471/reg"
API_HEADERS = {"User-Agent": "WARP for Android", "CF-Client-Version": "a-6.35-4471",
               "Content-Type": "application/json; charset=UTF-8"}
SNI = "consumer-masque.cloudflareclient.com"
AUTHORITY = "cloudflareaccess.com:443"
H2_ENDPOINTS = ["162.159.198.2", "162.159.198.1"]
OPENSSL = "/usr/bin/openssl"
KEY_FILE = os.path.expanduser("~/.macdpi/warp-masque-key.pem")
MTU = 1280


# --- keys, enrollment -----------------------------------------------------------

def _openssl(*args, data=None):
    return subprocess.run([OPENSSL, *args], input=data, capture_output=True,
                          check=True, timeout=20).stdout


def ensure_key():
    if not os.path.exists(KEY_FILE):
        os.makedirs(os.path.dirname(KEY_FILE), exist_ok=True)
        pem = _openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout")
        fd = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(pem)
    return KEY_FILE


def public_key_der(key_file=None) -> bytes:
    key_file = key_file or KEY_FILE
    return _openssl("ec", "-in", key_file, "-pubout", "-outform", "DER")


def make_cert(key_file=None) -> str:
    """A short-lived self-signed certificate for the key (as the official client)."""
    key_file = key_file or KEY_FILE
    fd, path = tempfile.mkstemp(prefix="macdpi-warp-", suffix=".pem")
    os.close(fd)
    _openssl("req", "-new", "-x509", "-key", key_file, "-subj", "/CN=WARP",
             "-days", "2", "-sha256", "-out", path)
    return path


def _api(method, url, body=None, token=None, proxy=None, timeout=15):
    headers = dict(API_HEADERS)
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None,
                                 headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"https": proxy} if proxy else {}))
    with opener.open(req, timeout=timeout) as resp:
        return json.load(resp)


def _pem_to_der(text: str) -> bytes:
    body = "".join(l for l in text.strip().splitlines() if "-----" not in l)
    return base64.b64decode(body)


def enroll(state, proxy=None):
    """Enroll this Mac's ECDSA key on the device for MASQUE; returns the updated state."""
    ensure_key()
    reply = _api("PATCH", f"{API}/{state['id']}", {
        "key": base64.b64encode(public_key_der()).decode(),
        "key_type": "secp256r1", "tunnel_type": "masque",
    }, token=state["token"], proxy=proxy)
    peer = reply["config"]["peers"][0]
    endpoint = peer.get("endpoint", {})
    state = dict(state, masque=True, warp_enabled=reply.get("warp_enabled"),
                 endpoint_pub_key=peer["public_key"],
                 masque_v4=(endpoint.get("v4") or "")[:-2] or None,
                 v4=reply["config"]["interface"]["addresses"]["v4"],
                 v6=reply["config"]["interface"]["addresses"].get("v6"))
    warp.save_state(state)
    return state


def register(proxy=None):
    """A fresh anonymous device, switched on and enrolled for MASQUE."""
    reply = _api("POST", API, {
        "key": base64.b64encode(os.urandom(32)).decode(), "install_id": "", "fcm_token": "",
        "tos": time.strftime("%Y-%m-%dT%H:%M:%S.000+00:00", time.gmtime()),
        "model": "PC", "serial_number": os.urandom(8).hex(), "os_version": "",
        "key_type": "curve25519", "tunnel_type": "wireguard", "locale": "en_US",
    }, proxy=proxy)
    # Saved at once: if a later step fails, the next try finishes this device
    # instead of registering another.
    state = {"id": reply["id"], "token": reply["token"], "registered": time.time()}
    warp.save_state(state)
    return _finish(state, proxy)


def _finish(state, proxy):
    _api("PATCH", f"{API}/{state['id']}", {"warp_enabled": True},
         token=state["token"], proxy=proxy)
    return enroll(state, proxy)


_register_lock = threading.Lock()


def load_or_register(proxy=None):
    """This Mac's MASQUE-ready device: the saved one, finished or registered as needed."""
    with _register_lock:
        state = warp.load_state()
        if state and state.get("masque") and os.path.exists(KEY_FILE):
            return state
        if state and state.get("token") and state.get("id"):
            return _finish(state, proxy)
        return register(proxy)


def endpoints(state):
    """HTTP/2 endpoints to try, the known-good one first."""
    out = []
    for host in [H2_ENDPOINTS[0], state.get("masque_v4"), *H2_ENDPOINTS[1:]]:
        if host and host not in out:
            out.append(host)
    return out


def forget():
    """Drop the saved device and key, so the next use registers afresh."""
    for path in (warp.STATE_FILE, KEY_FILE):
        try:
            os.replace(path, path + ".old")
        except OSError:
            pass


def registered():
    state = warp.load_state()
    return bool(state and state.get("masque") and os.path.exists(KEY_FILE))


def register_in_background(proxy, log, attempts=6):
    """First run: register this Mac's anonymous WARP device without holding up start.

    Retries with backoff (the network may not be up yet when the engine starts),
    through MacDPI's own proxy so a filtered network cannot block it.
    """
    def run():
        delay = 5
        for attempt in range(attempts):
            time.sleep(delay)
            if registered():
                return
            try:
                load_or_register(proxy)
                log.info("WARP: registered a free anonymous device for game traffic")
                return
            except Exception as exc:          # noqa: BLE001 - retried, then left for next start
                try:
                    load_or_register(None)
                    log.info("WARP: registered a free anonymous device for game traffic")
                    return
                except Exception:              # noqa: BLE001
                    log.debug(f"WARP registration attempt {attempt + 1} failed: {exc}")
            delay = min(delay * 2, 300)
    if not registered():
        threading.Thread(target=run, name="macdpi-warp-register", daemon=True).start()


# --- HTTP/2 framing -------------------------------------------------------------

DATA, HEADERS, RST_STREAM, SETTINGS, PING, GOAWAY, WINDOW_UPDATE = 0, 1, 3, 4, 6, 7, 8
END_STREAM, END_HEADERS, ACK = 0x1, 0x4, 0x1
STREAM = 1
BIG_WINDOW = 1 << 30
PING_EVERY = 10.0          # seconds of quiet before a keepalive PING
DEAD_AFTER = 35.0          # no frame at all this long: the connection is gone
MAX_BUFFERED = 256 * 1024  # bytes queued for the socket before packets are dropped


def _frame(ftype, flags, stream, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([ftype, flags]) + struct.pack(">I", stream) + payload


def _hpack_literal(name: str, value: str) -> bytes:
    def s(x):
        b = x.encode()
        if len(b) < 127:
            return bytes([len(b)]) + b
        n, out = len(b) - 127, bytearray([127])
        while n >= 128:
            out.append((n & 127) | 128)
            n >>= 7
        out.append(n)
        return bytes(out) + b
    return b"\x00" + s(name) + s(value)       # literal, not indexed, new name


def _varint(n: int) -> bytes:
    if n < 64:
        return bytes([n])
    if n < 16384:
        return struct.pack(">H", n | 0x4000)
    return struct.pack(">I", n | 0x80000000)


def _read_varint(buf, i):
    first = buf[i]
    size = 1 << (first >> 6)
    if i + size > len(buf):
        return None, i
    v = first & 0x3F
    for b in buf[i + 1:i + size]:
        v = (v << 8) | b
    return v, i + size


# --- the tunnel -----------------------------------------------------------------

def _connect_via_proxy(proxy_port, host, port, timeout=10):
    """A TCP socket to host:port through MacDPI's local HTTP proxy (its DPI tricks apply)."""
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
    sock.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
    reply = b""
    while b"\r\n\r\n" not in reply:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("proxy closed the connection")
        reply += chunk
    if b" 200" not in reply.split(b"\r\n", 1)[0]:
        sock.close()
        raise ConnectionError("proxy refused: " + reply.split(b"\r\n", 1)[0].decode(errors="replace"))
    return sock


class MasqueTunnel:
    """One CONNECT-IP stream to WARP. `send(ip_packet)`; `on_packet(ip_packet)` receives."""

    def __init__(self, state, log, on_packet=None, proxy_port=None):
        self.state = state
        self.log = log
        self.on_packet = on_packet
        self.proxy_port = proxy_port
        self.address = state["v4"]
        self.reader = self.writer = None
        self.endpoint = None
        self.status = None
        self.send_window = 65535
        self.conn_window = 65535
        self.peer_initial_window = 65535
        self.recv_unacked = 0
        self.stats = {"sent": 0, "received": 0, "dropped": 0}
        self.closed = asyncio.Event()
        self._task = None
        self._pinger = None
        self.last_frame = time.monotonic()
        self._ready = None
        self._buf = bytearray()

    async def open(self, host=None, timeout=10.0):
        host = host or self.state.get("masque_v4") or H2_ENDPOINTS[0]
        loop = asyncio.get_running_loop()
        if self.proxy_port:
            sock = await loop.run_in_executor(None, _connect_via_proxy, self.proxy_port, host, 443)
        else:
            sock = await loop.run_in_executor(
                None, lambda: socket.create_connection((host, 443), timeout=timeout))
        sock.setblocking(False)
        cert = None
        try:
            cert = await loop.run_in_executor(None, make_cert)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE          # pinned below instead
            ctx.set_alpn_protocols(["h2"])
            ctx.load_cert_chain(cert, ensure_key())
            self.reader, self.writer = await asyncio.wait_for(
                asyncio.open_connection(sock=sock, ssl=ctx, server_hostname=SNI), timeout)
        except BaseException:
            if self.writer is None:
                sock.close()
            raise
        finally:
            if cert:
                os.unlink(cert)
        ssl_obj = self.writer.get_extra_info("ssl_object")
        if ssl_obj.selected_alpn_protocol() != "h2":
            raise ConnectionError(f"server did not speak HTTP/2 ({ssl_obj.selected_alpn_protocol()})")
        pinned = self.state.get("endpoint_pub_key")
        if pinned:
            spki = _pem_to_der(pinned) if "BEGIN" in pinned else base64.b64decode(pinned)
            if spki not in ssl_obj.getpeercert(binary_form=True):
                raise ConnectionError("WARP endpoint presented an unexpected key")
        self.endpoint = host
        self._ready = loop.create_future()
        self._task = asyncio.ensure_future(self._read_loop())
        self._pinger = asyncio.ensure_future(self._keepalive())
        self.writer.write(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
                          + _frame(SETTINGS, 0, 0, struct.pack(">HI", 0x4, BIG_WINDOW)
                                   + struct.pack(">HI", 0x2, 0))
                          + _frame(WINDOW_UPDATE, 0, 0, struct.pack(">I", BIG_WINDOW - 65535)))
        block = (_hpack_literal(":method", "CONNECT") + _hpack_literal(":authority", AUTHORITY)
                 + _hpack_literal("cf-connect-proto", "cf-connect-ip")
                 + _hpack_literal("pq-enabled", "false"))
        self.writer.write(_frame(HEADERS, END_HEADERS, STREAM, block))
        await self.writer.drain()
        await asyncio.wait_for(self._ready, timeout)
        return self

    async def _read_loop(self):
        try:
            while True:
                head = await self.reader.readexactly(9)
                length = int.from_bytes(head[:3], "big")
                ftype, flags = head[3], head[4]
                stream = int.from_bytes(head[5:9], "big") & 0x7FFFFFFF
                payload = await self.reader.readexactly(length) if length else b""
                self.last_frame = time.monotonic()
                self._on_frame(ftype, flags, stream, payload)
        except (asyncio.IncompleteReadError, ConnectionError, OSError) as exc:
            self._fail(ConnectionError(f"WARP connection closed ({exc.__class__.__name__})"))
        except asyncio.CancelledError:
            pass
        finally:
            self.closed.set()

    async def _keepalive(self):
        """PING when quiet, so a connection the network silently dropped is noticed."""
        try:
            while not self.closed.is_set():
                await asyncio.sleep(PING_EVERY)
                quiet = time.monotonic() - self.last_frame
                if quiet > DEAD_AFTER:
                    self.log.warn("WARP tunnel stopped answering; closing it")
                    self.close()
                    return
                if quiet > PING_EVERY and self.writer is not None:
                    self.writer.write(_frame(PING, 0, 0, b"macdpi\x00\x00"))
        except asyncio.CancelledError:
            pass

    def _fail(self, exc):
        if self._ready is not None and not self._ready.done():
            self._ready.set_exception(exc)

    def _on_frame(self, ftype, flags, stream, payload):
        if ftype == SETTINGS and not flags & ACK:
            for i in range(0, len(payload) - 5, 6):
                key, val = struct.unpack(">HI", payload[i:i + 6])
                if key == 0x4:
                    self.send_window += val - self.peer_initial_window
                    self.peer_initial_window = val
            self.writer.write(_frame(SETTINGS, ACK, 0))
        elif ftype == PING and not flags & ACK:
            self.writer.write(_frame(PING, ACK, 0, payload))
        elif ftype == WINDOW_UPDATE:
            inc = struct.unpack(">I", payload)[0] & 0x7FFFFFFF
            if stream == 0:
                self.conn_window += inc
            elif stream == STREAM:
                self.send_window += inc
        elif ftype == HEADERS and stream == STREAM:
            self.status = self._status(payload, flags)
            if self.status == "200" and not flags & END_STREAM:
                if not self._ready.done():
                    self._ready.set_result(True)
            else:
                self._fail(ConnectionError(f"WARP refused the tunnel (HTTP {self.status})"))
        elif ftype == DATA and stream == STREAM:
            if flags & END_STREAM:
                self.close()                                  # the server ended the tunnel
            data = payload
            if flags & 0x8:                                   # PADDED
                data = payload[1:len(payload) - payload[0]]
            self._buf += data
            self._capsules()
            self.recv_unacked += len(payload)
            if self.recv_unacked > (1 << 20):
                inc = struct.pack(">I", self.recv_unacked)
                self.writer.write(_frame(WINDOW_UPDATE, 0, 0, inc) + _frame(WINDOW_UPDATE, 0, STREAM, inc))
                self.recv_unacked = 0
        elif ftype == RST_STREAM and stream == STREAM:
            self._fail(ConnectionError(f"WARP reset the tunnel (code {struct.unpack('>I', payload)[0]})"))
            self.writer.close()
        elif ftype == GOAWAY:
            self._fail(ConnectionError("WARP sent GOAWAY"))
            self.writer.close()

    @staticmethod
    def _status(block, flags):
        # The status is almost always the first field: an indexed entry from the
        # static table (8 = 200, 13 = 404...), which needs no full HPACK decoder.
        if flags & 0x20:                                      # PRIORITY
            block = block[5:]
        if block and block[0] & 0x80:
            return {8: "200", 9: "204", 10: "206", 11: "304", 12: "400", 13: "404", 14: "500"}.get(block[0] & 0x7F, "?")
        if len(block) > 2 and block[0] & 0xF0 in (0x00, 0x10) and block[0] & 0x0F in (8, 9, 10, 11, 12, 13, 14):
            n = block[1] & 0x7F
            if not block[1] & 0x80:
                return block[2:2 + n].decode(errors="replace")
        return "?"

    def _capsules(self):
        buf, i = self._buf, 0
        while i < len(buf):
            ctype, j = _read_varint(buf, i)
            if ctype is None or j >= len(buf):
                break
            length, k = _read_varint(buf, j)
            if length is None or k + length > len(buf):
                break
            if ctype == 0 and length:
                # On HTTP/2 a DATAGRAM capsule holds the bare IP packet: no
                # context-ID byte, unlike an HTTP/3 datagram.
                self.stats["received"] += 1
                if self.on_packet is not None:
                    self.on_packet(bytes(buf[k:k + length]))
            i = k + length
        del buf[:i]

    def send(self, ip_packet: bytes):
        if self.writer is None or self.closed.is_set() or self.status != "200":
            return
        if self.writer.transport.get_write_buffer_size() > MAX_BUFFERED:
            self.stats["dropped"] += 1                        # link backed up: drop, as UDP would
            return
        data = _varint(0) + _varint(len(ip_packet)) + ip_packet
        if len(data) > min(self.send_window, self.conn_window):
            self.stats["dropped"] += 1                        # UDP semantics: drop, don't queue
            return
        self.send_window -= len(data)
        self.conn_window -= len(data)
        self.writer.write(_frame(DATA, 0, STREAM, data))
        self.stats["sent"] += 1

    def close(self):
        self.closed.set()
        try:
            current = asyncio.current_task()
        except RuntimeError:
            current = None
        for task in (self._task, self._pinger):
            if task is not None and task is not current:
                task.cancel()
        if self.writer is not None:
            self.writer.close()
