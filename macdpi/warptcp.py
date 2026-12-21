"""TCP connections carried inside the WARP tunnel, for games such as Minecraft.

The WARP tunnel MacDPI can reach on filtered networks (MASQUE over HTTP/2,
see masque.py) carries IP packets, and Cloudflare offers its TCP-proxy mode
only over HTTP/3, which such networks block. So a TCP connection through
WARP needs a TCP endpoint on this side: this module is a small one, enough
for a game connection - handshake with MSS and window scaling, ordered
delivery with an out-of-order queue, retransmission (RFC 6298 timer, fast
retransmit), slow start / congestion avoidance, flow control against the
local reader, and orderly close.

The tunnel itself is reliable up to Cloudflare's edge, so loss only happens
beyond it, on the open internet; this does not need to be a fast TCP, only a
correct one. A connection lives on the relay's event loop (udprelay.py) and
is fed from a local socket by its HTTP CONNECT gateway.
"""

import asyncio
import random
import socket
import struct
import time

from . import warp

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10
MSS = 1200                  # tunnel MTU 1280, less IP and TCP headers and room to spare
WSCALE = 6                  # our receive window scale: up to 4 MB
RCV_BUF = 1 << 20           # how much we let the server have in flight to us
SND_BUF = 1 << 20           # local bytes queued before the local reader is paused
CONNECT_TIMEOUT = 8.0
MAX_RETRIES = 10
MIN_RTO, MAX_RTO = 0.25, 20.0
DELAYED_ACK = 0.01
MASK = 0xFFFFFFFF


def seq_diff(a, b):
    """a - b in sequence space, as a signed number."""
    d = (a - b) & MASK
    return d - (1 << 32) if d & 0x80000000 else d


def build(src, sport, dst, dport, seq, ack, flags, window, payload=b"", options=b"", ident=0):
    """An IPv4/TCP packet with correct checksums."""
    tcp = (struct.pack("!HHIIBBHHH", sport, dport, seq & MASK, ack & MASK,
                       ((20 + len(options)) // 4) << 4, flags, window, 0, 0)
           + options + payload)
    s, d = socket.inet_aton(src), socket.inet_aton(dst)
    csum = warp._checksum(s + d + struct.pack("!BBH", 0, 6, len(tcp)) + tcp)
    tcp = tcp[:16] + struct.pack("!H", csum) + tcp[18:]
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), ident & 0xFFFF, 0x4000,
                      64, 6, 0, s, d)
    hdr = hdr[:10] + struct.pack("!H", warp._checksum(hdr)) + hdr[12:]
    return hdr + tcp


class Segment:
    __slots__ = ("src", "sport", "dst", "dport", "seq", "ack", "flags", "window",
                 "options", "payload")


def parse(packet):
    """A Segment for an unfragmented IPv4/TCP packet, else None."""
    if len(packet) < 40 or packet[0] >> 4 != 4 or packet[9] != 6:
        return None
    ihl = (packet[0] & 0x0F) * 4
    if struct.unpack("!H", packet[6:8])[0] & 0x3FFF:
        return None
    total = min(struct.unpack("!H", packet[2:4])[0], len(packet))
    t = packet[ihl:total]
    if len(t) < 20:
        return None
    seg = Segment()
    (seg.sport, seg.dport, seg.seq, seg.ack, off, seg.flags,
     seg.window) = struct.unpack("!HHIIBBH", t[:16])
    off = (off >> 4) * 4
    if off < 20 or off > len(t):
        return None
    seg.src = socket.inet_ntoa(packet[12:16])
    seg.dst = socket.inet_ntoa(packet[16:20])
    seg.options = t[20:off]
    seg.payload = t[off:]
    return seg


def parse_options(opts):
    """(mss, window_scale or None) from SYN options."""
    mss, ws, i = None, None, 0
    while i < len(opts):
        kind = opts[i]
        if kind == 0:
            break
        if kind == 1:
            i += 1
            continue
        if i + 1 >= len(opts) or opts[i + 1] < 2:
            break
        length = opts[i + 1]
        if kind == 2 and length == 4:
            mss = struct.unpack("!H", opts[i + 2:i + 4])[0]
        elif kind == 3 and length == 3:
            ws = min(opts[i + 2], 14)
        i += length
    return mss, ws


class TcpConn:
    """One TCP connection from this Mac's WARP address to a server.

    `link` provides add_tcp/remove_tcp, send_packet(bytes), next_ident(),
    address and up; `writer` is where the server's bytes go.
    """

    def __init__(self, link, dst, dport, writer):
        self.link = link
        self.dst, self.dport = dst, dport
        self.writer = writer
        self.loop = asyncio.get_running_loop()
        self.sport = link.add_tcp(self)
        self.iss = random.getrandbits(32)
        self.snd_una = self.snd_nxt = self.snd_max = self.iss
        self.sendbuf = bytearray()            # from snd_una on: in flight, then unsent
        self.peer_wnd = 65535
        self.peer_ws = 0
        self.ws_ok = False
        self.mss = MSS
        self.rcv_nxt = 0
        self.ooo = {}                         # seq -> bytes, beyond rcv_nxt
        self.state = "SYN_SENT"
        self.connected = self.loop.create_future()
        self.closed = asyncio.Event()
        self.fin_queued = self.fin_sent = self.fin_acked = self.peer_fin = False
        self.fin_seq = None
        self.cwnd, self.ssthresh = 10 * MSS, 1 << 30
        self.srtt = self.rttvar = None
        self.rto = 1.0
        self.rtt_probe = None                 # (seq, sent at), cleared on retransmission
        self.retries = 0
        self.dupacks = 0
        self.timer = None
        self.ack_handle = None
        self.unacked = 0
        self.last_window = 0
        self.can_send = asyncio.Event()
        self.can_send.set()
        self.stats = {"up": 0, "down": 0, "retransmits": 0}
        self._watcher = None

    # -- sending packets ----------------------------------------------------------

    def _window_field(self):
        free = RCV_BUF - sum(len(d) for d in self.ooo.values())
        transport = getattr(self.writer, "transport", None)
        if transport is not None:
            free -= transport.get_write_buffer_size()
        free = max(0, free)
        self.last_window = free
        if self.state == "SYN_SENT":
            return min(free, 65535)
        return min(free >> (WSCALE if self.ws_ok else 0), 65535)

    def _emit(self, seq, flags, payload=b"", options=b""):
        if flags & ACK:
            self.unacked = 0
            if self.ack_handle is not None:
                self.ack_handle.cancel()
                self.ack_handle = None
        self.link.send_packet(build(self.link.address, self.sport, self.dst, self.dport,
                                    seq, self.rcv_nxt, flags, self._window_field(),
                                    payload, options, self.link.next_ident()))

    def _ack_now(self):
        if self.state not in ("SYN_SENT", "CLOSED"):
            self._emit(self.snd_nxt, ACK)

    def _ack_later(self):
        self.unacked += 1
        if self.unacked >= 2:
            self._ack_now()
        elif self.ack_handle is None:
            self.ack_handle = self.loop.call_later(DELAYED_ACK, self._ack_now)

    # -- opening ------------------------------------------------------------------

    async def connect(self, timeout=CONNECT_TIMEOUT):
        options = (b"\x02\x04" + struct.pack("!H", MSS) + b"\x01\x03\x03" + bytes([WSCALE]))
        deadline = self.loop.time() + timeout
        wait = 1.0
        try:
            while True:
                self._emit(self.iss, SYN, options=options)
                remaining = deadline - self.loop.time()
                if remaining <= 0:
                    raise asyncio.TimeoutError()
                try:
                    await asyncio.wait_for(asyncio.shield(self.connected), min(wait, remaining))
                    break
                except asyncio.TimeoutError:
                    wait *= 2
        except BaseException:
            self._finish()
            raise
        self._watcher = asyncio.ensure_future(self._watch_window())

    # -- receiving packets --------------------------------------------------------

    def on_segment(self, seg):
        if self.state == "CLOSED":
            return
        if seg.flags & RST:
            if self.state != "SYN_SENT" or seg.ack == (self.iss + 1) & MASK:
                self._reset(ConnectionRefusedError("connection refused by the server"))
            return
        if self.state == "SYN_SENT":
            if seg.flags & SYN and seg.flags & ACK and seg.ack == (self.iss + 1) & MASK:
                mss, ws = parse_options(seg.options)
                self.mss = min(MSS, mss or 536)
                self.ws_ok = ws is not None
                self.peer_ws = ws or 0
                self.rcv_nxt = (seg.seq + 1) & MASK
                self.snd_una = self.snd_nxt = self.snd_max = (self.iss + 1) & MASK
                self.peer_wnd = seg.window
                self.state = "ESTABLISHED"
                self._ack_now()
                if not self.connected.done():
                    self.connected.set_result(True)
            return
        if seg.flags & SYN:
            self._ack_now()                   # a retransmitted SYN-ACK: our ACK was lost
            return
        if seg.flags & ACK:
            self._on_ack(seg)
        if seg.payload or seg.flags & FIN:
            self._on_data(seg)
        self._pump()
        self._maybe_done()

    def _on_ack(self, seg):
        ack = seg.ack
        window = seg.window << (self.peer_ws if self.ws_ok else 0)
        acked = seq_diff(ack, self.snd_una)
        if acked > 0 and seq_diff(ack, self.snd_max) <= 0:
            # The FIN, if any, sits after all the data, so it never counts here.
            del self.sendbuf[:min(acked, len(self.sendbuf))]
            if self.fin_seq is not None and seq_diff(ack, self.fin_seq) > 0:
                self.fin_acked = self.fin_sent = True
            self.snd_una = ack
            if seq_diff(ack, self.snd_nxt) > 0:
                self.snd_nxt = ack            # an ACK for data sent before a go-back
            self.dupacks = 0
            self.retries = 0
            if self.rtt_probe is not None and seq_diff(ack, self.rtt_probe[0]) > 0:
                self._rtt_sample(time.monotonic() - self.rtt_probe[1])
                self.rtt_probe = None
            if self.cwnd < self.ssthresh:
                self.cwnd += min(acked, self.mss)
            else:
                self.cwnd += max(1, self.mss * self.mss // self.cwnd)
            self.cwnd = min(self.cwnd, 8 << 20)
            self._restart_timer()
            if len(self.sendbuf) < SND_BUF:
                self.can_send.set()
        elif (acked == 0 and not seg.payload and window == self.peer_wnd
              and self.snd_max != self.snd_una):
            self.dupacks += 1
            if self.dupacks == 3:
                flight = seq_diff(self.snd_max, self.snd_una)
                self.ssthresh = max(flight // 2, 2 * self.mss)
                self.cwnd = self.ssthresh
                self._retransmit_first()
        self.peer_wnd = window

    def _on_data(self, seg):
        data = seg.payload
        off = seq_diff(seg.seq, self.rcv_nxt)
        if off > 0:
            if data and off < RCV_BUF:
                self.ooo[seg.seq] = data
            self._ack_now()                   # a duplicate ACK tells the sender of the gap
            return
        if off < 0:
            data = data[-off:] if len(data) > -off else b""
        if data and not self.peer_fin:
            self._deliver(data)
            self._drain_ooo()
        if seg.flags & FIN and not self.peer_fin and \
                seq_diff((seg.seq + len(seg.payload)) & MASK, self.rcv_nxt) == 0:
            self.rcv_nxt = (self.rcv_nxt + 1) & MASK
            self.peer_fin = True
            try:
                if self.writer.can_write_eof():
                    self.writer.write_eof()
            except (OSError, RuntimeError):
                pass
            self._ack_now()
        elif data:
            self._ack_later()
        else:
            self._ack_now()                   # all old: they missed our ACK

    def _deliver(self, data):
        self.rcv_nxt = (self.rcv_nxt + len(data)) & MASK
        self.stats["down"] += len(data)
        try:
            self.writer.write(data)
        except (OSError, RuntimeError):
            self.abort()

    def _drain_ooo(self):
        progress = True
        while progress and self.ooo:
            progress = False
            for seq in list(self.ooo):
                d = seq_diff(seq, self.rcv_nxt)
                if d > 0:
                    continue
                data = self.ooo.pop(seq)
                if len(data) > -d:
                    self._deliver(data[-d:])
                    progress = True
                break

    # -- sending data ---------------------------------------------------------------

    async def write(self, data):
        """Queue the local client's bytes; waits while the send buffer is full."""
        if self.state == "CLOSED":
            raise ConnectionResetError("connection closed")
        self.sendbuf += data
        self.stats["up"] += len(data)
        self._pump()
        if len(self.sendbuf) >= SND_BUF:
            self.can_send.clear()
            await self.can_send.wait()
            if self.state == "CLOSED":
                raise ConnectionResetError("connection closed")

    def shutdown(self):
        """The local client finished sending: send FIN once everything is out."""
        self.fin_queued = True
        self._pump()

    def _sent_up_to(self, seq):
        if seq_diff(seq, self.snd_max) > 0:
            self.snd_max = seq

    def _pump(self):
        if self.state != "ESTABLISHED":
            return
        while True:
            sent = seq_diff(self.snd_nxt, self.snd_una)
            if self.fin_sent:
                return
            unsent = len(self.sendbuf) - sent
            room = min(self.peer_wnd, self.cwnd) - sent
            if unsent > 0 and room > 0:
                n = min(self.mss, unsent, room)
                if n < self.mss and n < unsent and sent > 0:
                    return                    # wait for a full segment's room (no silly windows)
                payload = bytes(self.sendbuf[sent:sent + n])
                self._emit(self.snd_nxt, ACK | PSH, payload)
                if self.rtt_probe is None:
                    self.rtt_probe = (self.snd_nxt, time.monotonic())
                self.snd_nxt = (self.snd_nxt + n) & MASK
                self._sent_up_to(self.snd_nxt)
                self._start_timer()
            elif unsent == 0 and self.fin_queued:
                self.fin_seq = self.snd_nxt
                self._emit(self.snd_nxt, FIN | ACK)
                self.snd_nxt = (self.snd_nxt + 1) & MASK
                self._sent_up_to(self.snd_nxt)
                self.fin_sent = True
                self._start_timer()
                return
            else:
                if unsent > 0 and self.peer_wnd == 0:
                    self._start_timer()       # becomes a window probe
                return

    # -- timers -------------------------------------------------------------------

    def _rtt_sample(self, r):
        if self.srtt is None:
            self.srtt, self.rttvar = r, r / 2
        else:
            self.rttvar = 0.75 * self.rttvar + 0.25 * abs(self.srtt - r)
            self.srtt = 0.875 * self.srtt + 0.125 * r
        self.rto = min(MAX_RTO, max(MIN_RTO, self.srtt + 4 * self.rttvar))

    def _start_timer(self):
        if self.timer is None:
            self.timer = self.loop.call_later(self.rto, self._on_timeout)

    def _restart_timer(self):
        if self.timer is not None:
            self.timer.cancel()
            self.timer = None
        if self.snd_max != self.snd_una or (self.sendbuf and self.peer_wnd == 0):
            self._start_timer()

    def _retransmit_first(self):
        self.stats["retransmits"] += 1
        self.rtt_probe = None
        if self.fin_sent and self.snd_una == self.fin_seq:
            self._emit(self.fin_seq, FIN | ACK)
            return
        n = min(self.mss, len(self.sendbuf)) or (1 if self.sendbuf else 0)
        if n:
            self._emit(self.snd_una, ACK | PSH, bytes(self.sendbuf[:n]))

    def _on_timeout(self):
        self.timer = None
        if self.state != "ESTABLISHED":
            return
        if not self.link.up:
            self._reset(ConnectionResetError("WARP tunnel closed"))
            return
        in_flight = self.snd_max != self.snd_una
        if not in_flight and not (self.sendbuf and self.peer_wnd == 0):
            return
        self.retries += 1
        if self.retries > MAX_RETRIES:
            self._reset(asyncio.TimeoutError("server stopped answering"))
            return
        self.stats["retransmits"] += 1
        self.rtt_probe = None
        if in_flight:
            flight = seq_diff(self.snd_max, self.snd_una)
            self.ssthresh = max(flight // 2, 2 * self.mss)
            self.cwnd = self.mss
            # Go back: resend from the first unacknowledged byte (and the FIN
            # again, if it was out) as the window reopens.
            self.snd_nxt = self.snd_una
            if not self.fin_acked:
                self.fin_sent = False
            self._pump()
        else:
            # Zero window: send one byte as a probe, so the reopening is not missed.
            self._emit(self.snd_nxt, ACK | PSH, bytes(self.sendbuf[:1]))
            self.snd_nxt = (self.snd_nxt + 1) & MASK
            self._sent_up_to(self.snd_nxt)
        self.rto = min(MAX_RTO, self.rto * 2)
        self._start_timer()

    async def _watch_window(self):
        """Tell the server when a backed-up local reader has caught up."""
        try:
            while self.state == "ESTABLISHED":
                await asyncio.sleep(0.05)
                before = self.last_window
                transport = getattr(self.writer, "transport", None)
                buffered = transport.get_write_buffer_size() if transport else 0
                if before < RCV_BUF // 4 and RCV_BUF - buffered > RCV_BUF // 2:
                    self._ack_now()
        except asyncio.CancelledError:
            pass

    # -- closing --------------------------------------------------------------------

    def _maybe_done(self):
        if self.peer_fin and self.fin_acked:
            self._finish()

    def _reset(self, exc):
        if not self.connected.done():
            self.connected.set_exception(exc)
            self.connected.exception()        # retrieved: connect() reports it
        self._finish()
        try:
            self.writer.close()
        except (OSError, RuntimeError):
            pass

    def abort(self):
        """Drop the connection, telling the server."""
        if self.state == "ESTABLISHED":
            self._emit(self.snd_nxt, RST | ACK)
        self._finish()

    def _finish(self):
        if self.state == "CLOSED":
            return
        self.state = "CLOSED"
        for handle in (self.timer, self.ack_handle):
            if handle is not None:
                handle.cancel()
        self.timer = self.ack_handle = None
        if self._watcher is not None:
            self._watcher.cancel()
        self.link.remove_tcp(self.sport)
        self.can_send.set()
        self.closed.set()
