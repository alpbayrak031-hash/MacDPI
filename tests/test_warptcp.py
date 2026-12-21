import asyncio
import os
import struct
import unittest

import helpers  # noqa: F401  (path setup)
from macdpi import warptcp as t
from macdpi.warptcp import ACK, FIN, PSH, RST, SYN

ME, SERVER = "172.16.0.2", "93.184.216.34"


class FakeWriter:
    def __init__(self):
        self.data = bytearray()
        self.eof = self.closed = False

        class Transport:
            def get_write_buffer_size(self_inner):
                return 0
        self.transport = Transport()

    def write(self, b):
        self.data += b

    def can_write_eof(self):
        return True

    def write_eof(self):
        self.eof = True

    def close(self):
        self.closed = True


class FakePeer:
    """A tiny TCP server on the far side of the tunnel.

    It ACKs only in-order data (so a gap draws duplicate ACKs), can drop
    chosen segments once in either direction, and sends its own payload in
    MSS-sized segments, delivering them out of order when asked.
    """

    def __init__(self, loop, reply=b"", drop_in=(), drop_out=(), reorder=False,
                 refuse=False, close_after_reply=True):
        self.loop = loop
        self.conn = None
        self.isn = 5000
        self.snd_nxt = self.isn + 1
        self.rcv_nxt = None
        self.got = bytearray()
        self.reply = reply
        self.drop_in = set(drop_in)          # indexes of client data segments to drop once
        self.drop_out = set(drop_out)        # indexes of our data segments to drop once
        self.reorder = reorder
        self.refuse = refuse
        self.close_after_reply = close_after_reply
        self.in_count = 0
        self.sent_segments = []              # (seq, payload) of everything we sent
        self.peer_fin = False
        self.syn_options = None

    def _send(self, seq, flags, payload=b"", options=b""):
        packet = t.build(SERVER, 25565, ME, self.conn.sport, seq, self.rcv_nxt or 0,
                         flags, 65535, payload, options)
        self.loop.call_soon(self.conn.on_segment, t.parse(packet))

    def receive(self, packet):
        seg = t.parse(packet)
        assert seg is not None and seg.dst == SERVER
        if seg.flags & SYN:
            self.syn_options = t.parse_options(seg.options)
            if self.refuse:
                self.rcv_nxt = seg.seq + 1
                self._send(0, RST | ACK)
                return
            self.rcv_nxt = (seg.seq + 1) & t.MASK
            self._send(self.isn, SYN | ACK, options=b"\x02\x04\x05\xb4\x01\x03\x03\x07")
            return
        if seg.flags & RST:
            return
        if seg.payload:
            index = self.in_count
            self.in_count += 1
            if index in self.drop_in:
                self.drop_in.discard(index)
                return
            if seg.seq == self.rcv_nxt:
                self.got += seg.payload
                self.rcv_nxt = (self.rcv_nxt + len(seg.payload)) & t.MASK
            elif t.seq_diff(seg.seq, self.rcv_nxt) < 0:
                tail = t.seq_diff((seg.seq + len(seg.payload)) & t.MASK, self.rcv_nxt)
                if tail > 0:
                    self.got += seg.payload[-tail:]
                    self.rcv_nxt = (self.rcv_nxt + tail) & t.MASK
        if seg.flags & FIN and seg.seq + len(seg.payload) == self.rcv_nxt:
            self.rcv_nxt = (self.rcv_nxt + 1) & t.MASK
            self.peer_fin = True
        if seg.flags & ACK and seg.ack == self.snd_nxt and not seg.payload \
                and not seg.flags & FIN and self.sent_segments:
            pass
        # Retransmit anything of ours the client says it is missing.
        if seg.flags & ACK and self.sent_segments and t.seq_diff(seg.ack, self.snd_nxt) < 0:
            for sseq, payload in self.sent_segments:
                if sseq == seg.ack:
                    self._send(sseq, ACK | PSH, payload)
                    break
        self._send(self.snd_nxt, ACK)
        if self.peer_fin and self.close_after_reply and not getattr(self, "fin_out", False):
            self.fin_out = True
            self._send(self.snd_nxt, FIN | ACK)
            self.snd_nxt += 1

    def push_reply(self):
        segs = []
        data = self.reply
        seq = self.snd_nxt
        for i in range(0, len(data), 1200):
            segs.append((seq, data[i:i + 1200]))
            seq += len(data[i:i + 1200])
        self.snd_nxt = seq
        self.sent_segments = list(segs)
        order = list(enumerate(segs))
        if self.reorder:
            order = order[::-1]
        for i, (sseq, payload) in order:
            if i in self.drop_out:
                continue
            self._send(sseq, ACK | PSH, payload)


class FakeLink:
    def __init__(self, peer):
        self.peer = peer
        self.address = ME
        self.up = True
        self.tcp = {}
        self.sent = 0

    def add_tcp(self, conn):
        self.tcp[40001] = conn
        return 40001

    def remove_tcp(self, port):
        self.tcp.pop(port, None)

    def next_ident(self):
        return 1

    def send_packet(self, packet):
        self.sent += 1
        self.peer.loop.call_soon(self.peer.receive, packet)


class WarpTcpTests(unittest.TestCase):
    def run_case(self, coro):
        loop = asyncio.new_event_loop()
        self.addCleanup(loop.close)
        asyncio.set_event_loop(loop)
        return loop.run_until_complete(asyncio.wait_for(coro(loop), 20))

    def make(self, loop, **kw):
        peer = FakePeer(loop, **kw)
        link = FakeLink(peer)
        writer = FakeWriter()
        conn = t.TcpConn(link, SERVER, 25565, writer)
        peer.conn = conn
        return peer, link, writer, conn

    def test_packet_roundtrip(self):
        pkt = t.build(ME, 40001, SERVER, 25565, 123, 456, ACK | PSH, 1000, b"hello",
                      b"\x02\x04\x04\xb0")
        seg = t.parse(pkt)
        self.assertEqual((seg.src, seg.sport, seg.dst, seg.dport, seg.seq, seg.ack,
                          seg.flags, seg.window, seg.payload),
                         (ME, 40001, SERVER, 25565, 123, 456, ACK | PSH, 1000, b"hello"))
        self.assertEqual(t.parse_options(seg.options), (1200, None))
        # IP header and TCP checksums verify to zero.
        self.assertEqual(t.warp._checksum(pkt[:20]), 0)
        pseudo = pkt[12:20] + struct.pack("!BBH", 0, 6, len(pkt) - 20)
        self.assertEqual(t.warp._checksum(pseudo + pkt[20:]), 0)

    def test_seq_wraparound(self):
        self.assertEqual(t.seq_diff(5, 0xFFFFFFFB), 10)
        self.assertEqual(t.seq_diff(0xFFFFFFFB, 5), -10)

    def test_clean_exchange(self):
        async def case(loop):
            peer, link, writer, conn = self.make(loop, reply=os.urandom(30000))
            await conn.connect()
            self.assertEqual(peer.syn_options, (t.MSS, t.WSCALE))
            self.assertTrue(conn.ws_ok)
            upload = os.urandom(20000)
            await conn.write(upload)
            await asyncio.sleep(0.05)
            self.assertEqual(bytes(peer.got), upload)
            peer.push_reply()
            await asyncio.sleep(0.05)
            self.assertEqual(bytes(writer.data), peer.reply)
            conn.shutdown()
            await asyncio.wait_for(conn.closed.wait(), 3)
            self.assertTrue(writer.eof and peer.peer_fin)
            self.assertNotIn(40001, link.tcp)
        self.run_case(case)

    def test_loss_and_reordering_both_ways(self):
        async def case(loop):
            reply = os.urandom(40000)
            peer, link, writer, conn = self.make(loop, reply=reply, drop_in={1, 7},
                                                 drop_out={2, 5}, reorder=True)
            await conn.connect()
            upload = os.urandom(60000)
            await conn.write(upload)
            peer.push_reply()
            for _ in range(200):
                await asyncio.sleep(0.05)
                if bytes(peer.got) == upload and bytes(writer.data) == reply:
                    break
            self.assertEqual(bytes(peer.got), upload)        # lost uploads were resent
            self.assertEqual(bytes(writer.data), reply)      # gaps filled, order restored
            self.assertGreaterEqual(conn.stats["retransmits"], 1)
            self.assertEqual(conn.ooo, {})
            conn.shutdown()
            await asyncio.wait_for(conn.closed.wait(), 5)
        self.run_case(case)

    def test_refused(self):
        async def case(loop):
            peer, link, writer, conn = self.make(loop, refuse=True)
            with self.assertRaises(ConnectionRefusedError):
                await conn.connect()
            self.assertEqual(conn.state, "CLOSED")
            self.assertNotIn(40001, link.tcp)
        self.run_case(case)

    def test_no_answer_times_out(self):
        async def case(loop):
            peer, link, writer, conn = self.make(loop)
            link.send_packet = lambda packet: None           # black hole
            with self.assertRaises(asyncio.TimeoutError):
                await conn.connect(timeout=1.5)
            self.assertNotIn(40001, link.tcp)
        self.run_case(case)

    def test_tunnel_loss_resets(self):
        async def case(loop):
            peer, link, writer, conn = self.make(loop)
            await conn.connect()
            link.up = False
            link.send_packet = lambda packet: None
            await conn.write(b"x" * 100)
            await asyncio.wait_for(conn.closed.wait(), 3)
            self.assertTrue(writer.closed)
        self.run_case(case)


if __name__ == "__main__":
    unittest.main()
