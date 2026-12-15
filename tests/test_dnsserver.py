import asyncio
import socket
import struct
import unittest

from helpers import ctx, dns_query, log
from macdpi import dnsserver as ds


def own_address():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))            # no packet is sent for UDP connect
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


class IsLocalTests(unittest.TestCase):
    def setUp(self):
        ds._local_cache.clear()

    def test_loopback(self):
        self.assertTrue(ds._is_local("127.0.0.1"))
        self.assertTrue(ds._is_local("127.5.5.5"))
        self.assertTrue(ds._is_local("::1"))
        self.assertTrue(ds._is_local("::ffff:127.0.0.1"))

    def test_own_interface_address(self):
        addr = own_address()
        if addr is None:
            self.skipTest("no network interface with a route")
        self.assertTrue(ds._is_local(addr))

    def test_foreign_and_junk(self):
        self.assertFalse(ds._is_local("8.8.8.8"))
        self.assertFalse(ds._is_local("192.0.2.77"))
        self.assertFalse(ds._is_local("0.0.0.0"))
        self.assertFalse(ds._is_local("224.0.0.251"))
        self.assertFalse(ds._is_local("not-an-ip"))

    def test_no_hostname_lookup(self):
        real = socket.gethostname
        socket.gethostname = lambda: (_ for _ in ()).throw(AssertionError("hostname used"))
        try:
            ds._is_local("192.0.2.78")
        finally:
            socket.gethostname = real


class TruncationTests(unittest.TestCase):
    def test_udp_limit_from_edns(self):
        self.assertEqual(ds.udp_limit(dns_query()), 512)
        self.assertEqual(ds.udp_limit(dns_query(edns=4096)), 1232)
        self.assertEqual(ds.udp_limit(dns_query(edns=1000)), 1000)
        self.assertEqual(ds.udp_limit(dns_query(edns=100)), 512)
        self.assertEqual(ds.udp_limit(b"\x00\x01"), 512)

    def test_truncate_keeps_question_and_sets_tc(self):
        q = dns_query("big.example.com")
        reply = q[:2] + b"\x81\x80" + q[4:6] + b"\x00\x05\x00\x00\x00\x00" + q[12:] + b"x" * 2000
        t = ds._truncate(reply)
        self.assertTrue(struct.unpack(">H", t[2:4])[0] & 0x0200)
        self.assertEqual(t[12:], q[12:])
        self.assertEqual(t[6:12], b"\x00" * 6)

    def test_truncate_compressed_question(self):
        # Question name "a" + pointer back into the header region.
        body = b"\x01a\xc0\x0c" + struct.pack(">HH", 1, 1)
        reply = struct.pack(">HHHHHH", 7, 0x8180, 1, 3, 0, 0) + body + b"y" * 1500
        t = ds._truncate(reply)
        self.assertEqual(t[12:], body)


class FakeResolver:
    def __init__(self, fail=False):
        self.fail = fail

    async def doh_wire(self, query):
        if self.fail:
            raise ConnectionError("doh down")
        return b"\x00\x00" + query[2:]


class AnswerTests(unittest.TestCase):
    def test_doh_answer_keeps_query_id(self):
        srv = ds.DnsServer(ctx(doh=True), FakeResolver(), log())
        q = dns_query(qid=0xBEEF)
        reply = asyncio.run(srv.answer(q))
        self.assertEqual(reply[:2], b"\xbe\xef")
        self.assertEqual(srv.stats["doh"], 1)

    def test_falls_back_to_plain_when_doh_fails(self):
        srv = ds.DnsServer(ctx(doh=True), FakeResolver(fail=True), log())
        srv._upstreams = ["192.0.2.53"]
        seen = {}

        def fake_forward(query, servers):
            seen["servers"] = servers
            return query
        real = ds._plain_forward
        ds._plain_forward = fake_forward
        try:
            reply = asyncio.run(srv.answer(dns_query()))
        finally:
            ds._plain_forward = real
        self.assertEqual(seen["servers"], ["192.0.2.53"])
        self.assertEqual(srv.stats["fallback"], 1)
        self.assertTrue(reply)

    def test_servfail_for_garbage(self):
        srv = ds.DnsServer(ctx(doh=True), FakeResolver(), log())
        reply = asyncio.run(srv.answer(b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0"))
        self.assertEqual(reply[3] & 0x0F, 2)

    def test_network_change_refreshes_upstreams(self):
        srv = ds.DnsServer(ctx(doh=False), FakeResolver(), log())
        srv._upstreams = ["192.0.2.1"]
        srv.network_changed()
        self.assertEqual(srv._upstreams, [])

    def test_close_waits_for_the_tcp_server(self):
        async def main():
            srv = ds.DnsServer(ctx(doh=False), FakeResolver(), log())
            srv._tcp = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
            await srv.close()
            return srv._tcp.is_serving()
        self.assertFalse(asyncio.run(main()))


if __name__ == "__main__":
    unittest.main()
