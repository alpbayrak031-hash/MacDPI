import unittest

from helpers import client_hello, mc_handshake
from macdpi import desync, mcproto, tls


class TlsTests(unittest.TestCase):
    def setUp(self):
        self.hello = client_hello("www.example.com")

    def test_detects_and_reads_sni(self):
        self.assertTrue(tls.is_client_hello(self.hello))
        self.assertEqual(tls.sni_host(self.hello), "www.example.com")
        off, ln = tls.find_sni(self.hello)
        self.assertEqual(self.hello[off:off + ln], b"www.example.com")

    def test_not_a_hello(self):
        self.assertFalse(tls.is_client_hello(b"GET / HTTP/1.1\r\n"))
        self.assertIsNone(tls.sni_host(b"\x16\x03\x01\x00"))
        self.assertIsNone(tls.find_sni(self.hello[:20]))     # truncated

    def test_fragments_carry_the_same_handshake(self):
        off, ln = tls.find_sni(self.hello)
        chunks = tls.fragment_records(self.hello, [1, off - 5 + ln // 2])
        self.assertEqual(len(chunks), 3)
        body = b""
        for c in chunks:
            self.assertEqual(c[0], 0x16)
            self.assertEqual(int.from_bytes(c[3:5], "big"), len(c) - 5)
            body += c[5:]
        self.assertEqual(body, self.hello[5:])
        # No single record contains the whole hostname.
        self.assertFalse(any(b"www.example.com" in c for c in chunks))

    def test_record_version_rewrite_touches_only_that_field(self):
        out = tls.with_record_version(self.hello, desync.RECVER_VERSION)
        self.assertEqual(out[1:3], b"\x03\xff")
        self.assertEqual(out[0], self.hello[0])
        self.assertEqual(out[3:], self.hello[3:])
        self.assertEqual(tls.with_record_version(b"\x17\x03\x03", b"\x03\xff"), b"\x17\x03\x03")

    def test_record_missing(self):
        self.assertEqual(tls.record_missing(self.hello), 0)
        self.assertEqual(tls.record_missing(self.hello[:-10]), 10)

    def test_find_client_hello_after_ccs(self):
        ccs = b"\x14\x03\x03\x00\x01\x01"
        self.assertEqual(tls.find_client_hello(ccs + self.hello, "www.example.com"), len(ccs))
        self.assertIsNone(tls.find_client_hello(ccs + self.hello, "other.com"))


class McprotoTests(unittest.TestCase):
    def test_parse_handshake(self):
        hs = mcproto.parse_handshake(mc_handshake("mc.example.net", 25570, 2))
        self.assertEqual((hs.host, hs.port, hs.next_state), ("mc.example.net", 25570, 2))

    def test_forge_and_bungee_suffix_stripped(self):
        hs = mcproto.parse_handshake(mc_handshake("mc.example.net\x00FML3\x00"))
        self.assertEqual(hs.host, "mc.example.net")

    def test_incomplete_legacy_and_garbage(self):
        pkt = mc_handshake()
        self.assertIsNone(mcproto.parse_handshake(pkt[:-3]))
        self.assertIsNone(mcproto.parse_handshake(b"\xfe\x01"))
        self.assertIsNone(mcproto.parse_handshake(b"\xff\xff\xff\xff\xff\xff"))
        self.assertEqual(mcproto.packet_length(pkt), len(pkt))

    def test_split_lands_inside_the_hostname(self):
        pkt = mc_handshake("play.example.net")
        hs = mcproto.parse_handshake(pkt)
        pos = mcproto.split_position(hs)
        self.assertTrue(hs.addr_start < pos < hs.addr_start + hs.addr_len)
        self.assertNotIn(b"play.example.net", pkt[:pos])
        self.assertNotIn(b"play.example.net", pkt[pos:])
        self.assertEqual(mcproto.DEFAULT_PORT, 25565)


if __name__ == "__main__":
    unittest.main()
