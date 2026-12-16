import asyncio
import base64
import os
import socket
import tempfile
import time
import unittest
from datetime import datetime, timezone

from helpers import log
from macdpi import masque, pfgen, udprelay, warp


def free_udp_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def write_log(folder, ip, port, ago=1.0):
    stamp = datetime.fromtimestamp(time.time() - ago, timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S.%f")[:23]
    path = os.path.join(folder, "0.751.0_20261216T054349Z_Player_f2d9e_last.log")
    with open(path, "a") as fh:
        fh.write(f"{stamp}Z,12.9,6b947000,7 [FLog::Network] UDMUX Address = {ip}, "
                 f"Port = {port} | RCC Server Address = 10.0.0.1, Port = {port}\n")


class FakeServer:
    """Records datagrams with their source port; echoes the ones starting 'C'."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.05)
        self.port = self.sock.getsockname()[1]
        self.seen = []                       # (source port, data)
        self.mute = False

    def pump(self, seconds):
        end = time.time() + seconds
        while time.time() < end:
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            self.seen.append((addr[1], data))
            if data.startswith(b"C") and not self.mute:
                self.sock.sendto(b"S" + data[1:], addr)


class FakeTunnel:
    """Stands in for the WARP tunnel: answers each game packet like the server."""

    def __init__(self, link):
        self.link = link
        self.closed = asyncio.Event()
        self.endpoint = "fake"
        self.stats = {"sent": 0, "received": 0, "dropped": 0}
        self.sent = []

    def send(self, packet):
        self.sent.append(packet)
        src, sport, dst, dport, payload = warp.parse_ipv4_udp(packet)
        if payload.startswith(b"C"):
            reply = warp.ipv4_udp(dst, dport, src, sport, b"S" + payload[1:])
            asyncio.get_running_loop().call_soon(self.link._on_packet, reply)

    def close(self):
        self.closed.set()


class RelayTests(unittest.TestCase):
    WARP = False

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.server = FakeServer()
        write_log(self.dir, "127.0.0.1", self.server.port)
        self.relay = udprelay.RobloxRelay(free_udp_port(), log(), use_warp=self.WARP)
        self.relay.log_dir = self.dir
        self.relay.start()
        self.client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.client.settimeout(0.05)

    def tearDown(self):
        self.relay.stop()
        self.client.close()
        self.server.sock.close()

    def send(self, n, gap=0.02):
        for i in range(n):
            self.client.sendto(b"C%03d" % i, ("127.0.0.1", self.relay.port))
            self.server.pump(gap)

    def replies(self):
        got = []
        while True:
            try:
                got.append(self.client.recv(4096))
            except socket.timeout:
                return got

    def test_log_parsing(self):
        found = udprelay.latest_destinations(self.dir)
        self.assertEqual(found[0][1:], ("127.0.0.1", self.server.port))
        self.assertEqual(udprelay.latest_destinations(self.dir, now=time.time() + 600), [])

    def test_direct_relay(self):
        self.send(6)
        self.server.pump(0.2)
        got = self.replies()
        self.assertEqual(got, [b"S%03d" % i for i in range(6)])   # all, in order
        ports = {p for p, _d in self.server.seen}
        self.assertEqual(len(ports), 1)                            # one flow, one port
        self.assertTrue(udprelay.SRC_PORT_LOW <= ports.pop() <= udprelay.SRC_PORT_HIGH)
        self.assertEqual(self.relay.report()["flows"][0]["via"], "direct")

    def test_no_destination_drops_the_flow(self):
        self.relay.log_dir = tempfile.mkdtemp()
        self.send(2)
        time.sleep(udprelay.DEST_WAIT + 0.3)
        self.assertEqual(self.relay.report()["flows"], [])
        self.assertTrue(self.relay.is_serving())


class WarpRelayTests(RelayTests):
    WARP = True

    def setUp(self):
        self.tunnels = []

        async def fake_open(link):
            link.state = {"v4": "172.16.0.2"}
            if getattr(self, "warp_down", False):
                raise ConnectionError("blocked")
            link.tunnel = FakeTunnel(link)
            self.tunnels.append(link.tunnel)
            return link.tunnel
        self._orig = udprelay.WarpLink._open
        udprelay.WarpLink._open = fake_open
        super().setUp()

    def tearDown(self):
        super().tearDown()
        udprelay.WarpLink._open = self._orig

    def test_direct_relay(self):
        """With WARP up, game packets go inside the tunnel, never direct."""
        self.send(6)
        time.sleep(0.2)
        self.assertEqual(self.replies(), [b"S%03d" % i for i in range(6)])
        self.assertEqual(self.server.seen, [])                     # nothing went direct
        inner = [warp.parse_ipv4_udp(p) for p in self.tunnels[0].sent]
        self.assertTrue(all(i[0] == "172.16.0.2" and i[2:4] == ("127.0.0.1", self.server.port)
                            for i in inner))
        self.assertEqual(len({i[1] for i in inner}), 1)
        report = self.relay.report()
        self.assertEqual(report["flows"][0]["via"], "warp")
        self.assertTrue(report["warp"]["up"])

    def test_falls_back_to_direct_when_warp_is_down(self):
        self.warp_down = True
        self.send(4)
        self.server.pump(0.3)
        self.assertEqual(self.replies(), [b"S%03d" % i for i in range(4)])
        report = self.relay.report()
        self.assertEqual(report["flows"][0]["via"], "direct")
        self.assertIn("blocked", report["warp"]["error"])

    def test_reply_from_another_address_is_ignored(self):
        self.send(1)
        time.sleep(0.1)
        self.replies()
        link = self.relay.warp
        port = next(iter(link.flows))
        self.relay.loop.call_soon_threadsafe(
            link._on_packet, warp.ipv4_udp("9.9.9.9", 1234, "172.16.0.2", port, b"Sxx"))
        time.sleep(0.1)
        self.assertEqual(self.replies(), [])


class MasqueFramingTests(unittest.TestCase):
    def test_varints(self):
        for n in (0, 63, 64, 1280, 16383, 16384, 10 ** 6):
            v, i = masque._read_varint(masque._varint(n), 0)
            self.assertEqual((v, i), (n, len(masque._varint(n))))

    def test_capsules_split_across_frames(self):
        got = []
        loop = asyncio.new_event_loop()          # Python 3.9 binds Event to a loop
        self.addCleanup(loop.close)
        asyncio.set_event_loop(loop)
        t = masque.MasqueTunnel({"v4": "172.16.0.2"}, log(), on_packet=got.append)
        packets = [bytes([0x45]) + os.urandom(n) for n in (40, 1259, 63, 700)]
        wire = b"".join(masque._varint(0) + masque._varint(len(p)) + p for p in packets)
        wire += masque._varint(5) + masque._varint(3) + b"abc"    # unknown capsule: skipped
        for i in range(0, len(wire), 333):                         # arbitrary DATA boundaries
            t._buf += wire[i:i + 333]
            t._capsules()
        self.assertEqual(got, packets)
        self.assertEqual(bytes(t._buf), b"")

    def test_status(self):
        self.assertEqual(masque.MasqueTunnel._status(b"\x88\x40", 0x4), "200")
        self.assertEqual(masque.MasqueTunnel._status(b"\x08\x03403", 0x4), "403")


class RelayRulesTests(unittest.TestCase):
    def test_rules_only_when_enabled(self):
        self.assertNotIn("128.116.0.0/17", pfgen.build_ruleset([]))
        text = pfgen.build_ruleset([], roblox_port=8427)
        self.assertIn("rdr pass on lo0 inet proto udp from any to 128.116.0.0/17 "
                      "port 49152:65535 -> 127.0.0.1 port 8427", text)
        self.assertIn("pass out quick inet proto udp from any port 40000:44999", text)
        self.assertIn("route-to (lo0 127.0.0.1) inet proto udp from any to "
                      "{ 128.116.0.0/17 } port 49152:65535", text)


class RegistrationTests(unittest.TestCase):
    """First-run registration against a stand-in for Cloudflare's API."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.saved = (warp.STATE_FILE, masque.KEY_FILE, masque._api)
        warp.STATE_FILE = os.path.join(self.dir, "warp.json")
        masque.KEY_FILE = os.path.join(self.dir, "key.pem")
        self.calls = []
        self.fail_enroll = 0

        def api(method, url, body=None, token=None, proxy=None, timeout=15):
            self.calls.append((method, url.rsplit("/", 1)[-1], sorted(body or {})))
            if method == "POST":
                return {"id": "dev1", "token": "tok1"}
            self.assertEqual(token, "tok1")
            if "key" in (body or {}):
                if self.fail_enroll:
                    self.fail_enroll -= 1
                    raise OSError("network went away")
                self.assertEqual(body["key_type"], "secp256r1")
                self.assertTrue(base64.b64decode(body["key"]).startswith(b"0Y0"))   # SPKI DER
                return {"warp_enabled": True, "config": {
                    "peers": [{"public_key": "PIN", "endpoint": {"v4": "162.159.198.1:0"}}],
                    "interface": {"addresses": {"v4": "172.16.0.2", "v6": "fd00::2"}}}}
            return {"warp_enabled": True}
        masque._api = api

    def tearDown(self):
        warp.STATE_FILE, masque.KEY_FILE, masque._api = self.saved

    def test_registers_enables_and_enrolls(self):
        state = masque.load_or_register()
        self.assertTrue(masque.registered())
        self.assertEqual((state["v4"], state["masque_v4"], state["endpoint_pub_key"]),
                         ("172.16.0.2", "162.159.198.1", "PIN"))
        self.assertEqual([c[0] for c in self.calls], ["POST", "PATCH", "PATCH"])
        self.assertEqual(os.stat(warp.STATE_FILE).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(masque.KEY_FILE).st_mode & 0o777, 0o600)
        masque.load_or_register()                              # already done: no calls
        self.assertEqual(len(self.calls), 3)

    def test_failure_midway_resumes_the_same_device(self):
        self.fail_enroll = 1
        with self.assertRaises(OSError):
            masque.load_or_register()
        self.assertFalse(masque.registered())
        masque.load_or_register()
        self.assertTrue(masque.registered())
        self.assertEqual([c[0] for c in self.calls].count("POST"), 1)   # one device only

    def test_forget_starts_over(self):
        masque.load_or_register()
        masque.forget()
        self.assertFalse(masque.registered())
        masque.load_or_register()
        self.assertEqual([c[0] for c in self.calls].count("POST"), 2)


if __name__ == "__main__":
    unittest.main()
