import asyncio
import time
import unittest

from helpers import ctx, log
from macdpi import dns, pfgen


class BackoffTests(unittest.TestCase):
    def make(self):
        r = dns.Resolver(ctx(doh=True), log())
        r.doh_calls = 0

        async def failing(host, want_v6):
            r.doh_calls += 1
            raise ConnectionError("doh down")

        async def system(host):
            return ["192.0.2.1"]
        r._resolve_doh, r._resolve_system = failing, system
        return r

    def test_pause_starts_short_and_grows(self):
        r = self.make()
        pauses = []
        for _ in range(7):
            r._doh_broken_until = 0.0                    # let it try again
            asyncio.run(r._lookup(f"n{_}.example", False))
            pauses.append(round(r._doh_broken_until - time.time()))
        self.assertEqual(pauses[0], 2)
        self.assertEqual(pauses[:5], [2, 4, 8, 16, 30])
        self.assertTrue(all(p <= 30 for p in pauses))

    def test_success_resets_the_pause(self):
        r = self.make()
        asyncio.run(r._lookup("a.example", False))

        async def ok(host, want_v6):
            return ["192.0.2.9"]
        r._resolve_doh = ok
        r._doh_broken_until = 0.0
        self.assertEqual(asyncio.run(r._lookup("b.example", False)), ["192.0.2.9"])
        self.assertEqual((r._doh_failures, r._doh_broken_until), (0, 0.0))

    def test_paused_but_plain_dns_empty_tries_doh_anyway(self):
        r = self.make()
        r._doh_broken_until = time.time() + 20

        async def nothing(host):
            return []

        async def ok(host, want_v6):
            return ["192.0.2.7"]
        r._resolve_system, r._resolve_doh = nothing, ok
        self.assertEqual(asyncio.run(r._lookup("blocked.example", False)), ["192.0.2.7"])


class BootstrapTests(unittest.TestCase):
    def make(self, helper_works=True):
        c = ctx(doh=True)
        c.doh_providers = [("doh.custom.example", "doh.custom.example", "/dns-query"),
                           ("1.1.1.1", "cloudflare-dns.com", "/dns-query")]
        r = dns.Resolver(c, log())
        r.races, r.system_calls = 0, 0

        class Conn:
            def close(self):
                pass

        async def race(provider):
            r.races += 1
            await asyncio.sleep(0.01)
            return Conn() if helper_works else None

        async def query(conn, name, qtype):
            return ["192.0.2.44"]

        async def system(name):
            r.system_calls += 1
            return ["198.51.100.1"]
        r._race, r._query, r._resolve_system = race, query, system
        return r

    def test_custom_doh_host_resolved_over_a_builtin_provider(self):
        r = self.make()

        async def main():
            return await asyncio.gather(*[r._bootstrap_resolve("doh.custom.example")
                                          for _ in range(5)])
        results = asyncio.run(main())
        self.assertTrue(all(x == ["192.0.2.44"] for x in results))
        self.assertEqual(r.races, 1)                    # parallel dials share one lookup
        self.assertEqual(r.system_calls, 0)             # system DNS not trusted first

    def test_falls_back_to_system_dns(self):
        r = self.make(helper_works=False)
        self.assertEqual(asyncio.run(r._bootstrap_resolve("doh.custom.example")),
                         ["198.51.100.1"])


class PfgenTests(unittest.TestCase):
    def test_quic_rule_and_opt_out(self):
        on = pfgen.build_ruleset([])
        self.assertIn("block return out quick inet proto udp from any to !<macdpi_bypass> port 443", on)
        self.assertNotIn("proto udp", pfgen.build_ruleset([], block_quic=False))

    def test_minecraft_ports_go_to_the_raw_listener(self):
        text = pfgen.build_ruleset([], raw_port=8425, mc_ports=[25565, 25570])
        for port in (25565, 25570):
            self.assertIn(f"port {port} -> 127.0.0.1 port 8425", text)
            self.assertIn(f"to !<macdpi_bypass> port {port} flags S/SA", text)

    def test_ipv6_entries_and_ipv4_only_rules(self):
        self.assertEqual(pfgen.resolve_bypass(["2606:4700::/32", "nonsense!!"]),
                         ["2606:4700::/32"])
        text = pfgen.build_ruleset(["2606:4700::/32"])
        self.assertIn("2606:4700::/32", text)
        self.assertIn("fe80::/10", text)
        for line in text.splitlines():
            if line.startswith(("rdr ", "pass ", "block ")):
                self.assertIn(" inet ", line)           # no rule touches IPv6


if __name__ == "__main__":
    unittest.main()
