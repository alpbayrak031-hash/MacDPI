import asyncio
import time
import unittest

from helpers import FakeUp, client_hello, ctx, log
from macdpi import proxy as P
from macdpi.desync import DEFAULT_LADDER


class NullResolver:
    async def resolve(self, host, want_v6=False):
        return ["192.0.2.10"]


def make_proxy(**kw):
    # The engine always builds its Proxy inside the running loop; Python 3.9's
    # asyncio.Event() insists on a loop existing, so give it one here.
    try:
        asyncio.get_event_loop()
    except RuntimeError:
        asyncio.set_event_loop(asyncio.new_event_loop())
    return P.Proxy(ctx(**kw), NullResolver(), log())


class SocketCleanupTests(unittest.TestCase):
    def test_unknown_strategy_closes_the_socket(self):
        prox = make_proxy()
        up = FakeUp()

        async def dial(ips, port, pinned):
            return up, ips[0]
        prox._dial = dial
        with self.assertRaises(KeyError):
            asyncio.run(prox._attempt("h.example", 443, ["192.0.2.10"],
                                      client_hello("h.example"), ["no-such"], True))
        self.assertTrue(up.closed)

    def test_cancelled_attempt_closes_the_socket(self):
        prox = make_proxy()
        up = FakeUp()                                    # never replies

        async def dial(ips, port, pinned):
            return up, ips[0]
        prox._dial = dial

        async def main():
            task = asyncio.ensure_future(prox._attempt(
                "h.example", 443, ["192.0.2.10"], client_hello("h.example"),
                ["direct"], True, reply_timeout=30))
            await asyncio.sleep(0.05)
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
        asyncio.run(main())
        self.assertTrue(up.closed)

    def test_failed_strategy_closes_and_moves_on(self):
        prox = make_proxy()
        ups = [FakeUp(reply=b"\x15\x03\x03\x00\x02\x02\x28"), FakeUp(reply=b"\x16\x03\x03")]

        async def dial(ips, port, pinned):
            return ups.pop(0), ips[0]
        prox._dial = dial
        first = ups[0]
        up, reply, name = asyncio.run(prox._attempt(
            "h.example", 443, ["192.0.2.10"], client_hello("h.example"),
            ["direct", "split"], True))
        self.assertTrue(first.closed)
        self.assertEqual(name, "split")
        self.assertFalse(up.closed)

    def test_client_gone_before_first_bytes_closes_upstream(self):
        prox = make_proxy()
        up = FakeUp()

        class DeadWriter:
            def write(self, data):
                pass

            async def drain(self):
                raise ConnectionResetError("client went away")

        with self.assertRaises(ConnectionResetError):
            asyncio.run(prox._deliver(None, DeadWriter(), up, b"\x16\x03\x03hello"))
        self.assertTrue(up.closed)


class HandshakeOutcomeTests(unittest.TestCase):
    ABORT = {"up": 7, "down": 4000}

    def test_two_quick_aborts_on_a_fresh_pick_clear_it(self):
        prox = make_proxy()
        prox._verified_at["h"] = time.monotonic()
        prox._note_handshake_outcome("h", dict(self.ABORT), 0.3)
        self.assertIn("h", prox._verified_at)           # one is not enough
        prox._note_handshake_outcome("h", dict(self.ABORT), 0.3)
        self.assertNotIn("h", prox._verified_at)

    def test_one_abort_on_an_older_pick_clears_it(self):
        prox = make_proxy()
        prox._verified_at["h"] = time.monotonic() - 60
        prox._note_handshake_outcome("h", dict(self.ABORT), 0.3)
        self.assertNotIn("h", prox._verified_at)

    def test_a_normal_connection_resets_the_count(self):
        prox = make_proxy()
        prox._verified_at["h"] = time.monotonic()
        prox._note_handshake_outcome("h", dict(self.ABORT), 0.3)
        prox._note_handshake_outcome("h", {"up": 5000, "down": 90000}, 3.0)
        prox._note_handshake_outcome("h", dict(self.ABORT), 0.3)
        self.assertIn("h", prox._verified_at)


class SelectionRaceTests(unittest.TestCase):
    def _gated_probe(self, prox, gate):
        async def probe(host, port, strategy):
            await gate.wait()
            return "valid" if strategy == "tlsfrag" else "blocked"
        prox._probe_strategy = probe

    def test_network_change_during_selection_caches_nothing(self):
        prox = make_proxy(probe_grace=0.01, probe_stagger=0.0)

        async def main():
            gate = asyncio.Event()
            self._gated_probe(prox, gate)
            task = asyncio.ensure_future(prox._select_strategy("h", 443))
            await asyncio.sleep(0.01)
            prox.forget_verification()                  # Mac moved networks
            gate.set()
            return await task
        winner = asyncio.run(main())
        self.assertEqual(winner, "tlsfrag")             # the waiting caller still gets an answer
        self.assertNotIn("h", prox._verified_at)        # but nothing is cached from it

    def test_selection_not_reused_across_a_network_change(self):
        prox = make_proxy()

        async def main():
            gate = asyncio.Event()
            self._gated_probe(prox, gate)
            a = prox._selection_task("h", 443)
            self.assertIs(prox._selection_task("h", 443), a)
            prox.forget_verification()
            b = prox._selection_task("h", 443)
            gate.set()
            await asyncio.gather(a, b, return_exceptions=True)
            return a, b
        a, b = asyncio.run(main())
        self.assertIsNot(a, b)
        self.assertNotIn("h", prox._selecting)

    def test_mode_switch_mid_selection_yields_no_stale_pick(self):
        prox = make_proxy()
        prox.learned["h"] = "tlsfrag"

        async def stale_select(host, port, cached=None):
            prox.ctx.ladder = ["recver"]                 # user pinned a strategy meanwhile
            prox.mode_changed()
            return "tlsfrag"
        prox._select_strategy = stale_select
        self.assertIsNone(asyncio.run(prox._verified_pick("h", 443)))


if __name__ == "__main__":
    unittest.main()
