"""Entry point: python3 -m macdpi"""

import asyncio
import os
import resource
import signal
import sys

from . import __version__, netcheck, probe
from .config import Log, build_parser, context_from_args
from .control import ControlServer
from .dns import Resolver
from .dnsserver import DnsServer
from .doctor import Doctor, EXIT_RESTART
from . import masque
from .udprelay import RobloxRelay
from .proxy import Proxy


def _raise_fd_limit(log):
    """Lift the open-file limit well above launchd's stingy default.

    launchd starts agents with a soft RLIMIT_NOFILE of 256. That is fine for
    browsers-only, but 'cover all apps' funnels every connection from every app
    through here, and 256 is exhausted almost immediately - which surfaces as
    'Too many open files' and connections being refused. Each tunnel needs two
    descriptors, so we ask for a headroom of ~16k.
    """
    want = 16384
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        ceiling = hard if hard != resource.RLIM_INFINITY else max(soft, want)
        new_soft = min(max(soft, want), ceiling)
        if new_soft > soft:
            resource.setrlimit(resource.RLIMIT_NOFILE, (new_soft, hard))
        log.info(f"open-file limit: {new_soft} (was {soft})")
        return new_soft
    except (ValueError, OSError) as exc:
        log.warn(f"could not raise open-file limit: {exc}")
        return None


async def serve(ctx, log):
    _raise_fd_limit(log)
    resolver = Resolver(ctx, log)
    prox = Proxy(ctx, resolver, log)

    if ctx.minecraft_route:
        return await _serve_minecraft_route(ctx, log, resolver, prox)

    # Start listening and answering the control socket right away, even before
    # the network is up. Blocking the listeners on a network check (as earlier
    # versions did) meant that at login the engine looked dead for up to the
    # whole wait - the menu bar then treated a perfectly healthy, still-starting
    # engine as an outage and tore it down, which is exactly the "fails to start
    # after a reboot" cycle. Connections that arrive before the network is ready
    # simply fail their upstream and the client retries; the resolver's own
    # backoff keeps that from being a lookup storm. The network wait now only
    # arms DoH and logs, in the background (see below).
    server = await asyncio.start_server(
        prox.handle, ctx.host, ctx.port, reuse_address=True, backlog=512
    )
    log.info(f"macdpi {__version__} listening on {ctx.host}:{ctx.port} "
             f"(HTTP proxy + SOCKS5)")
    log.info(f"mode={ctx.mode}  dns="
             f"{'DoH:' + ctx.doh_host if ctx.doh else 'system'}")
    log.info("point macOS system proxy here, or run: ./dpictl on")

    tproxy_servers = []
    tproxy_checks = []          # (name, server or None) for the self-check
    if ctx.transparent:
        for name, tport, uport in (("transparent-tls", ctx.tproxy_tls_port, 443),
                                   ("transparent-http", ctx.tproxy_http_port, 80)):
            handler = _make_transparent_handler(prox, uport)
            srv = None
            # Right after a restart the previous engine may still hold the port
            # for a moment; retry briefly rather than run without the listener.
            for attempt in range(20):
                try:
                    srv = await asyncio.start_server(
                        handler, "127.0.0.1", tport, reuse_address=True, backlog=512
                    )
                    break
                except OSError as exc:
                    if attempt == 19:
                        log.error(f"cannot open transparent listener on {tport}: {exc}")
                    else:
                        await asyncio.sleep(0.5)
            tproxy_checks.append((name, srv))
            if srv is None:
                continue
            tproxy_servers.append(srv)
            log.info(f"transparent listener on 127.0.0.1:{tport} "
                     f"(redirected :{uport})")

        # pf redirects the Minecraft ports to tproxy_raw_port (see pfgen), so
        # something must listen there whenever pf is redirecting - otherwise
        # every game connection is refused outright. The separate route process
        # (--minecraft-route) serves the java agent on its own port and does not
        # cover this.
        if ctx.mc_ports:
            async def raw_handler(reader, writer):
                await prox.handle_transparent_raw(reader, writer, None)
            srv = None
            for attempt in range(20):
                try:
                    srv = await asyncio.start_server(
                        raw_handler, "127.0.0.1", ctx.tproxy_raw_port,
                        reuse_address=True, backlog=512)
                    break
                except OSError as exc:
                    if attempt == 19:
                        log.error("cannot open Minecraft transparent listener on "
                                  f"{ctx.tproxy_raw_port}: {exc}")
                    else:
                        await asyncio.sleep(0.5)
            tproxy_checks.append(("transparent-minecraft", srv))
            if srv is not None:
                tproxy_servers.append(srv)
                ports = ",".join(str(p) for p in ctx.mc_ports)
                log.info(f"transparent listener on 127.0.0.1:{ctx.tproxy_raw_port} "
                         f"(redirected Minecraft :{ports})")
        log.info("transparent mode on: load the pf rules to cover all apps")

    # Roblox game traffic (UDP), carried through WARP on its own thread.
    roblox_relay = None
    if ctx.transparent and ctx.roblox_relay:
        for attempt in range(20):
            try:
                roblox_relay = RobloxRelay(ctx.roblox_relay_port, log,
                                           proxy_port=ctx.port,
                                           gateway_port=ctx.warp_gateway_port).start()
                break
            except OSError as exc:
                roblox_relay = None
                if attempt == 19:
                    log.error("cannot open the Roblox relay on "
                              f"{ctx.roblox_relay_port}: {exc}")
                else:
                    await asyncio.sleep(0.5)
        tproxy_checks.append(("roblox-relay", roblox_relay))
        if roblox_relay is not None:
            # Minecraft connections go through WARP too, via the relay's gateway.
            prox.warp_gateway_port = ctx.warp_gateway_port
            tproxy_checks.append(("warp-gateway", roblox_relay.gateway))
            log.info(f"WARP gateway for Minecraft on 127.0.0.1:{ctx.warp_gateway_port}")
            log.info(f"Roblox relay on 127.0.0.1:{ctx.roblox_relay_port} (udp, through WARP)")

    # The Minecraft route listener is NOT started here. It runs in its own
    # dedicated process (--minecraft-route, see _serve_minecraft_route) on its
    # own event loop, so the cover-all-apps web flood on this engine can never
    # starve it - which is exactly what made game joins time out when it shared
    # this loop.

    dns_server = None
    if ctx.dns_server:
        dns_server = DnsServer(ctx, resolver, log)
        try:
            await dns_server.start()
        except OSError as exc:
            log.error(f"cannot start DNS server on port {ctx.dns_port}: {exc}")
            dns_server = None

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)

    # The proxy port is checked by connecting to it. The transparent ones are
    # checked through their server objects instead: they are pf's redirect
    # targets, and macOS pf can mangle a direct loopback connect to such a
    # port, which would make a healthy engine look broken.
    listeners = [("proxy", ctx.port)] + tproxy_checks
    doctor = Doctor(ctx, log, stop, resolver, listeners, dns_server,
                    can_restart=ctx.watchdog)

    control = ControlServer(ctx, prox, resolver, log, stop, dns_server, doctor)
    control.roblox_relay = roblox_relay

    # First run: register this Mac's free, anonymous WARP device in the
    # background, so "Play Roblox Through WARP" works the moment it is switched on.
    if not os.environ.get("MACDPI_NO_WARP_REGISTER"):
        masque.register_in_background(f"http://127.0.0.1:{ctx.port}", log)
    try:
        await control.start()
    except OSError as exc:
        log.warn(f"control socket unavailable: {exc}")

    tasks = [asyncio.create_task(_periodic_save(prox, stop)),
             doctor.start(loop)]
    if ctx.wait_for_network > 0:
        # Background only: the listeners are already up. This just notes when
        # the connection is really ready (handy in the log) and lets the
        # resolver arm DoH the moment it is, without holding up startup.
        tasks.append(asyncio.create_task(
            netcheck.wait_until_online(ctx, log, ctx.wait_for_network)
        ))
    if ctx.watch_network:
        tasks.append(asyncio.create_task(
            netcheck.monitor(ctx, resolver, log, stop,
                             on_change=_network_changed(prox, dns_server))
        ))

    async with server:
        await stop.wait()

    log.info(f"shutting down "
             f"({prox.stats['connections']} connections, "
             f"{prox.stats['failed']} failed)")
    for srv in tproxy_servers:
        srv.close()
    if dns_server:
        await dns_server.close()
    for task in tasks:
        task.cancel()
    if roblox_relay is not None:
        roblox_relay.stop()
    await control.close()
    prox.save_state()
    return doctor.restart_reason


async def _serve_minecraft_route(ctx, log, resolver, prox):
    """A dedicated, lightweight listener just for the Minecraft route agent.

    It binds only the one loopback port the companion java agent connects to,
    resolves each server over DoH and relays it with evasion. It runs no web
    proxy and does no per-host strategy probing, so its event loop stays idle
    between game connections and always accepts promptly - unlike the main
    engine's loop, which the cover-all-apps web redirect can saturate.
    """
    async def raw_handler(reader, writer):
        await prox.handle_transparent_raw(reader, writer, None)
    try:
        server = await asyncio.start_server(
            raw_handler, "127.0.0.1", ctx.tproxy_raw_port,
            reuse_address=True, backlog=512)
    except OSError as exc:
        log.error(f"cannot open Minecraft route listener on "
                  f"{ctx.tproxy_raw_port}: {exc}")
        return
    ports = ",".join(str(p) for p in ctx.mc_ports)
    log.info(f"macdpi {__version__} Minecraft route listener on "
             f"127.0.0.1:{ctx.tproxy_raw_port} (ports {ports})")

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)
    tasks = []
    if ctx.watch_network:
        tasks.append(asyncio.create_task(
            netcheck.monitor(ctx, resolver, log, stop,
                             on_change=prox.forget_verification)))
    async with server:
        await stop.wait()
    log.info("Minecraft route listener shutting down")
    for task in tasks:
        task.cancel()


def _network_changed(prox, dns_server):
    """What to reset when the Mac moves networks."""
    def changed():
        prox.forget_verification()
        if dns_server is not None:
            dns_server.network_changed()
    return changed


def _make_transparent_handler(prox, upstream_port):
    async def handler(reader, writer):
        await prox.handle_transparent(reader, writer, upstream_port)
    return handler


async def _periodic_save(prox, stop):
    try:
        while not stop.is_set():
            await asyncio.sleep(20)
            prox.save_state()
    except asyncio.CancelledError:
        pass


def main(argv=None):
    args = build_parser().parse_args(argv)
    ctx = context_from_args(args)
    log = Log("debug" if args.verbose else "info")

    if args.test is not None:
        # Keep every connection the test makes in the reserved source-port
        # band, so "cover all apps" does not route them back into the engine.
        ctx.transparent = True
        resolver = Resolver(ctx, log)
        asyncio.run(probe.run(args.test, resolver, ctx, log))
        return 0

    try:
        asyncio.run(serve(ctx, log))
    except OSError as exc:
        log.error(f"cannot listen on {ctx.host}:{ctx.port}: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
