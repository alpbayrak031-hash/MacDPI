<div align="center">

# 🛡️ MacDPI

**A GoodbyeDPI-style DPI-circumvention tool for macOS.**

Unblock censored sites in *every* browser tab — and, optionally, in every app —
with no kernel extension, no root daemon for the network path, and **nothing to
install**: the app is fully self-contained, so a brand-new Mac just runs it.

![platform](https://img.shields.io/badge/platform-macOS%2012%2B-black)
![arch](https://img.shields.io/badge/arch-universal%20(Apple%20Silicon%20%2B%20Intel)-blue)
![python](https://img.shields.io/badge/engine-Python%203%20(stdlib%20only)-green)
![license](https://img.shields.io/badge/license-MIT-lightgrey)

</div>

---

## What it does

Many networks censor by inspecting the **hostname** you send in the clear at the
start of every HTTPS connection (the TLS *SNI*), or by tampering with **DNS**.
MacDPI defeats both, locally, on your Mac:

- **TLS/HTTP evasion** — it fragments the TLS ClientHello (and plays the classic
  `Host:` header tricks on plaintext HTTP) so a DPI box can't read the hostname,
  while the bytes the server receives stay identical. TLS remains fully
  end-to-end; there is **no man-in-the-middle**.
- **DNS over HTTPS** — it resolves names itself over DoH, so forged or blocked
  DNS answers don't apply. Your browser needs no DNS changes.

It runs as a small local proxy that macOS points every browser at, plus a native
menu-bar app to drive it.

> [!NOTE]
> MacDPI beats **DNS- and SNI-based** censorship. It **cannot** defeat
> IP-level blocking (where the route to the server is dropped) — that needs a
> VPN or Tor. The built-in network test tells you which one you're facing.

---

## Quick start

```bash
./build.sh          # builds a universal MacDPI.app with the engine inside it
open build          # drag MacDPI.app to /Applications
```

Launch **MacDPI**. It walks you through a one-time setup (asks for your password
once, to set the system proxy) and then lives in the menu bar as a shield.

That's the whole install — there's nothing to install alongside it.

---

## Features

- 🌐 **Covers every browser at once** — Safari, Chrome, Edge, Brave, Arc,
  Firefox — via the macOS system proxy, not a per-tab extension.
- 🧠 **`auto` mode verifies and adapts** — it probes every strategy and picks
  the one whose TLS certificate actually validates against the real CAs, so it
  can tell the true server from an intercepting firewall's forged cert and
  never caches a strategy that only reaches the middlebox.
- 🩹 **Self-healing** — a remembered strategy is re-checked before it's trusted
  again (each run, on every network change, and periodically), and if one stops
  working mid-session the engine re-selects while the app is still waiting, so
  sign-ins and API calls don't see an error.
- ⚡ **Fast first contact** — probes run together and ones being silently
  dropped aren't waited for; a host that's genuinely blocked on every strategy
  is detected quickly and flagged as needing a VPN.
- 🕵️ **Resilient DNS-over-HTTPS** — Cloudflare, Google, OpenDNS, AdGuard, DNS.SB,
  NextDNS, Control D, with more than one address each; it falls through
  providers *and* evasion strategies until one resolves, verifying the
  resolver's own certificate, so a blocked resolver doesn't take DNS down.
- 📊 **Menu-bar dashboard** — live connection counts, data moved, per-strategy
  usage, recent sites, and the current DoH resolver.
- 🧪 **Network test** — `./dpictl test` probes each strategy against real sites
  and tells you which one this network needs (or that you're facing IP blocking).
- 🖥️ **Optional "Cover All Apps"** — a transparent `pf` redirect that routes
  *every* app's web traffic, not just proxy-aware ones. Fail-safe (see below).
- 🚫 **Exclusion list** — keep specific sites/IPs off the path (banks, work VPNs).
- ♻️ **Starts at login**, survives sleep/network changes, self-heals if moved.
- 🩺 **Fixes itself** — the engine checks its own listeners, event loop, file
  descriptors, memory and DoH every 10 s and restarts itself (within a budget)
  when wedged; the app checks the launch jobs, the engine, firewall and DNS
  settings every 30 s and repairs what it can without a password.
  **Run Diagnostics…** shows a full report.
- 🧭 **DNS fix as an automatic fallback** — it notices when a network blocks
  plain DNS for names DoH can resolve, offers the fix once, and from then on
  switches it on by itself whenever a network does that.
- 🔒 **No root for the network path** — the proxy runs as your user; only
  changing the system proxy / firewall asks for a password.

---

## The evasion strategies

| Strategy | What it does |
|---|---|
| `recver` | Rewrites the ClientHello's *record-layer version* to a value no TLS version uses. Servers must ignore that field (and it isn't in the handshake transcript), but a filter that recognises TLS by its opening bytes no longer sees TLS at all. Free - no extra packets - and the only technique here that survives a firewall which reassembles everything *and* falls back on the server's certificate. |
| `tlsfrag` | Splits the ClientHello across two TLS records, cut through the middle of the hostname. Legal per the spec, so servers accept it; a filter must reassemble handshake messages across records to recover the name. |
| `tinyrec` | Puts one byte of the ClientHello in a record of its own, for filters that only recognise a ClientHello when the first record holds the whole handshake header. |
| `multirec` | Scatters the ClientHello across six records, for filters that reassemble only a few fragments. |
| `oob` | Splits the hostname and sends one *urgent* (out-of-band) byte into the gap. The server's TCP stack removes it; most filters read it inline and see a corrupted hostname. Some servers mishandle urgent data. |
| `tlsfrag+oob`, `multisplit+oob` | The urgent byte combined with record or TCP fragmentation. |
| `multisplit` | Chops the first packet into several small TCP segments around the hostname. |
| `split` | A single TCP split through the middle of the hostname. |
| `disorder` | Makes the two halves of the hostname arrive out of order, using a TTL too small for the first half to leave your router. |
| `direct` | No evasion — the fallback for sites that aren't filtered. |

No single strategy wins everywhere: on one real network only `recver` got
through, and on another the filter ignored it and only the fragmentation family
worked. So in **`auto`** mode (the default) every strategy is probed, and the
highest-ranked one whose certificate validates against the real CAs wins —
that's how it tells the true server from an intercepting firewall, which answers
with a valid-looking handshake and a forged certificate. The winner is cached
per host in `~/.macdpi/learned.json`, and re-checked before it's trusted again.

> 📖 See **[docs/GUIDE.md](docs/GUIDE.md)** for the full reference — every menu
> item, all CLI flags, how the transparent mode works, and the honest limits.

---

## Covering every app, not just browsers

The system proxy already reaches more than browsers — any app using macOS's
normal networking honours it. What escapes it is apps that ignore the proxy, use
raw sockets, or use QUIC.

**Cover All Apps** closes that gap using the `pf` firewall to transparently
redirect all TCP traffic on ports 80/443 into MacDPI, whichever app opened it.
It routes purely by the **SNI / Host header** (resolved over DoH), so there's
still no man-in-the-middle and no need for the kernel headers Apple doesn't ship.

> [!IMPORTANT]
> Turning it on runs a **capture self-test and rolls the whole thing back if it
> fails** — a transparent redirect pointed at an engine that isn't capturing
> would black-hole all traffic, so MacDPI verifies it works before committing
> and reverts cleanly if it can't (e.g. another firewall/VPN already owns `pf`).

**Limits, honestly:**
- `pf` matches addresses, not apps, so you exclude **sites** (host/IP/CIDR), not
  individual apps. Private, local, link-local and multicast ranges are always
  excluded.
- Connections on 80/443 with **no SNI and no Host header** can't be routed by
  name and are dropped rather than guessed at (rare for real web traffic).
- **Minecraft Java multiplayer is covered** — its game connections (TCP 25565)
  are redirected too, with the server name read from the game's own handshake,
  resolved over DoH (SRV records included) and the first packet split through
  that name. Sign-in already works over HTTPS; this adds the game servers.
- **QUIC is turned into TCP** — QUIC/HTTP-3 (UDP 443) can't be desynced, so
  Cover All Apps refuses it instantly and apps fall back to TCP, which MacDPI
  covers. All local; excluded sites keep QUIC; `--allow-quic` turns it off.
- **Games through WARP** — on networks that block games or cut them right
  after joining, *Play Games Through WARP* (on with Cover All Apps) carries
  Roblox game traffic and Minecraft Java server connections (the server list
  and the game itself), and only those, through Cloudflare's free WARP service,
  over an HTTP/2 connection on port 443 that MacDPI's TLS tricks get past the
  network. Minecraft's TCP rides the tunnel through a small TCP stack inside
  MacDPI. MacDPI registers a free, anonymous WARP device for the Mac on first
  run (no account or email; [Cloudflare's WARP terms](https://www.cloudflare.com/application/terms/)
  apply). If WARP can't be reached, games connect directly as before.
- **Other UDP is still not covered** — Minecraft *Bedrock*, Discord voice and
  most other game netcode run over UDP and need a VPN.

---

## Command line

Prefer a terminal? `dpictl` does everything the app does:

```bash
./dpictl start          # run the proxy in the background
./dpictl on             # route all of macOS through it   (asks for password)
./dpictl off            # restore normal networking        (asks for password)
./dpictl status         # what's running and what's routed
./dpictl test [hosts]   # probe which strategy this network needs
./dpictl install        # start automatically at login
./dpictl log            # follow the log
```

Run the engine directly for one-off use or debugging:

```bash
python3 -m macdpi -v                 # foreground, verbose
python3 -m macdpi --test             # probe strategies against a few sites
python3 -m macdpi --doh google       # switch resolver
python3 -m macdpi -m recver          # force one strategy instead of auto
```

---

## How it's built

```
MenuBar/            native Swift menu-bar app (universal binary)
  App.swift           UI, first-run setup, all-apps toggle, self-test
  Control.swift       client for the engine's Unix control socket
  System.swift        system-proxy, launchd, and pf handling
  Installer.swift     writes/repairs the launchd jobs
macdpi/             the engine (Python 3, standard library only)
  tls.py              ClientHello parsing + TLS record re-framing
  desync.py           the evasion strategies
  netio.py            non-blocking sockets with MSG_OOB, TTL + source-port control
  tlsclient.py        MemoryBIO TLS client (so DoH gets evasion too)
  dns.py              DNS-over-HTTPS resolver: providers, fallback, cache
  proxy.py            HTTP CONNECT + plaintext HTTP + SOCKS5 + transparent mode,
                      verified strategy selection
  pfgen.py            generates the pf ruleset for "cover all apps"
  control.py          Unix-socket control channel for the menu bar
build.sh            builds the signed, universal MacDPI.app
dpictl              start/stop, system proxy, autostart (CLI)
```

The menu bar talks to the engine over a Unix socket at `~/.macdpi/control.sock`
(mode `0600`) rather than a TCP port — a web page can reach `127.0.0.1` through
the proxy it's already using, but it can't open a Unix socket.

---

## Requirements

- **macOS 12 or later**, Apple Silicon or Intel.
- **Nothing to install.** The app carries its own Python runtime inside the
  bundle (one per architecture), so a brand-new Mac needs no Python, no
  Command Line Tools, no `pip` — you download the app and run it.
- Building the app from source needs the **Command Line Tools**
  (`xcode-select --install`); `build.sh` downloads the bundled runtimes for you.

---

## Installing on another Mac

`./build.sh` also produces `build/MacDPI-<version>.zip`. The app is universal and
carries the engine inside it, so there's nothing else to ship.

> [!WARNING]
> The app is **ad-hoc signed but not notarised** (that needs a paid Apple
> Developer ID). On a Mac that *downloaded* it, the first launch must be
> **right-click → Open → Open**. After that it opens normally. Or:
> ```bash
> xattr -dr com.apple.quarantine /Applications/MacDPI.app
> ```

**Updating:** open the new version's disk image and let MacDPI move itself to
Applications — it replaces the old copy, keeps your settings and restarts on the
new version. An older copy opened by mistake hands over to the newer installed
one instead of downgrading it.

`build.sh` automatically uses a Developer ID if the build machine has one.

---

## Uninstall

From the menu bar: **Remove MacDPI…**, then drag the app to the Trash. Or:

```bash
./dpictl off
./dpictl uninstall
rm -rf ~/.macdpi
```

Either way your network settings are returned to normal.

---

## What it can't do

- **IP-level blocking** — if the route to a server is dropped, no first-packet
  trick helps. Use a VPN or Tor.
- **UDP** — game traffic and voice are out of scope and need a VPN, except
  Roblox games (through WARP, above). QUIC is pushed back to TCP in Cover All
  Apps mode.
- **A trusted interception device you're required to use** — if your Mac has a
  corporate root certificate installed, the network can decrypt regardless.
- **Apps that ignore both the system proxy and are excluded** — nothing to do.

---

## Acknowledgements

Inspired by [GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI),
[zapret](https://github.com/bol-van/zapret),
[ByeDPI](https://github.com/hufrea/byedpi) and
[SpoofDPI](https://github.com/xvzc/SpoofDPI) — the same category of tool, built
natively for macOS.

## Legal

MacDPI is a censorship-circumvention tool. Using it on a network you don't
control (an employer's, a school's) may breach that network's acceptable-use
policy even where it's entirely legal. That's your call to make.

## License

MIT — see [LICENSE](LICENSE).
