"""This Mac's Cloudflare WARP device, and the IPv4/UDP packets sent through it.

The device is a free, anonymous WARP registration (no account, email or
password), made on first run by masque.py and kept in ~/.macdpi/warp.json
(mode 0600). Game traffic goes through WARP inside IPv4/UDP packets built
here, so only the traffic MacDPI hands the tunnel goes through it.
"""

import json
import os
import socket
import struct

STATE_FILE = os.path.expanduser("~/.macdpi/warp.json")


def save_state(state):
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(state, fh, indent=1)
    os.replace(tmp, STATE_FILE)


def load_state():
    try:
        with open(STATE_FILE) as fh:
            state = json.load(fh)
        return state if isinstance(state, dict) else None
    except (OSError, ValueError):
        return None


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ipv4_udp(src: str, sport: int, dst: str, dport: int, payload: bytes, ident=0) -> bytes:
    udp_len = 8 + len(payload)
    s, d = socket.inet_aton(src), socket.inet_aton(dst)
    pseudo = s + d + struct.pack("!BBH", 0, 17, udp_len)
    udp = struct.pack("!HHHH", sport, dport, udp_len, 0) + payload
    csum = _checksum(pseudo + udp) or 0xFFFF
    udp = udp[:6] + struct.pack("!H", csum) + udp[8:]
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + udp_len, ident & 0xFFFF, 0x4000,
                      64, 17, 0, s, d)
    hdr = hdr[:10] + struct.pack("!H", _checksum(hdr)) + hdr[12:]
    return hdr + udp


def parse_ipv4_udp(packet: bytes):
    """(src, sport, dst, dport, payload) for an unfragmented IPv4/UDP packet, else None."""
    if len(packet) < 28 or packet[0] >> 4 != 4 or packet[9] != 17:
        return None
    ihl = (packet[0] & 0x0F) * 4
    if ihl < 20 or len(packet) < ihl + 8:
        return None
    if struct.unpack("!H", packet[6:8])[0] & 0x3FFF:
        return None                                   # fragments are not handled
    total = struct.unpack("!H", packet[2:4])[0]
    sport, dport, ulen = struct.unpack("!HHH", packet[ihl:ihl + 6])
    payload = packet[ihl + 8:min(total, ihl + ulen, len(packet))]
    return (socket.inet_ntoa(packet[12:16]), sport,
            socket.inet_ntoa(packet[16:20]), dport, payload)
