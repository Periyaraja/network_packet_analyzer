"""Generate clearly-labeled synthetic baseline & incident PCAPs for local workbench demos.

Never creates fabricated findings — packets are real libpcap frames written to
the local workspace directory and parsed end-to-end by TShark (or fallback).
"""

from __future__ import annotations

import ipaddress
import socket
import struct
from pathlib import Path

from src.models import TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN

_GLOBAL_HDR = struct.Struct("<IHHiIII")
_PKT_HDR = struct.Struct("<IIII")


def _write_pcap(path: Path, frames: list[tuple[float, bytes]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(_GLOBAL_HDR.pack(0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, frame in sorted(frames, key=lambda x: x[0]):
            sec = int(ts)
            usec = int(round((ts - sec) * 1_000_000))
            if usec >= 1_000_000:
                sec += 1
                usec -= 1_000_000
            fh.write(_PKT_HDR.pack(sec, usec, len(frame), len(frame)))
            fh.write(frame)
    return path


def _eth(ethertype: int = 0x0800) -> bytes:
    return b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb" + struct.pack("!H", ethertype)


def _tcp(src: str, dst: str, sp: int, dp: int, flags: int, payload: bytes = b"") -> bytes:
    th = struct.pack("!HHIIBBHHH", sp, dp, 1, 0, 0x50, flags, 64240, 0, 0)
    total = 20 + len(th) + len(payload)
    ih = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, 6, 0, ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed)
    return _eth() + ih + th + payload


def _udp(src: str, dst: str, sp: int, dp: int, payload: bytes) -> bytes:
    ul = 8 + len(payload)
    uh = struct.pack("!HHHH", sp, dp, ul, 0)
    ih = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + ul, 0, 0, 64, 17, 0, ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed)
    return _eth() + ih + uh + payload


def _qname(domain: str) -> bytes:
    out = bytearray()
    for lbl in domain.strip(".").split("."):
        b = lbl.encode("ascii")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def _dns(src: str, dst: str, sp: int, dp: int, domain: str, txid: int, resp: bool = False, rcode: int = 0, ip: str | None = None) -> bytes:
    anc = 1 if (resp and rcode == 0 and ip) else 0
    flags = (0x8180 | (rcode & 0xF)) if resp else 0x0100
    hdr = struct.pack("!HHHHHH", txid, flags, 1, anc, 0, 0)
    q = _qname(domain) + struct.pack("!HH", 1, 1)
    ans = b""
    if anc and ip:
        ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + socket.inet_pton(socket.AF_INET, ip)
    return _udp(src, dst, sp, dp, hdr + q + ans)


def _handshake(t: float, src: str, dst: str, sp: int, dp: int, payload: int = 120, dur: float = 0.8) -> list[tuple[float, bytes]]:
    return [
        (t, _tcp(src, dst, sp, dp, TCP_SYN)),
        (t + 0.02, _tcp(dst, src, dp, sp, TCP_SYN | TCP_ACK)),
        (t + 0.04, _tcp(src, dst, sp, dp, TCP_ACK)),
        (t + 0.08, _tcp(src, dst, sp, dp, TCP_PSH | TCP_ACK, b"A" * payload)),
        (t + 0.12, _tcp(dst, src, dp, sp, TCP_PSH | TCP_ACK, b"R" * min(400, payload * 2))),
        (t + dur, _tcp(src, dst, sp, dp, TCP_FIN | TCP_ACK)),
        (t + dur + 0.01, _tcp(dst, src, dp, sp, TCP_FIN | TCP_ACK)),
        (t + dur + 0.02, _tcp(src, dst, sp, dp, TCP_ACK)),
    ]


def ensure_demo_pcaps(target_dir: Path) -> tuple[Path, Path]:
    """Write synthetic demo baseline + incident PCAPs and return `(baseline, incident)`."""
    base_path = target_dir / "demo_baseline.pcap"
    inc_path = target_dir / "demo_incident.pcap"

    t0 = 1_700_000_000.0
    b_frames: list[tuple[float, bytes]] = []
    for i in range(4):
        b_frames.extend(_handshake(t0 + i * 25.0, "192.168.1.10", "93.184.216.34", 41000 + i, 443, 120, 1.0))
    for i, dom in enumerate(("example.com", "github.com")):
        t = t0 + i * 40.0 + 2.0
        b_frames.append((t, _dns("192.168.1.10", "192.168.1.1", 51000 + i, 53, dom, 0x100 + i)))
        b_frames.append((t + 0.03, _dns("192.168.1.1", "192.168.1.10", 53, 51000 + i, dom, 0x100 + i, True, 0, "93.184.216.34")))
    _write_pcap(base_path, b_frames)

    t1 = 1_700_003_600.0
    i_frames: list[tuple[float, bytes]] = []
    for i, dom in enumerate(("example.com", "github.com")):
        t = t1 + i * 10.0
        i_frames.append((t, _dns("192.168.1.10", "192.168.1.1", 52000 + i, 53, dom, 0x200 + i)))
        i_frames.append((t + 0.02, _dns("192.168.1.1", "192.168.1.10", 53, 52000 + i, dom, 0x200 + i, True, 0, "93.184.216.34")))
    for i in range(24):
        t = t1 + 5.0 + i * 1.2
        dom = f"x9k2m7q4p8r1z6v3b5n0w{i:02d}.test-invalid.example"
        i_frames.append((t, _dns("192.168.1.10", "192.168.1.1", 53000 + i, 53, dom, 0x300 + i)))
        i_frames.append((t + 0.02, _dns("192.168.1.1", "192.168.1.10", 53, 53000 + i, dom, 0x300 + i, True, 3)))
    for i, port in enumerate(range(20, 32)):
        i_frames.append((t1 + 12.0 + i * 0.2, _tcp("192.168.1.10", "10.0.0.50", 45000 + i, port, TCP_SYN)))
    for i in range(8):
        i_frames.append((t1 + 20.0 + i * 0.2, _tcp("192.168.1.10", f"10.0.0.{60 + i}", 46000 + i, 22, TCP_SYN)))
    for i in range(8):
        i_frames.extend(_handshake(t1 + 5.0 + i * 10.0, "192.168.1.10", "203.0.113.77", 47000 + i, 4444, 800, 0.4))
    i_frames.extend(_handshake(t1 + 15.0, "192.168.1.10", "198.51.100.25", 48001, 8443, 0, 0.2)[:3])
    for c in range(90):
        i_frames.append((t1 + 16.0 + c * 0.7, _tcp("192.168.1.10", "198.51.100.25", 48001, 8443, TCP_PSH | TCP_ACK, b"D" * 1200)))
    i_frames.append((t1 + 95.0, _tcp("192.168.1.10", "198.51.100.25", 48001, 8443, TCP_FIN | TCP_ACK)))
    i_frames.append((t1 + 95.1, _tcp("198.51.100.25", "192.168.1.10", 8443, 48001, TCP_RST | TCP_ACK)))
    _write_pcap(inc_path, i_frames)

    return base_path, inc_path
