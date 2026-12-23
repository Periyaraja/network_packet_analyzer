"""Synthetic libpcap (.pcap) fixture generator using only the Python stdlib.

Strictly for reproducible unit/integration testing without committing binary blobs
or requiring external tools like Scapy.
"""

from __future__ import annotations

import ipaddress
import socket
import struct
from pathlib import Path

from src.models import TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN

_PCAP_GLOBAL_HDR = struct.Struct("<IHHiIII")
_PCAP_PKT_HDR = struct.Struct("<IIII")


def write_pcap(
    path: Path,
    frames: list[tuple[float, bytes, int | None]],
    link_type: int = 1,
    snaplen: int = 65535,
) -> Path:
    """Write a little-endian microsecond libpcap file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(_PCAP_GLOBAL_HDR.pack(0xA1B2C3D4, 2, 4, 0, 0, snaplen, link_type))
        for ts, frame, orig_len in frames:
            sec = int(ts)
            usec = int(round((ts - sec) * 1_000_000))
            if usec >= 1_000_000:
                sec += 1
                usec -= 1_000_000
            wire = orig_len if orig_len is not None else len(frame)
            fh.write(_PCAP_PKT_HDR.pack(sec, usec, len(frame), wire))
            fh.write(frame)
    return path


def _eth_header(ethertype: int) -> bytes:
    return b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb" + struct.pack("!H", ethertype)


def build_ipv4_tcp(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    flags: int,
    payload: bytes = b"",
    seq: int = 1,
    ack: int = 0,
) -> bytes:
    tcp_hdr = struct.pack("!HHIIBBHHH", src_port, dst_port, seq, ack, 0x50, flags, 64240, 0, 0)
    total_len = 20 + len(tcp_hdr) + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        0,
        0,
        64,
        6,
        0,
        ipaddress.IPv4Address(src_ip).packed,
        ipaddress.IPv4Address(dst_ip).packed,
    )
    return _eth_header(0x0800) + ip_hdr + tcp_hdr + payload


def build_ipv4_udp(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes = b"",
) -> bytes:
    udp_len = 8 + len(payload)
    udp_hdr = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    total_len = 20 + udp_len
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        0,
        0,
        64,
        17,
        0,
        ipaddress.IPv4Address(src_ip).packed,
        ipaddress.IPv4Address(dst_ip).packed,
    )
    return _eth_header(0x0800) + ip_hdr + udp_hdr + payload


def _encode_dns_name(domain: str) -> bytes:
    out = bytearray()
    for label in domain.strip(".").split("."):
        encoded = label.encode("ascii")
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)
    return bytes(out)


def build_dns_query(
    src_ip: str,
    dst_ip: str,
    domain: str,
    txid: int = 0x1234,
    qtype: int = 1,
    src_port: int = 50053,
) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    question = _encode_dns_name(domain) + struct.pack("!HH", qtype, 1)
    return build_ipv4_udp(src_ip, dst_ip, src_port, 53, header + question)


def build_dns_response(
    src_ip: str,
    dst_ip: str,
    domain: str,
    txid: int = 0x1234,
    rcode: int = 0,
    answer_ip: str | None = "93.184.216.34",
    ttl: int = 300,
    qtype: int = 1,
    dst_port: int = 50053,
) -> bytes:
    ancount = 1 if (rcode == 0 and answer_ip) else 0
    flags = 0x8180 | (rcode & 0x0F)
    header = struct.pack("!HHHHHH", txid, flags, 1, ancount, 0, 0)
    question = _encode_dns_name(domain) + struct.pack("!HH", qtype, 1)
    answer = b""
    if ancount:
        assert answer_ip is not None
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + socket.inet_pton(socket.AF_INET, answer_ip)
    return build_ipv4_udp(src_ip, dst_ip, 53, dst_port, header + question + answer)


def make_tcp_handshake_frames(
    base_ts: float,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload_bytes: int = 64,
    close_fin: bool = True,
    duration: float = 0.5,
) -> list[tuple[float, bytes, int | None]]:
    frames: list[tuple[float, bytes, int | None]] = [
        (base_ts, build_ipv4_tcp(src_ip, dst_ip, src_port, dst_port, TCP_SYN), None),
        (base_ts + 0.02, build_ipv4_tcp(dst_ip, src_ip, dst_port, src_port, TCP_SYN | TCP_ACK), None),
        (base_ts + 0.04, build_ipv4_tcp(src_ip, dst_ip, src_port, dst_port, TCP_ACK), None),
    ]
    if payload_bytes > 0:
        frames.append(
            (base_ts + 0.1, build_ipv4_tcp(src_ip, dst_ip, src_port, dst_port, TCP_PSH | TCP_ACK, b"A" * payload_bytes), None)
        )
        frames.append(
            (base_ts + 0.12, build_ipv4_tcp(dst_ip, src_ip, dst_port, src_port, TCP_ACK), None)
        )
    if close_fin:
        end = base_ts + max(0.2, duration)
        frames.append((end, build_ipv4_tcp(src_ip, dst_ip, src_port, dst_port, TCP_FIN | TCP_ACK), None))
        frames.append((end + 0.01, build_ipv4_tcp(dst_ip, src_ip, dst_port, src_port, TCP_FIN | TCP_ACK), None))
        frames.append((end + 0.02, build_ipv4_tcp(src_ip, dst_ip, src_port, dst_port, TCP_ACK), None))
    return frames


def generate_baseline_pcap(path: Path, base_ts: float = 1_700_000_000.0) -> Path:
    """Create a calm baseline capture spanning ~100 seconds."""
    frames: list[tuple[float, bytes, int | None]] = []
    # Normal HTTPS sessions to 1.1.1.1 and 8.8.4.4
    for i in range(4):
        t = base_ts + i * 25.0
        frames.extend(make_tcp_handshake_frames(t, "192.168.1.10", "93.184.216.34", 41000 + i, 443, payload_bytes=120, duration=1.0))
        frames.append((t + 0.5, build_ipv4_tcp("93.184.216.34", "192.168.1.10", 443, 41000 + i, TCP_PSH | TCP_ACK, b"R" * 400), None))
    # Clean DNS queries (2 quiet baseline lookups so incident exhibits DNS share shift)
    for idx, dom in enumerate(("example.com", "github.com")):
        t = base_ts + idx * 40.0 + 2.0
        tx = 0x100 + idx
        frames.append((t, build_dns_query("192.168.1.10", "192.168.1.1", dom, txid=tx, src_port=51000 + idx), None))
        frames.append((t + 0.03, build_dns_response("192.168.1.1", "192.168.1.10", dom, txid=tx, rcode=0, answer_ip="93.184.216.34", dst_port=51000 + idx), None))
    return write_pcap(path, sorted(frames, key=lambda x: x[0]))


def generate_incident_pcap(path: Path, base_ts: float = 1_700_003_600.0) -> Path:
    """Create a synthetic investigation capture exhibiting differences across all 10 dimensions."""
    frames: list[tuple[float, bytes, int | None]] = []
    # Keep baseline DNS so shared protocol exists, plus new NXDOMAIN & high-entropy domains
    for idx, dom in enumerate(("example.com", "github.com")):
        t = base_ts + idx * 10.0
        frames.append((t, build_dns_query("192.168.1.10", "192.168.1.1", dom, txid=0x200 + idx, src_port=52000 + idx), None))
        frames.append((t + 0.02, build_dns_response("192.168.1.1", "192.168.1.10", dom, txid=0x200 + idx, rcode=0, answer_ip="93.184.216.34", dst_port=52000 + idx), None))

    # High-entropy & NXDOMAIN burst (new DNS domains + response behaviour change + query freq)
    for idx in range(24):
        t = base_ts + 5.0 + idx * 1.2
        dom = f"x9k2m7q4p8r1z6v3b5n0w{idx:02d}.test-invalid.example"
        tx = 0x300 + idx
        frames.append((t, build_dns_query("192.168.1.10", "192.168.1.1", dom, txid=tx, src_port=53000 + idx), None))
        frames.append((t + 0.02, build_dns_response("192.168.1.1", "192.168.1.10", dom, txid=tx, rcode=3, answer_ip=None, dst_port=53000 + idx), None))

    # SYN scan against 10.0.0.50 across 12 ports (unanswered)
    for i, port in enumerate(range(20, 32)):
        frames.append((base_ts + 12.0 + i * 0.2, build_ipv4_tcp("192.168.1.10", "10.0.0.50", 45000 + i, port, TCP_SYN), None))

    # Horizontal sweep on port 22 across 8 hosts
    for i in range(8):
        frames.append((base_ts + 20.0 + i * 0.2, build_ipv4_tcp("192.168.1.10", f"10.0.0.{60 + i}", 46000 + i, 22, TCP_SYN), None))

    # Beacon-like periodic outbound sessions to new external IP on non-standard port 4444 (every 10s)
    for i in range(8):
        t = base_ts + 5.0 + i * 10.0
        frames.extend(make_tcp_handshake_frames(t, "192.168.1.10", "203.0.113.77", 47000 + i, 4444, payload_bytes=800, duration=0.4))

    # Large outbound asymmetric transfer (volume change + outbound pattern shift)
    frames.extend(make_tcp_handshake_frames(base_ts + 15.0, "192.168.1.10", "198.51.100.25", 48001, 8443, payload_bytes=0, close_fin=False))
    for chunk in range(90):
        t = base_ts + 16.0 + chunk * 0.7
        frames.append((t, build_ipv4_tcp("192.168.1.10", "198.51.100.25", 48001, 8443, TCP_PSH | TCP_ACK, b"D" * 1200), None))
    frames.append((base_ts + 95.0, build_ipv4_tcp("192.168.1.10", "198.51.100.25", 48001, 8443, TCP_FIN | TCP_ACK), None))
    frames.append((base_ts + 95.1, build_ipv4_tcp("198.51.100.25", "192.168.1.10", 8443, 48001, TCP_RST | TCP_ACK), None))

    return write_pcap(path, sorted(frames, key=lambda x: x[0]))
