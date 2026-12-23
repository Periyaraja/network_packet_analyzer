"""Explicitly-labeled minimal fallback PCAP reader using only the Python stdlib.

IMPORTANT:
- This module is NOT a replacement for Wireshark/TShark protocol dissectors.
- It only reads basic libpcap (.pcap) and pcapng Enhanced Packet Blocks for
  Ethernet II (+802.1Q), Linux SLL/SLL2, Raw IP, and Loopback frames carrying
  IPv4/IPv6 + TCP/UDP/ICMP/ICMPv6 + basic DNS headers/questions/A/AAAA answers.
- Whenever used, `is_limited = True` is propagated into `CaptureMetadata` and
  warnings so investigators always know full L7 dissection was unavailable.
"""

from __future__ import annotations

import ipaddress
import socket
import struct
from pathlib import Path
from typing import Iterator

from src.models import PacketRecord, format_tcp_flags
from src.parsing.base import BackendReadStats

_PCAP_MAGIC_LE_US = 0xA1B2C3D4
_PCAP_MAGIC_BE_US = 0xD4C3B2A1
_PCAP_MAGIC_LE_NS = 0xA1B23C4D
_PCAP_MAGIC_BE_NS = 0x4D3CB2A1
_PCAPNG_SHB_MAGIC = 0x0A0D0D0A

_DLT_NULL = 0
_DLT_EN10MB = 1
_DLT_RAW = 101
_DLT_LINUX_SLL = 113
_DLT_LINUX_SLL2 = 276

_DNS_QTYPES: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS",
    255: "ANY",
}


def _decode_dns_name(buf: bytes, offset: int) -> tuple[str, int]:
    """Decode an RFC 1035 DNS name with compression-pointer cycle protection."""
    labels: list[str] = []
    pos = offset
    jumped = False
    end_pos = offset
    seen: set[int] = set()
    limit = len(buf)

    while pos < limit:
        if pos in seen:
            return "", limit
        seen.add(pos)
        length = buf[pos]
        if length == 0:
            if not jumped:
                end_pos = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= limit:
                return "", limit
            pointer = ((length & 0x3F) << 8) | buf[pos + 1]
            if not jumped:
                end_pos = pos + 2
            pos = pointer
            jumped = True
            continue
        if length & 0xC0:
            return "", limit
        pos += 1
        if pos + length > limit:
            return "", limit
        labels.append(buf[pos : pos + length].decode("ascii", errors="replace"))
        pos += length
        if not jumped:
            end_pos = pos

    return ".".join(labels).lower(), end_pos


def _parse_dns(payload: bytes) -> dict[str, object] | None:
    if len(payload) < 12:
        return None
    txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", payload[:12])
    is_response = bool(flags & 0x8000)
    rcode = flags & 0x000F if is_response else None

    pos = 12
    qname = None
    qtype = None
    if qdcount >= 1:
        name, next_pos = _decode_dns_name(payload, pos)
        if next_pos + 4 <= len(payload):
            qtype_num, _qclass = struct.unpack("!HH", payload[next_pos : next_pos + 4])
            qname = name.rstrip(".") or None
            qtype = _DNS_QTYPES.get(qtype_num, str(qtype_num))
            pos = next_pos + 4

    answers: list[str] = []
    min_ttl: int | None = None
    if is_response and ancount > 0:
        for _ in range(min(ancount, 32)):
            if pos >= len(payload):
                break
            _aname, pos = _decode_dns_name(payload, pos)
            if pos + 10 > len(payload):
                break
            rtype, _rclass, ttl, rdlen = struct.unpack("!HHIH", payload[pos : pos + 10])
            pos += 10
            if pos + rdlen > len(payload):
                break
            rdata = payload[pos : pos + rdlen]
            pos += rdlen
            if min_ttl is None or ttl < min_ttl:
                min_ttl = ttl
            if rtype == 1 and rdlen == 4:
                answers.append(socket.inet_ntop(socket.AF_INET, rdata))
            elif rtype == 28 and rdlen == 16:
                answers.append(socket.inet_ntop(socket.AF_INET6, rdata))
            elif rtype == 5:
                cname, _ = _decode_dns_name(payload, pos - rdlen)
                if cname:
                    answers.append(cname)

    if qname is None and not answers:
        return None
    return {
        "txid": txid,
        "is_response": is_response,
        "rcode": rcode,
        "qname": qname,
        "qtype": qtype,
        "ttl": min_ttl,
        "answers": tuple(answers),
    }


def _extract_ip_slice(frame: bytes, link_type: int) -> tuple[int, bytes] | None:
    """Return (ip_version, ip_packet_bytes) for supported link types."""
    if link_type == _DLT_EN10MB:
        if len(frame) < 14:
            return None
        ethertype = struct.unpack("!H", frame[12:14])[0]
        offset = 14
        # Unwrap up to two 802.1Q / 802.1ad VLAN tags
        for _ in range(2):
            if ethertype in (0x8100, 0x88A8) and offset + 4 <= len(frame):
                ethertype = struct.unpack("!H", frame[offset + 2 : offset + 4])[0]
                offset += 4
            else:
                break
        if ethertype == 0x0800:
            return 4, frame[offset:]
        if ethertype == 0x86DD:
            return 6, frame[offset:]
        return None
    if link_type == _DLT_RAW:
        if not frame:
            return None
        ver = (frame[0] >> 4) & 0x0F
        if ver in (4, 6):
            return ver, frame
        return None
    if link_type == _DLT_LINUX_SLL:
        if len(frame) < 16:
            return None
        proto = struct.unpack("!H", frame[14:16])[0]
        if proto == 0x0800:
            return 4, frame[16:]
        if proto == 0x86DD:
            return 6, frame[16:]
        return None
    if link_type == _DLT_LINUX_SLL2:
        if len(frame) < 20:
            return None
        proto = struct.unpack("!H", frame[0:2])[0]
        if proto == 0x0800:
            return 4, frame[20:]
        if proto == 0x86DD:
            return 6, frame[20:]
        return None
    if link_type == _DLT_NULL:
        if len(frame) < 4:
            return None
        family = struct.unpack("<I", frame[:4])[0]
        if family in (2, 0x02000000):
            return 4, frame[4:]
        if family in (24, 28, 30, 10):
            return 6, frame[4:]
        return None
    return None


def _matches_simple_filter(pkt: PacketRecord, expr: str | None) -> bool:
    """Minimal display-filter subset supported by the fallback reader."""
    if not expr or not expr.strip():
        return True
    e = expr.strip().lower()
    if e in ("dns", "udp.port == 53", "tcp.port == 53"):
        return pkt.app_protocol == "DNS" or pkt.src_port == 53 or pkt.dst_port == 53
    if e == "tcp":
        return pkt.l4_protocol == "TCP"
    if e == "udp":
        return pkt.l4_protocol == "UDP"
    if e == "icmp":
        return pkt.l4_protocol in ("ICMP", "ICMPv6")
    if e.startswith("ip.addr==") or e.startswith("ip.addr =="):
        target = e.split("==", 1)[1].strip()
        return pkt.src_ip == target or pkt.dst_ip == target
    if e.startswith("ip.src==") or e.startswith("ip.src =="):
        return pkt.src_ip == e.split("==", 1)[1].strip()
    if e.startswith("ip.dst==") or e.startswith("ip.dst =="):
        return pkt.dst_ip == e.split("==", 1)[1].strip()
    if e.startswith("tcp.port==") or e.startswith("tcp.port =="):
        try:
            port = int(e.split("==", 1)[1].strip())
        except ValueError:
            return True
        return pkt.l4_protocol == "TCP" and (pkt.src_port == port or pkt.dst_port == port)
    if e.startswith("udp.port==") or e.startswith("udp.port =="):
        try:
            port = int(e.split("==", 1)[1].strip())
        except ValueError:
            return True
        return pkt.l4_protocol == "UDP" and (pkt.src_port == port or pkt.dst_port == port)
    # Unknown filter syntax: don't silently drop evidence; caller receives a warning.
    return True


def _decode_frame(
    frame: bytes,
    frame_num: int,
    timestamp: float,
    wire_len: int,
    link_type: int,
    stats: BackendReadStats | None,
) -> PacketRecord | None:
    if stats is not None:
        stats.total_frames_seen += 1
    cap_len = len(frame)
    truncated = wire_len > cap_len > 0
    if truncated and stats is not None:
        stats.truncated_packets += 1

    extracted = _extract_ip_slice(frame, link_type)
    if extracted is None:
        if stats is not None:
            stats.non_ip_count += 1
        return None
    ip_ver, ip_bytes = extracted

    l4_num = 0
    l4_payload = b""
    src_ip = ""
    dst_ip = ""

    if ip_ver == 4:
        if len(ip_bytes) < 20:
            if stats is not None:
                stats.malformed_count += 1
            return None
        ihl = (ip_bytes[0] & 0x0F) * 4
        if ihl < 20 or len(ip_bytes) < ihl:
            if stats is not None:
                stats.malformed_count += 1
            return None
        l4_num = ip_bytes[9]
        total_len = struct.unpack("!H", ip_bytes[2:4])[0]
        src_ip = str(ipaddress.IPv4Address(ip_bytes[12:16]))
        dst_ip = str(ipaddress.IPv4Address(ip_bytes[16:20]))
        end = min(len(ip_bytes), total_len) if total_len >= ihl else len(ip_bytes)
        l4_payload = ip_bytes[ihl:end]
    else:
        if len(ip_bytes) < 40:
            if stats is not None:
                stats.malformed_count += 1
            return None
        l4_num = ip_bytes[6]
        payload_len = struct.unpack("!H", ip_bytes[4:6])[0]
        src_ip = str(ipaddress.IPv6Address(ip_bytes[8:24]))
        dst_ip = str(ipaddress.IPv6Address(ip_bytes[24:40]))
        end = min(len(ip_bytes), 40 + payload_len) if payload_len > 0 else len(ip_bytes)
        l4_payload = ip_bytes[40:end]

    l4_proto = "OTHER"
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags = 0
    app_proto: str | None = None
    dns_info: dict[str, object] | None = None

    if l4_num == 6:  # TCP
        l4_proto = "TCP"
        if len(l4_payload) < 20:
            if stats is not None:
                stats.malformed_count += 1
            return None
        src_port, dst_port = struct.unpack("!HH", l4_payload[:4])
        data_offset = ((l4_payload[12] >> 4) & 0x0F) * 4
        tcp_flags = l4_payload[13]
        if data_offset >= 20 and len(l4_payload) >= data_offset + 2:
            if src_port == 53 or dst_port == 53:
                app_payload = l4_payload[data_offset:]
                if len(app_payload) >= 14:
                    dns_len = struct.unpack("!H", app_payload[:2])[0]
                    if 12 <= dns_len <= len(app_payload) - 2:
                        dns_info = _parse_dns(app_payload[2 : 2 + dns_len])
                        if dns_info is not None:
                            app_proto = "DNS"
    elif l4_num == 17:  # UDP
        l4_proto = "UDP"
        if len(l4_payload) < 8:
            if stats is not None:
                stats.malformed_count += 1
            return None
        src_port, dst_port, _udp_len, _udp_sum = struct.unpack("!HHHH", l4_payload[:8])
        if src_port == 53 or dst_port == 53 or src_port == 5353 or dst_port == 5353:
            dns_info = _parse_dns(l4_payload[8:])
            if dns_info is not None:
                app_proto = "DNS"
    elif l4_num == 1:
        l4_proto = "ICMP"
    elif l4_num == 58:
        l4_proto = "ICMPv6"

    protocol = app_proto or l4_proto
    if dns_info is not None:
        kind = "resp" if dns_info["is_response"] else "query"
        info = f"DNS {kind} {dns_info['qtype'] or ''} {dns_info['qname'] or ''}".strip()
        return PacketRecord(
            packet_number=frame_num,
            timestamp=timestamp,
            length=cap_len,
            wire_length=wire_len,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            l4_protocol=l4_proto,
            tcp_flags=tcp_flags,
            app_protocol="DNS",
            dns_query=dns_info["qname"],  # type: ignore[arg-type]
            dns_qtype=dns_info["qtype"],  # type: ignore[arg-type]
            dns_is_response=dns_info["is_response"],  # type: ignore[arg-type]
            dns_rcode=dns_info["rcode"],  # type: ignore[arg-type]
            dns_ttl=dns_info["ttl"],  # type: ignore[arg-type]
            dns_answers=dns_info["answers"],  # type: ignore[arg-type]
            dns_txid=dns_info["txid"],  # type: ignore[arg-type]
            info=info,
            truncated=truncated,
        )

    info = f"TCP [{format_tcp_flags(tcp_flags)}]" if l4_proto == "TCP" and tcp_flags else l4_proto
    return PacketRecord(
        packet_number=frame_num,
        timestamp=timestamp,
        length=cap_len,
        wire_length=wire_len,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        l4_protocol=l4_proto,
        tcp_flags=tcp_flags,
        app_protocol=app_proto,
        info=info,
        truncated=truncated,
    )


class StdlibPcapBackend:
    """Minimal fallback reader for `.pcap` and basic `.pcapng` when TShark is absent."""

    name = "stdlib-pcap-minimal"
    is_limited = True

    def is_available(self) -> bool:
        return True

    def iter_packets(
        self,
        pcap_path: Path,
        display_filter: str | None = None,
        max_packets: int = 0,
        stats: BackendReadStats | None = None,
    ) -> Iterator[PacketRecord]:
        if stats is not None:
            stats.warnings.append(
                "Using limited stdlib fallback PCAP reader (Eth/IPv4/IPv6/TCP/UDP/ICMP/DNS only). "
                "Install TShark (wireshark-cli / Wireshark) for full L2-L7 dissection."
            )
            if display_filter and display_filter.strip():
                simple_prefixes = ("dns", "tcp", "udp", "icmp", "ip.addr", "ip.src", "ip.dst", "tcp.port", "udp.port")
                if not display_filter.strip().lower().startswith(simple_prefixes):
                    stats.warnings.append(
                        f"Display filter '{display_filter}' is not fully supported by stdlib fallback; "
                        "install TShark for complete Wireshark filter syntax."
                    )

        with open(pcap_path, "rb") as fh:
            head = fh.read(4)
            if len(head) < 4:
                raise ValueError(f"Capture file is empty or truncated: {pcap_path}")

            magic_le = struct.unpack("<I", head)[0]
            if magic_le == _PCAPNG_SHB_MAGIC:
                fh.seek(0)
                yield from self._iter_pcapng(fh, display_filter, max_packets, stats)
                return

            if magic_le == _PCAP_MAGIC_LE_US:
                endian, ts_div = "<", 1_000_000.0
            elif magic_le == _PCAP_MAGIC_BE_US:
                endian, ts_div = ">", 1_000_000.0
            elif magic_le == _PCAP_MAGIC_LE_NS:
                endian, ts_div = "<", 1_000_000_000.0
            elif magic_le == _PCAP_MAGIC_BE_NS:
                endian, ts_div = ">", 1_000_000_000.0
            else:
                raise ValueError(
                    f"Unsupported or invalid capture file magic 0x{magic_le:08x} in {pcap_path.name}"
                )

            rest_hdr = fh.read(20)
            if len(rest_hdr) < 20:
                raise ValueError(f"Truncated PCAP global header in {pcap_path.name}")
            _vmaj, _vmin, _tz, _sigfigs, snaplen, link_type = struct.unpack(endian + "HHIIII", rest_hdr)
            if stats is not None:
                stats.snaplen = snaplen
                stats.link_type = link_type

            pkt_hdr_struct = struct.Struct(endian + "IIII")
            frame_num = 0
            yielded = 0
            while True:
                rec_hdr = fh.read(16)
                if not rec_hdr:
                    break
                if len(rec_hdr) < 16:
                    if stats is not None:
                        stats.malformed_count += 1
                        stats.warnings.append("Truncated PCAP packet header at end of file.")
                    break
                ts_sec, ts_sub, incl_len, orig_len = pkt_hdr_struct.unpack(rec_hdr)
                if incl_len > 16 * 1024 * 1024:
                    if stats is not None:
                        stats.malformed_count += 1
                        stats.warnings.append(
                            f"Implausible packet length ({incl_len} bytes) at frame {frame_num + 1}; stopping read."
                        )
                    break
                frame_data = fh.read(incl_len)
                if len(frame_data) < incl_len:
                    if stats is not None:
                        stats.malformed_count += 1
                        stats.warnings.append(f"Truncated packet body at frame {frame_num + 1}.")
                    break
                frame_num += 1
                ts = ts_sec + (ts_sub / ts_div)
                pkt = _decode_frame(frame_data, frame_num, ts, orig_len, link_type, stats)
                if pkt is not None and _matches_simple_filter(pkt, display_filter):
                    yield pkt
                    yielded += 1
                    if max_packets > 0 and yielded >= max_packets:
                        break

    def _iter_pcapng(
        self,
        fh,
        display_filter: str | None,
        max_packets: int,
        stats: BackendReadStats | None,
    ) -> Iterator[PacketRecord]:
        endian = "<"
        interfaces: list[tuple[int, int, float]] = []  # (link_type, snaplen, ts_res_divisor)
        frame_num = 0
        yielded = 0

        while True:
            blk_hdr = fh.read(8)
            if not blk_hdr:
                break
            if len(blk_hdr) < 8:
                if stats is not None:
                    stats.malformed_count += 1
                    stats.warnings.append("Truncated pcapng block header.")
                break
            blk_type_raw = blk_hdr[:4]
            if blk_type_raw == b"\x0a\x0d\x0d\x0a":
                bom_peek = fh.read(4)
                if len(bom_peek) < 4:
                    break
                if bom_peek == b"\x4d\x3c\x2b\x1a":
                    endian = "<"
                elif bom_peek == b"\x1a\x2b\x3c\x4d":
                    endian = ">"
                blk_len = struct.unpack(endian + "I", blk_hdr[4:8])[0]
                if blk_len < 28 or blk_len > 64 * 1024 * 1024:
                    if stats is not None:
                        stats.malformed_count += 1
                    break
                fh.read(blk_len - 12)
                interfaces.clear()
                continue

            blk_type, blk_len = struct.unpack(endian + "II", blk_hdr)
            if blk_len < 12 or blk_len > 64 * 1024 * 1024:
                if stats is not None:
                    stats.malformed_count += 1
                    stats.warnings.append(f"Invalid pcapng block length ({blk_len}).")
                break
            body = fh.read(blk_len - 12)
            trailer = fh.read(4)
            if len(body) < blk_len - 12 or len(trailer) < 4:
                if stats is not None:
                    stats.malformed_count += 1
                    stats.warnings.append("Truncated pcapng block body.")
                break

            if blk_type == 1 and len(body) >= 8:  # Interface Description Block
                link_type, _reserved, snaplen = struct.unpack(endian + "HHI", body[:8])
                ts_div = 1_000_000.0
                # Parse options for if_tsresol (code 9)
                opt_pos = 8
                while opt_pos + 4 <= len(body):
                    ocode, olen = struct.unpack(endian + "HH", body[opt_pos : opt_pos + 4])
                    opt_pos += 4
                    if ocode == 0:
                        break
                    val = body[opt_pos : opt_pos + olen]
                    opt_pos += (olen + 3) & ~3
                    if ocode == 9 and len(val) == 1:
                        raw_res = val[0]
                        ts_div = float(2 ** (raw_res & 0x7F)) if (raw_res & 0x80) else float(10 ** raw_res)
                interfaces.append((link_type, snaplen, ts_div))
                if stats is not None and stats.link_type is None:
                    stats.link_type = link_type
                    stats.snaplen = snaplen
            elif blk_type == 6 and len(body) >= 20:  # Enhanced Packet Block
                iface_id, ts_hi, ts_lo, cap_len, orig_len = struct.unpack(endian + "IIIII", body[:20])
                if 20 + cap_len > len(body):
                    if stats is not None:
                        stats.malformed_count += 1
                    continue
                link_type, _snaplen, ts_div = (
                    interfaces[iface_id] if iface_id < len(interfaces) else (_DLT_EN10MB, 65535, 1_000_000.0)
                )
                ts = ((ts_hi << 32) | ts_lo) / ts_div
                frame_data = body[20 : 20 + cap_len]
                frame_num += 1
                pkt = _decode_frame(frame_data, frame_num, ts, orig_len, link_type, stats)
                if pkt is not None and _matches_simple_filter(pkt, display_filter):
                    yield pkt
                    yielded += 1
                    if max_packets > 0 and yielded >= max_packets:
                        break
