"""Optional PyShark compatibility adapter.

Preserves compatibility with the repository's original `pyshark` dependency while
conforming to the normalized streaming PacketBackend interface.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Iterator

from src.models import PacketRecord, parse_tcp_flags_str
from src.parsing.base import BackendReadStats


class PySharkBackend:
    """Adapter around `pyshark.FileCapture`."""

    name = "pyshark"
    is_limited = False

    def is_available(self) -> bool:
        if shutil.which("tshark") is None:
            return False
        try:
            import pyshark  # noqa: F401
            return True
        except ImportError:
            return False

    def iter_packets(
        self,
        pcap_path: Path,
        display_filter: str | None = None,
        max_packets: int = 0,
        stats: BackendReadStats | None = None,
    ) -> Iterator[PacketRecord]:
        try:
            import pyshark
        except ImportError as exc:
            raise RuntimeError("PyShark is not installed. Install with: pip install pyshark") from exc

        kwargs: dict[str, object] = {"keep_packets": False}
        if display_filter and display_filter.strip():
            kwargs["display_filter"] = display_filter.strip()

        cap = pyshark.FileCapture(str(pcap_path), **kwargs)
        yielded = 0
        try:
            for pkt in cap:
                if stats is not None:
                    stats.total_frames_seen += 1
                try:
                    frame_num = int(pkt.number)
                    timestamp = float(pkt.sniff_timestamp)
                    wire_len = int(pkt.length)
                    cap_len = int(getattr(pkt.frame_info, "cap_len", wire_len))
                except Exception:
                    if stats is not None:
                        stats.malformed_count += 1
                    continue

                src_ip = ""
                dst_ip = ""
                if hasattr(pkt, "ip"):
                    src_ip = str(getattr(pkt.ip, "src", ""))
                    dst_ip = str(getattr(pkt.ip, "dst", ""))
                elif hasattr(pkt, "ipv6"):
                    src_ip = str(getattr(pkt.ipv6, "src", ""))
                    dst_ip = str(getattr(pkt.ipv6, "dst", ""))
                if not src_ip or not dst_ip:
                    if stats is not None:
                        stats.non_ip_count += 1
                    continue

                src_port = dst_port = None
                l4_proto = ""
                tcp_flags = 0
                if hasattr(pkt, "tcp"):
                    l4_proto = "TCP"
                    src_port = int(pkt.tcp.srcport)
                    dst_port = int(pkt.tcp.dstport)
                    tcp_flags = parse_tcp_flags_str(getattr(pkt.tcp, "flags", ""))
                elif hasattr(pkt, "udp"):
                    l4_proto = "UDP"
                    src_port = int(pkt.udp.srcport)
                    dst_port = int(pkt.udp.dstport)
                elif hasattr(pkt, "icmp"):
                    l4_proto = "ICMP"
                elif hasattr(pkt, "icmpv6"):
                    l4_proto = "ICMPv6"

                dns_query = dns_qtype = None
                dns_is_response = None
                dns_rcode = dns_ttl = dns_txid = None
                answers: list[str] = []
                app_proto = None

                if hasattr(pkt, "dns"):
                    app_proto = "DNS"
                    qname = getattr(pkt.dns, "qry_name", None)
                    dns_query = str(qname).rstrip(".").lower() if qname else None
                    dns_qtype = str(getattr(pkt.dns, "qry_type", "")) or None
                    resp_val = str(getattr(pkt.dns, "flags_response", "")).lower()
                    dns_is_response = resp_val in ("1", "true") if resp_val else None
                    if dns_is_response and hasattr(pkt.dns, "flags_rcode"):
                        try:
                            dns_rcode = int(pkt.dns.flags_rcode)
                        except ValueError:
                            dns_rcode = None
                    if hasattr(pkt.dns, "resp_ttl"):
                        try:
                            dns_ttl = int(pkt.dns.resp_ttl)
                        except ValueError:
                            dns_ttl = None
                    for attr in ("a", "aaaa"):
                        val = getattr(pkt.dns, attr, None)
                        if val:
                            answers.append(str(val))
                    if hasattr(pkt.dns, "id"):
                        try:
                            dns_txid = int(str(pkt.dns.id), 0)
                        except ValueError:
                            dns_txid = None

                proto = app_proto or l4_proto or str(getattr(pkt, "highest_layer", "OTHER")).upper()
                truncated = wire_len > cap_len > 0
                if truncated and stats is not None:
                    stats.truncated_packets += 1

                yield PacketRecord(
                    packet_number=frame_num,
                    timestamp=timestamp,
                    length=cap_len,
                    wire_length=wire_len,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    protocol=proto,
                    l4_protocol=l4_proto or proto,
                    tcp_flags=tcp_flags,
                    app_protocol=app_proto,
                    dns_query=dns_query,
                    dns_qtype=dns_qtype,
                    dns_is_response=dns_is_response,
                    dns_rcode=dns_rcode,
                    dns_ttl=dns_ttl,
                    dns_answers=tuple(answers),
                    dns_txid=dns_txid,
                    info=proto,
                    truncated=truncated,
                )
                yielded += 1
                if max_packets > 0 and yielded >= max_packets:
                    break
        finally:
            try:
                cap.close()
            except Exception:
                pass
