"""Endpoint inventory builder joining observed packet stats with manual labels."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from src.models import EndpointSummary, PacketRecord


_PRIVATE_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),  # RFC 6598 CGNAT
    ipaddress.ip_network("fc00::/7"),       # RFC 4193 IPv6 ULA
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
)


def is_private_ip(ip_str: str) -> bool:
    """Return True for RFC 1918/4193/loopback/link-local/CGNAT addresses.

    Checks explicit networks rather than `addr.is_private` so Python-version
    changes and RFC 5737 TEST-NET documentation blocks behave consistently.
    """
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in _PRIVATE_NETS if addr.version == net.version)
    except ValueError:
        return False


@dataclass
class _EndpointAcc:
    ip: str
    packets_sent: int = 0
    packets_received: int = 0
    bytes_sent: int = 0
    bytes_received: int = 0
    peers: set[str] = field(default_factory=set)
    dst_ports_contacted: set[int] = field(default_factory=set)
    dst_ports_served: set[int] = field(default_factory=set)
    protocols: set[str] = field(default_factory=set)
    dns_queries: int = 0
    dns_nxdomain: int = 0
    first_seen: float | None = None
    last_seen: float | None = None


class EndpointInventoryBuilder:
    """Aggregates per-IP communication observations."""

    def __init__(self, manual_labels: dict[str, dict[str, str]] | None = None) -> None:
        self._manual_labels = dict(manual_labels or {})
        self._acc: dict[str, _EndpointAcc] = {}

    def _get(self, ip: str) -> _EndpointAcc:
        acc = self._acc.get(ip)
        if acc is None:
            acc = _EndpointAcc(ip=ip)
            self._acc[ip] = acc
        return acc

    def process_packet(self, pkt: PacketRecord) -> None:
        src = self._get(pkt.src_ip)
        dst = self._get(pkt.dst_ip)

        src.packets_sent += 1
        src.bytes_sent += pkt.wire_length
        src.peers.add(pkt.dst_ip)
        src.protocols.add(pkt.protocol)
        if pkt.dst_port is not None:
            src.dst_ports_contacted.add(pkt.dst_port)

        dst.packets_received += 1
        dst.bytes_received += pkt.wire_length
        dst.peers.add(pkt.src_ip)
        dst.protocols.add(pkt.protocol)
        if pkt.dst_port is not None:
            dst.dst_ports_served.add(pkt.dst_port)

        if pkt.app_protocol == "DNS" or pkt.dns_query is not None:
            if pkt.dns_is_response:
                if pkt.dns_rcode == 3:
                    dst.dns_nxdomain += 1
            else:
                src.dns_queries += 1

        for acc in (src, dst):
            if acc.first_seen is None or pkt.timestamp < acc.first_seen:
                acc.first_seen = pkt.timestamp
            if acc.last_seen is None or pkt.timestamp > acc.last_seen:
                acc.last_seen = pkt.timestamp

    def finalize(self) -> list[EndpointSummary]:
        summaries: list[EndpointSummary] = []
        for ip, acc in self._acc.items():
            label_row = self._manual_labels.get(ip) or {}
            summaries.append(
                EndpointSummary(
                    ip=ip,
                    packets_sent=acc.packets_sent,
                    packets_received=acc.packets_received,
                    bytes_sent=acc.bytes_sent,
                    bytes_received=acc.bytes_received,
                    unique_peers=len(acc.peers),
                    dst_ports_contacted=sorted(acc.dst_ports_contacted)[:200],
                    dst_ports_served=sorted(acc.dst_ports_served)[:200],
                    protocols=sorted(acc.protocols),
                    dns_queries=acc.dns_queries,
                    dns_nxdomain=acc.dns_nxdomain,
                    first_seen=acc.first_seen,
                    last_seen=acc.last_seen,
                    is_private=is_private_ip(ip),
                    manual_label=label_row.get("label") or None,
                    manual_category=label_row.get("category") or None,
                    manual_notes=label_row.get("notes") or None,
                )
            )
        summaries.sort(key=lambda e: (-e.total_bytes, e.ip))
        return summaries
