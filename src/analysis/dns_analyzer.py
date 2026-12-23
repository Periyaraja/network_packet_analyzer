"""DNS investigation aggregator: domains, RCODEs, entropy, TTLs, bursts, latencies."""

from __future__ import annotations

import math
from collections import Counter
from datetime import datetime, timezone

from src.models import DnsDomainStats, DnsSummary, PacketRecord


def label_shannon_entropy(domain: str) -> float:
    """Compute Shannon entropy (bits/char) of the leftmost non-trivial DNS label.

    Useful as a signal for randomly generated or encoded labels, while noting
    CDNs, UUID-based APIs, and hash-prefixed assets can also score high.
    """
    cleaned = domain.strip(".").lower()
    if not cleaned:
        return 0.0
    leftmost = cleaned.split(".", 1)[0]
    if len(leftmost) < 4:
        return 0.0
    counts = Counter(leftmost)
    length = len(leftmost)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


class DnsAnalyzer:
    """Incrementally aggregates DNS queries and responses from normalized packets."""

    def __init__(self, max_timestamps_per_domain: int = 200, max_refs_per_domain: int = 100) -> None:
        self._max_ts = max_timestamps_per_domain
        self._max_refs = max_refs_per_domain
        self._domains: dict[str, DnsDomainStats] = {}
        self._total_queries = 0
        self._total_responses = 0
        self._nxdomain_total = 0
        self._servfail_total = 0
        self._refused_total = 0
        self._rcodes: Counter[str] = Counter()
        self._qtypes: Counter[str] = Counter()
        self._servers: set[str] = set()
        self._per_minute: Counter[str] = Counter()
        # Track pending query timestamps keyed by (client_ip, txid, qname) for response matching
        self._pending_tx: dict[tuple[str, int, str], float] = {}
        self._latencies_ms: list[float] = []

    def process_packet(self, pkt: PacketRecord) -> None:
        if pkt.app_protocol != "DNS" and pkt.dns_query is None:
            return
        domain = (pkt.dns_query or "").rstrip(".").lower()
        if not domain:
            return

        stats = self._domains.get(domain)
        if stats is None:
            stats = DnsDomainStats(
                domain=domain,
                first_seen=pkt.timestamp,
                last_seen=pkt.timestamp,
                shannon_entropy=round(label_shannon_entropy(domain), 3),
            )
            self._domains[domain] = stats

        if stats.first_seen is None or pkt.timestamp < stats.first_seen:
            stats.first_seen = pkt.timestamp
        if stats.last_seen is None or pkt.timestamp > stats.last_seen:
            stats.last_seen = pkt.timestamp
        if len(stats.packet_numbers) < self._max_refs:
            stats.packet_numbers.append(pkt.packet_number)

        qtype = pkt.dns_qtype or "UNKNOWN"

        if pkt.dns_is_response:
            self._total_responses += 1
            stats.response_count += 1
            self._servers.add(pkt.src_ip)
            rcode_name = pkt.dns_rcode_name or "NOERROR"
            self._rcodes[rcode_name] += 1
            stats.rcode_counts[rcode_name] = stats.rcode_counts.get(rcode_name, 0) + 1
            if rcode_name == "NXDOMAIN":
                self._nxdomain_total += 1
                stats.nxdomain_count += 1
            elif rcode_name == "SERVFAIL":
                self._servfail_total += 1
                stats.servfail_count += 1
            elif rcode_name == "REFUSED":
                self._refused_total += 1
                stats.refused_count += 1
            if pkt.dns_ttl is not None:
                stats.ttl_sum += pkt.dns_ttl
                stats.ttl_samples += 1
                if stats.min_ttl is None or pkt.dns_ttl < stats.min_ttl:
                    stats.min_ttl = pkt.dns_ttl
                if stats.max_ttl is None or pkt.dns_ttl > stats.max_ttl:
                    stats.max_ttl = pkt.dns_ttl
            for ans in pkt.dns_answers:
                if ans not in stats.resolved_ips and len(stats.resolved_ips) < 50:
                    stats.resolved_ips.append(ans)
            if pkt.dns_txid is not None:
                key = (pkt.dst_ip, pkt.dns_txid, domain)
                q_ts = self._pending_tx.pop(key, None)
                if q_ts is not None:
                    if pkt.timestamp >= q_ts:
                        self._latencies_ms.append((pkt.timestamp - q_ts) * 1000.0)
        else:
            self._total_queries += 1
            stats.query_count += 1
            self._qtypes[qtype] += 1
            stats.qtypes[qtype] = stats.qtypes.get(qtype, 0) + 1
            if pkt.src_ip not in stats.clients and len(stats.clients) < 100:
                stats.clients.append(pkt.src_ip)
            self._servers.add(pkt.dst_ip)
            if len(stats.query_timestamps) < self._max_ts:
                stats.query_timestamps.append(pkt.timestamp)
            try:
                bucket = datetime.fromtimestamp(pkt.timestamp, tz=timezone.utc).strftime("%Y-%m-%dT%H:%MZ")
            except (OSError, OverflowError, ValueError):
                bucket = "unknown"
            self._per_minute[bucket] += 1
            if pkt.dns_txid is not None and len(self._pending_tx) < 50_000:
                self._pending_tx[(pkt.src_ip, pkt.dns_txid, domain)] = pkt.timestamp

    def finalize(self) -> DnsSummary:
        domains_sorted = sorted(
            self._domains.values(),
            key=lambda d: (-(d.query_count + d.response_count), d.domain),
        )
        return DnsSummary(
            total_queries=self._total_queries,
            total_responses=self._total_responses,
            unanswered_queries=len(self._pending_tx),
            nxdomain_total=self._nxdomain_total,
            servfail_total=self._servfail_total,
            refused_total=self._refused_total,
            unique_domains=len(domains_sorted),
            rcode_distribution=dict(self._rcodes),
            qtype_distribution=dict(self._qtypes),
            dns_servers=sorted(self._servers),
            domains=domains_sorted,
            per_minute_counts=dict(sorted(self._per_minute.items())),
            response_latencies_ms=self._latencies_ms[:5000],
        )
