"""Single-capture analysis pipeline connecting parsing, flows, DNS, inventory, detection, timeline."""

from __future__ import annotations

import uuid
from collections import Counter
from pathlib import Path
from typing import Callable

from src import __ruleset_version__, __version__
from src.analysis.dns_analyzer import DnsAnalyzer
from src.analysis.flow_engine import FlowEngine
from src.analysis.inventory import EndpointInventoryBuilder, is_private_ip
from src.analysis.timeline import build_timeline
from src.config.profiles import AnalysisProfile, resolve_profile
from src.detection.engine import DetectionEngine
from src.models import AnalysisResult
from src.parsing.loader import open_capture_stream
from src.utils.time_utils import utc_now_iso


def analyze_pcap(
    pcap_path: Path | str,
    profile: AnalysisProfile | str | None = None,
    backend_pref: str = "auto",
    display_filter: str | None = None,
    max_packets: int | None = None,
    manual_labels: dict[str, dict[str, str]] | None = None,
    progress_callback: Callable[[int], None] | None = None,
) -> AnalysisResult:
    """Analyze a PCAP/PCAPNG file in streaming fashion with bounded memory."""
    if isinstance(profile, str):
        active_profile = resolve_profile(profile)
    elif profile is None:
        active_profile = resolve_profile("baseline-comparison")
    else:
        active_profile = profile

    effective_filter = display_filter if display_filter is not None else (active_profile.default_display_filter or None)
    effective_limit = max_packets if max_packets is not None else active_profile.max_packets
    effective_limit = max(0, effective_limit)

    meta, stream, stats = open_capture_stream(
        pcap_path=pcap_path,
        backend_pref=backend_pref,
        display_filter=effective_filter,
        max_packets=effective_limit,
    )

    label_rows = manual_labels or {}
    label_names = {ip: row.get("label", "") for ip, row in label_rows.items() if row.get("label")}

    flow_engine = FlowEngine(
        idle_timeout_sec=active_profile.thresholds.flow_idle_timeout_sec,
        active_timeout_sec=active_profile.thresholds.flow_active_timeout_sec,
        max_packet_refs_per_flow=active_profile.thresholds.max_packet_refs_per_flow,
        manual_labels=label_names,
    )
    dns_analyzer = DnsAnalyzer()
    inventory = EndpointInventoryBuilder(manual_labels=label_rows)

    proto_counts: Counter[str] = Counter()
    port_counts: Counter[int] = Counter()
    inbound_bytes = 0
    outbound_bytes = 0
    ip_packet_count = 0
    total_wire_bytes = 0
    first_ts: float | None = None
    last_ts: float | None = None

    for pkt in stream:
        ip_packet_count += 1
        total_wire_bytes += pkt.wire_length
        if first_ts is None or pkt.timestamp < first_ts:
            first_ts = pkt.timestamp
        if last_ts is None or pkt.timestamp > last_ts:
            last_ts = pkt.timestamp

        proto_counts[pkt.protocol] += 1
        if pkt.dst_port is not None:
            port_counts[pkt.dst_port] += 1

        src_priv = is_private_ip(pkt.src_ip)
        dst_priv = is_private_ip(pkt.dst_ip)
        if src_priv and not dst_priv:
            outbound_bytes += pkt.wire_length
        elif not src_priv and dst_priv:
            inbound_bytes += pkt.wire_length

        flow_engine.process_packet(pkt)
        dns_analyzer.process_packet(pkt)
        inventory.process_packet(pkt)

        if progress_callback is not None and ip_packet_count % 500 == 0:
            progress_callback(ip_packet_count)

    meta.link_type = stats.link_type
    meta.snaplen = stats.snaplen
    meta.packet_count = stats.total_frames_seen or ip_packet_count
    meta.ip_packet_count = ip_packet_count
    meta.non_ip_packet_count = stats.non_ip_count
    meta.malformed_count = stats.malformed_count
    meta.truncated_packets = stats.truncated_packets
    meta.first_timestamp = first_ts
    meta.last_timestamp = last_ts
    meta.duration_seconds = max(0.0, (last_ts - first_ts)) if (first_ts is not None and last_ts is not None) else 0.0
    meta.total_wire_bytes = total_wire_bytes
    meta.limit_reached = bool(effective_limit > 0 and ip_packet_count >= effective_limit)
    meta.capture_warnings = list(dict.fromkeys(stats.warnings))

    if meta.limit_reached:
        meta.capture_warnings.append(
            f"Packet limit reached ({effective_limit}); later packets in the capture were not analyzed."
        )

    flows = flow_engine.finalize()
    dns_summary = dns_analyzer.finalize()
    endpoints = inventory.finalize()

    detection_engine = DetectionEngine()
    findings = detection_engine.run(
        metadata=meta,
        flows=flows,
        dns_summary=dns_summary,
        endpoints=endpoints,
        profile=active_profile,
        manual_labels=label_names,
    )
    timeline = build_timeline(flows, dns_summary, findings)

    dur = meta.duration_seconds
    pkt_rate = (ip_packet_count / dur) if dur > 0 else float(ip_packet_count)
    byte_rate = (total_wire_bytes / dur) if dur > 0 else float(total_wire_bytes)

    config_snapshot = {
        "profile": active_profile.to_dict(),
        "backend_requested": backend_pref,
        "backend_used": meta.backend_name,
        "display_filter": effective_filter or "",
        "max_packets": effective_limit,
    }

    return AnalysisResult(
        analysis_id=f"ANL-{uuid.uuid4().hex[:8].upper()}",
        metadata=meta,
        flows=flows,
        dns_summary=dns_summary,
        endpoints=endpoints,
        timeline=timeline,
        findings=findings,
        protocol_counts=dict(proto_counts.most_common()),
        port_counts=dict(port_counts.most_common(50)),
        packet_rate_per_sec=round(pkt_rate, 3),
        bytes_per_sec=round(byte_rate, 3),
        inbound_bytes=inbound_bytes,
        outbound_bytes=outbound_bytes,
        profile_name=active_profile.name,
        config_snapshot=config_snapshot,
        tool_version=__version__,
        ruleset_version=__ruleset_version__,
        analyzed_at=utc_now_iso(),
        warnings=list(meta.capture_warnings),
    )
