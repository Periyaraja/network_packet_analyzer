"""Evidence timeline builder merging flows, DNS anomalies, findings, and notes."""

from __future__ import annotations

import hashlib

from src.models import (
    DnsSummary,
    FlowRecord,
    StructuredFinding,
    TimelineEvent,
)
from src.utils.time_utils import epoch_to_iso


def _event_id(kind: str, timestamp: float, seed: str) -> str:
    digest = hashlib.sha256(f"{kind}|{timestamp}|{seed}".encode("utf-8")).hexdigest()[:10].upper()
    return f"EV-{digest}"


def build_timeline(
    flows: list[FlowRecord],
    dns_summary: DnsSummary,
    findings: list[StructuredFinding],
    max_flow_events: int = 120,
) -> list[TimelineEvent]:
    """Build a bounded, chronologically sorted evidence timeline."""
    events: list[TimelineEvent] = []

    # Prioritize highest-signal flows (unanswered, long-lived, high-byte) within cap
    ranked_flows = sorted(
        flows,
        key=lambda f: (
            0 if f.unanswered_attempt else 1,
            -f.total_bytes,
            f.first_seen,
        ),
    )[:max_flow_events]

    for flow in ranked_flows:
        sev = "low" if flow.unanswered_attempt else "info"
        dst_port_s = f":{flow.responder_port}" if flow.responder_port is not None else ""
        src_port_s = f":{flow.initiator_port}" if flow.initiator_port is not None else ""
        summary = (
            f"{flow.protocol} {flow.initiator_ip}{src_port_s} -> {flow.responder_ip}{dst_port_s} "
            f"[{flow.current_state}] ({flow.total_packets} pkts, {flow.total_bytes} B)"
        )
        events.append(
            TimelineEvent(
                event_id=_event_id("flow", flow.first_seen, flow.flow_id),
                timestamp=flow.first_seen,
                timestamp_iso=epoch_to_iso(flow.first_seen),
                event_type="flow_start",
                severity=sev,
                summary=summary,
                related_endpoints=[flow.initiator_ip, flow.responder_ip],
                flow_id=flow.flow_id,
                packet_numbers=flow.packet_numbers[:10],
                ref_id=flow.flow_id,
            )
        )

    # Highlight notable DNS domain observations (NXDOMAIN/SERVFAIL or high entropy)
    for dom in dns_summary.domains[:80]:
        if dom.nxdomain_count > 0 or dom.servfail_count > 0 or dom.shannon_entropy >= 3.6:
            ts = dom.first_seen or 0.0
            sev = "medium" if dom.nxdomain_count >= 5 or dom.servfail_count >= 3 else "low"
            events.append(
                TimelineEvent(
                    event_id=_event_id("dns", ts, dom.domain),
                    timestamp=ts,
                    timestamp_iso=epoch_to_iso(ts),
                    event_type="dns",
                    severity=sev,
                    summary=(
                        f"DNS {dom.domain}: {dom.query_count} queries, "
                        f"{dom.nxdomain_count} NXDOMAIN, {dom.servfail_count} SERVFAIL, "
                        f"entropy={dom.shannon_entropy:.2f}"
                    ),
                    related_endpoints=dom.clients[:5] + dom.resolved_ips[:3],
                    packet_numbers=dom.packet_numbers[:10],
                    ref_id=dom.domain,
                )
            )

    # Add every finding anchored at its first referenced timestamp or earliest flow
    flow_ts = {f.flow_id: f.first_seen for f in flows}
    for finding in findings:
        ts = 0.0
        for fid in finding.evidence.flow_ids:
            if fid in flow_ts:
                ts = flow_ts[fid]
                break
        if ts == 0.0 and flows:
            ts = flows[0].first_seen
        events.append(
            TimelineEvent(
                event_id=_event_id("finding", ts, finding.finding_id),
                timestamp=ts,
                timestamp_iso=epoch_to_iso(ts),
                event_type="finding",
                severity=finding.severity,
                summary=f"[{finding.rule_id}] {finding.title}",
                related_endpoints=list(finding.related_endpoints),
                flow_id=finding.evidence.flow_ids[0] if finding.evidence.flow_ids else None,
                packet_numbers=finding.evidence.packet_numbers[:15],
                ref_id=finding.finding_id,
            )
        )

    events.sort(key=lambda e: (e.timestamp, e.event_type, e.event_id))
    return events
