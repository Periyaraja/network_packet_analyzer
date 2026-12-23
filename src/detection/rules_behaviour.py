"""Behavioural detection rules: repetition, beaconing, unusual destinations, asymmetry, duration."""

from __future__ import annotations

import statistics
from collections import defaultdict

from src.detection.base import (
    DetectionContext,
    DetectionRule,
    RuleSpec,
    build_time_window,
    labels_for_ips,
    make_evidence,
    make_finding_id,
)
from src.models import FlowRecord, StructuredFinding
from src.utils.time_utils import format_bytes, format_duration

# Ports widely expected in standard workstation/server captures; not exhaustive.
COMMON_SERVICE_PORTS: frozenset[int] = frozenset(
    {20, 21, 22, 25, 53, 67, 68, 80, 110, 123, 143, 161, 389, 443, 445, 465, 587, 636, 993, 995, 1433, 3306, 3389, 5432, 6379, 8080, 8443}
)


class RepeatedConnectionRule(DetectionRule):
    spec = RuleSpec(
        rule_id="REPEATED_CONNECTION",
        rule_name="Repeated Connection Pattern",
        logic=(
            "Groups flows by (initiator_ip, responder_ip, responder_port, protocol). Flags groups "
            "with >= repeated_conn_min_attempts distinct sessions."
        ),
        required_observations=("Multiple distinct flows sharing the same destination tuple",),
        threshold_keys=("repeated_conn_min_attempts",),
        evidence_fields=("flow_ids", "packet_numbers", "attempt_count", "unanswered_count"),
        limitations=(
            "Legitimate API polling, keep-alives, and browser reconnections generate repeated sessions.",
            "Flow timeout settings directly affect how many sessions are created.",
        ),
        false_positives=(
            "Health checks, Prometheus scrapes, NTP syncs, SaaS heartbeats, and IDE/OS telemetry.",
            "User refreshing a page or retrying a temporarily offline service.",
        ),
    )

    def evaluate(self, ctx: DetectionContext) -> list[StructuredFinding]:
        th = ctx.thresholds
        groups: dict[tuple[str, str, int | None, str], list[FlowRecord]] = defaultdict(list)
        for f in ctx.flows:
            groups[(f.initiator_ip, f.responder_ip, f.responder_port, f.protocol)].append(f)

        findings: list[StructuredFinding] = []
        for (src, dst, port, proto), flows in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            if len(flows) < th.repeated_conn_min_attempts:
                continue
            unanswered = sum(1 for f in flows if f.unanswered_attempt)
            pkts = [p for f in flows for p in f.packet_numbers[:3]]
            times = [f.first_seen for f in flows] + [f.last_seen for f in flows]
            fids = [f.flow_id for f in flows]
            eps = [src, dst]
            port_s = f":{port}" if port is not None else ""
            sev = "medium" if unanswered >= len(flows) * 0.5 else "low"

            findings.append(
                StructuredFinding(
                    finding_id=make_finding_id(self.spec.rule_id, f"{src}->{dst}{port_s}|{proto}|{len(flows)}"),
                    rule_id=self.spec.rule_id,
                    rule_name=self.spec.rule_name,
                    title=f"Repeated {proto} connections: {src} -> {dst}{port_s} ({len(flows)} sessions)",
                    severity=sev,
                    confidence="medium",
                    observation=(
                        f"Observed {len(flows)} separate {proto} sessions from {src} to {dst}{port_s}; "
                        f"{unanswered} were marked unanswered."
                    ),
                    inference=(
                        "Repeated session creation can indicate automated polling, retry loops, "
                        "or persistent reconnect behaviour."
                    ),
                    alternative_explanation=(
                        "Health checks, short-lived HTTP requests, service watchdogs, or client "
                        "retry logic frequently open repeated sessions to the same destination."
                    ),
                    unknown=(
                        "Application payload purpose (especially if encrypted) and whether the "
                        "repetition represents a change from normal host behaviour."
                    ),
                    evidence=make_evidence(
                        pkts,
                        times,
                        fids,
                        {
                            "src_ip": src,
                            "dst_ip": dst,
                            "dst_port": port,
                            "protocol": proto,
                            "session_count": len(flows),
                            "unanswered_count": unanswered,
                        },
                    ),
                    related_endpoints=eps,
                    time_window=build_time_window(min(times), max(times)),
                    limitations=list(self.spec.limitations),
                    false_positive_notes=list(self.spec.false_positives),
                    thresholds_used={"repeated_conn_min_attempts": th.repeated_conn_min_attempts},
                    manual_labels=labels_for_ips(eps, ctx.manual_labels),
                )
            )
        return findings


class BeaconLikeTrafficRule(DetectionRule):
    spec = RuleSpec(
        rule_id="BEACON_LIKE",
        rule_name="Beacon-Like Periodic Traffic",
        logic=(
            "Computes inter-arrival deltas between consecutive flow start timestamps for each "
            "(initiator_ip, responder_ip, responder_port, protocol) group. Flags when "
            "interval_count >= beacon_min_intervals, mean_interval >= beacon_min_period_sec, "
            "and coefficient of variation (stdev/mean) <= beacon_max_cv."
        ),
        required_observations=(
            "Chronological start timestamps across >= beacon_min_intervals + 1 sessions",
        ),
        threshold_keys=("beacon_min_intervals", "beacon_max_cv", "beacon_min_period_sec"),
        evidence_fields=("flow_ids", "packet_numbers", "mean_interval_sec", "cv"),
        limitations=(
            "Periodicity alone does not indicate malicious command-and-control.",
            "Highly jittered callbacks escape simple coefficient-of-variation checks.",
            "Single-session multiplexed streams are not captured by inter-flow timing.",
        ),
        false_positives=(
            "Software update checks, NTP/chrony, Slack/Teams/email sync, monitoring agents, "
            "EDR heartbeats, and scheduled cron/API jobs.",
        ),
    )

    def evaluate(self, ctx: DetectionContext) -> list[StructuredFinding]:
        th = ctx.thresholds
        groups: dict[tuple[str, str, int | None, str], list[FlowRecord]] = defaultdict(list)
        for f in ctx.flows:
            groups[(f.initiator_ip, f.responder_ip, f.responder_port, f.protocol)].append(f)

        findings: list[StructuredFinding] = []
        for (src, dst, port, proto), flows in sorted(groups.items()):
            ordered = sorted(flows, key=lambda f: f.first_seen)
            deltas = [
                ordered[i].first_seen - ordered[i - 1].first_seen
                for i in range(1, len(ordered))
                if ordered[i].first_seen > ordered[i - 1].first_seen
            ]
            if len(deltas) < th.beacon_min_intervals:
                continue
            mean_val = statistics.fmean(deltas)
            if mean_val < th.beacon_min_period_sec:
                continue
            stdev_val = statistics.pstdev(deltas)
            cv = stdev_val / mean_val if mean_val > 0 else 1.0
            if cv > th.beacon_max_cv:
                continue

            pkts = [p for f in ordered for p in f.packet_numbers[:2]]
            times = [f.first_seen for f in ordered]
            fids = [f.flow_id for f in ordered]
            eps = [src, dst]
            port_s = f":{port}" if port is not None else ""
            sev = "medium" if len(deltas) >= th.beacon_min_intervals * 2 else "low"
            conf = "medium" if cv <= 0.10 else "low"

            findings.append(
                StructuredFinding(
                    finding_id=make_finding_id(self.spec.rule_id, f"{src}->{dst}{port_s}|{proto}|{round(mean_val)}"),
                    rule_id=self.spec.rule_id,
                    rule_name=self.spec.rule_name,
                    title=f"Periodic beacon-like timing: {src} -> {dst}{port_s} (~{mean_val:.1f}s, CV={cv:.2f})",
                    severity=sev,
                    confidence=conf,
                    observation=(
                        f"{len(ordered)} {proto} sessions from {src} to {dst}{port_s} started at "
                        f"regular intervals (mean {mean_val:.2f}s, stdev {stdev_val:.2f}s, CV {cv:.3f})."
                    ),
                    inference=(
                        "Low timing variance is consistent with automated periodic check-in or "
                        "polling behaviour (beacon-like timing)."
                    ),
                    alternative_explanation=(
                        "Monitoring agents, OS/software telemetry, cloud keep-alives, mail clients, "
                        "NTP synchronization, and scheduled API pollers are intentionally periodic."
                    ),
                    unknown=(
                        "Process identity on the initiator host, encrypted payload content, and "
                        "whether the destination is expected in this environment."
                    ),
                    evidence=make_evidence(
                        pkts,
                        times,
                        fids,
                        {
                            "src_ip": src,
                            "dst_ip": dst,
                            "dst_port": port,
                            "protocol": proto,
                            "intervals_count": len(deltas),
                            "mean_interval_sec": round(mean_val, 3),
                            "stdev_sec": round(stdev_val, 3),
                            "cv": round(cv, 3),
                            "sample_deltas_sec": [round(d, 2) for d in deltas[:12]],
                        },
                    ),
                    related_endpoints=eps,
                    time_window=build_time_window(min(times), max(times)),
                    limitations=list(self.spec.limitations),
                    false_positive_notes=list(self.spec.false_positives),
                    thresholds_used={
                        "beacon_min_intervals": th.beacon_min_intervals,
                        "beacon_max_cv": th.beacon_max_cv,
                        "beacon_min_period_sec": th.beacon_min_period_sec,
                    },
                    manual_labels=labels_for_ips(eps, ctx.manual_labels),
                )
            )
        return findings


class UnusualDestinationRule(DetectionRule):
    spec = RuleSpec(
        rule_id="UNUSUAL_DESTINATION",
        rule_name="Unusual Communication Destination / Non-Standard Port",
        logic=(
            "Flags established or multi-packet outbound flows to non-standard TCP/UDP "
            "destination ports (< 49152 and not in COMMON_SERVICE_PORTS) toward external "
            "(non-private) endpoints."
        ),
        required_observations=("Flow responder IP, port, direction, and packet counts",),
        threshold_keys=("unusual_port_min_flows",),
        evidence_fields=("flow_ids", "packet_numbers", "responder_ip", "responder_port"),
        limitations=(
            "Without an organizational allowlist or baseline, non-standard ports are weak indicators.",
            "Ephemeral/custom SaaS, gaming, WebRTC, and peer-to-peer traffic commonly use high ports.",
        ),
        false_positives=(
            "Video conferencing (TURN/STUN/WebRTC), SSH on alternate ports, VPNs (WireGuard/OpenVPN), "
            "developer staging APIs, and BitTorrent/gaming services.",
        ),
    )

    def evaluate(self, ctx: DetectionContext) -> list[StructuredFinding]:
        th = ctx.thresholds
        private_map = {e.ip: e.is_private for e in ctx.endpoints}
        groups: dict[tuple[str, int, str], list[FlowRecord]] = defaultdict(list)

        for f in ctx.flows:
            if f.protocol not in ("TCP", "UDP") or f.responder_port is None:
                continue
            if f.responder_port in COMMON_SERVICE_PORTS or f.responder_port >= 49152:
                continue
            if f.total_packets < 2:
                continue
            # Focus on private -> non-private outbound communications
            if private_map.get(f.initiator_ip, False) and not private_map.get(f.responder_ip, True):
                groups[(f.responder_ip, f.responder_port, f.protocol)].append(f)

        findings: list[StructuredFinding] = []
        for (dst, port, proto), flows in sorted(groups.items()):
            if len(flows) < th.unusual_port_min_flows:
                continue
            initiators = sorted({f.initiator_ip for f in flows})
            pkts = [p for f in flows for p in f.packet_numbers[:4]]
            times = [f.first_seen for f in flows] + [f.last_seen for f in flows]
            fids = [f.flow_id for f in flows]
            eps = initiators[:8] + [dst]
            total_bytes = sum(f.total_bytes for f in flows)

            findings.append(
                StructuredFinding(
                    finding_id=make_finding_id(self.spec.rule_id, f"{dst}:{port}|{proto}"),
                    rule_id=self.spec.rule_id,
                    rule_name=self.spec.rule_name,
                    title=f"External communication on non-standard port {dst}:{port}/{proto}",
                    severity="low",
                    confidence="low",
                    observation=(
                        f"{len(initiators)} internal endpoint(s) exchanged {len(flows)} {proto} flow(s) "
                        f"({format_bytes(total_bytes)}) with external destination {dst} on port {port}, "
                        f"which is outside the tool's common-port reference set."
                    ),
                    inference=(
                        "Traffic uses a non-standard port that warrants review if not expected "
                        "for the endpoint's role."
                    ),
                    alternative_explanation=(
                        "Custom APIs, VPN tunnels, SSH on alternate ports, developer tools, VoIP/WebRTC, "
                        "or gaming platforms legitimately use non-standard external ports."
                    ),
                    unknown=(
                        "Service identity on the remote host, ownership/reputation of the IP, and "
                        "whether this destination existed in prior baseline captures."
                    ),
                    evidence=make_evidence(
                        pkts,
                        times,
                        fids,
                        {
                            "dst_ip": dst,
                            "dst_port": port,
                            "protocol": proto,
                            "flow_count": len(flows),
                            "total_bytes": total_bytes,
                            "initiators": initiators[:10],
                        },
                    ),
                    related_endpoints=eps,
                    time_window=build_time_window(min(times), max(times)),
                    limitations=list(self.spec.limitations),
                    false_positive_notes=list(self.spec.false_positives),
                    thresholds_used={"unusual_port_min_flows": th.unusual_port_min_flows},
                    manual_labels=labels_for_ips(eps, ctx.manual_labels),
                )
            )
        return findings


class TrafficAsymmetryRule(DetectionRule):
    spec = RuleSpec(
        rule_id="TRAFFIC_ASYMMETRY",
        rule_name="Unusual Traffic Asymmetry",
        logic=(
            "Flags flows where forward or reverse bytes >= traffic_asymmetry_min_bytes and "
            "the ratio max(bytes_fwd, bytes_rev) / max(1, min(bytes_fwd, bytes_rev)) "
            ">= traffic_asymmetry_ratio."
        ),
        required_observations=("Bidirectional byte counters per flow",),
        threshold_keys=("traffic_asymmetry_ratio", "traffic_asymmetry_min_bytes"),
        evidence_fields=("flow_ids", "packet_numbers", "bytes_fwd", "bytes_rev", "asymmetry_ratio"),
        limitations=(
            "File downloads, video streams, backups, and cloud uploads are naturally asymmetric.",
            "Cannot determine whether outbound bytes contain sensitive data or expected payload.",
        ),
        false_positives=(
            "Software downloads, cloud backup/sync, Git pushes, media streaming, log shipping, "
            "and database replication.",
        ),
    )

    def evaluate(self, ctx: DetectionContext) -> list[StructuredFinding]:
        th = ctx.thresholds
        findings: list[StructuredFinding] = []
        for f in ctx.flows:
            larger = max(f.bytes_fwd, f.bytes_rev)
            smaller = min(f.bytes_fwd, f.bytes_rev)
            if larger < th.traffic_asymmetry_min_bytes:
                continue
            ratio = larger / max(1, smaller)
            if ratio < th.traffic_asymmetry_ratio:
                continue
            direction = (
                f"{f.initiator_ip} -> {f.responder_ip}"
                if f.bytes_fwd >= f.bytes_rev
                else f"{f.responder_ip} -> {f.initiator_ip}"
            )
            eps = [f.initiator_ip, f.responder_ip]
            sev = "medium" if (f.bytes_fwd >= f.bytes_rev and larger >= th.traffic_asymmetry_min_bytes * 5) else "low"
            findings.append(
                StructuredFinding(
                    finding_id=make_finding_id(self.spec.rule_id, f.flow_id),
                    rule_id=self.spec.rule_id,
                    rule_name=self.spec.rule_name,
                    title=f"Asymmetric {f.protocol} transfer ({direction}, {ratio:.1f}x)",
                    severity=sev,
                    confidence="medium",
                    observation=(
                        f"Flow {f.flow_id} transferred {format_bytes(f.bytes_fwd)} forward and "
                        f"{format_bytes(f.bytes_rev)} reverse ({ratio:.1f}:1 ratio, dominant direction: {direction})."
                    ),
                    inference=(
                        "Strongly one-sided byte transfer indicates bulk upload, download, streaming, "
                        "or unidirectional log/data forwarding."
                    ),
                    alternative_explanation=(
                        "Cloud backups, OS updates, media streaming, Git push/pull, artifact uploads, "
                        "or one-sided capture visibility routinely create high asymmetry ratios."
                    ),
                    unknown=(
                        "Content classification of the transferred bytes and whether both directions "
                        "were fully captured without packet drops."
                    ),
                    evidence=make_evidence(
                        f.packet_numbers[:25],
                        [f.first_seen, f.last_seen],
                        [f.flow_id],
                        {
                            "bytes_fwd": f.bytes_fwd,
                            "bytes_rev": f.bytes_rev,
                            "asymmetry_ratio": round(ratio, 2),
                            "dominant_direction": direction,
                            "protocol": f.protocol,
                        },
                    ),
                    related_endpoints=eps,
                    time_window=build_time_window(f.first_seen, f.last_seen),
                    limitations=list(self.spec.limitations),
                    false_positive_notes=list(self.spec.false_positives),
                    thresholds_used={
                        "traffic_asymmetry_ratio": th.traffic_asymmetry_ratio,
                        "traffic_asymmetry_min_bytes": th.traffic_asymmetry_min_bytes,
                    },
                    manual_labels=labels_for_ips(eps, ctx.manual_labels),
                )
            )
        return findings


class LongLivedConnectionRule(DetectionRule):
    spec = RuleSpec(
        rule_id="LONG_LIVED_CONNECTION",
        rule_name="Long-Lived Connection",
        logic=(
            "Flags any single reconstructed flow whose observed duration (last_seen - first_seen) "
            ">= long_lived_duration_sec."
        ),
        required_observations=("Flow first_seen and last_seen timestamps",),
        threshold_keys=("long_lived_duration_sec",),
        evidence_fields=("flow_ids", "packet_numbers", "duration_seconds", "current_state"),
        limitations=(
            "Active-timeout splitting limits the maximum single flow duration reported.",
            "Modern persistent protocols (SSH, HTTP/2, gRPC, WebSocket, VPN) stay open legitimately.",
        ),
        false_positives=(
            "Interactive SSH sessions, VPN tunnels, chat/push notification sockets, MQTT, "
            "database connection pools, and multiplexed HTTP/2/TLS sessions.",
        ),
    )

    def evaluate(self, ctx: DetectionContext) -> list[StructuredFinding]:
        th = ctx.thresholds
        findings: list[StructuredFinding] = []
        for f in ctx.flows:
            if f.duration_seconds < th.long_lived_duration_sec:
                continue
            eps = [f.initiator_ip, f.responder_ip]
            port_s = f":{f.responder_port}" if f.responder_port is not None else ""
            findings.append(
                StructuredFinding(
                    finding_id=make_finding_id(self.spec.rule_id, f.flow_id),
                    rule_id=self.spec.rule_id,
                    rule_name=self.spec.rule_name,
                    title=f"Long-lived {f.protocol} flow to {f.responder_ip}{port_s} ({format_duration(f.duration_seconds)})",
                    severity="low",
                    confidence="medium",
                    observation=(
                        f"Flow {f.flow_id} ({f.initiator_ip} -> {f.responder_ip}{port_s}) remained "
                        f"active across {format_duration(f.duration_seconds)} with {f.total_packets} "
                        f"packets and {format_bytes(f.total_bytes)} (state: {f.current_state})."
                    ),
                    inference=(
                        "Session persisted significantly longer than a typical short request/response exchange."
                    ),
                    alternative_explanation=(
                        "SSH administration, VPN tunnels, WebSockets, push notifications, database pools, "
                        "or HTTP/2 keep-alive connections routinely remain open for long periods."
                    ),
                    unknown=(
                        "Whether the connection stayed actively utilized or idle between keep-alives, "
                        "and what application owns the socket."
                    ),
                    evidence=make_evidence(
                        f.packet_numbers[:20],
                        [f.first_seen, f.last_seen],
                        [f.flow_id],
                        {
                            "duration_seconds": round(f.duration_seconds, 2),
                            "total_packets": f.total_packets,
                            "total_bytes": f.total_bytes,
                            "current_state": f.current_state,
                            "terminated": f.terminated,
                        },
                    ),
                    related_endpoints=eps,
                    time_window=build_time_window(f.first_seen, f.last_seen),
                    limitations=list(self.spec.limitations),
                    false_positive_notes=list(self.spec.false_positives),
                    thresholds_used={"long_lived_duration_sec": th.long_lived_duration_sec},
                    manual_labels=labels_for_ips(eps, ctx.manual_labels),
                )
            )
        return findings
