"""TCP port and horizontal host scanning detection rules."""

from __future__ import annotations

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
from src.models import TCP_ACK, TCP_SYN, FlowRecord, StructuredFinding


class TcpSynScanRule(DetectionRule):
    spec = RuleSpec(
        rule_id="SYN_SCAN",
        rule_name="TCP SYN Scan Behaviour",
        logic=(
            "Groups outbound TCP flows by (initiator_ip, responder_ip) where a SYN without ACK "
            "was observed. Flags when unique destination ports >= syn_scan_min_ports and the "
            "proportion of unanswered attempts >= syn_scan_min_unanswered_ratio."
        ),
        required_observations=(
            "TCP flows containing initial SYN packets without ACK",
            "Per-flow response counts and termination flags",
        ),
        threshold_keys=("syn_scan_min_ports", "syn_scan_min_unanswered_ratio"),
        evidence_fields=("flow_ids", "packet_numbers", "tcp.flags", "tcp.dstport", "unanswered_ratio"),
        limitations=(
            "Cannot distinguish authorized vulnerability scanning from unauthorized probing.",
            "Asymmetric routing or upstream packet loss can make answered handshakes appear unanswered.",
            "Slow scans spread past the flow idle timeout or across separate captures may be missed.",
        ),
        false_positives=(
            "Authorized security assessments or service discovery health checks.",
            "Application retries against a down host or strict firewall drop policy.",
            "Load-balancer or container startup readiness probes across multiple ports.",
        ),
    )

    def evaluate(self, ctx: DetectionContext) -> list[StructuredFinding]:
        th = ctx.thresholds
        grouped: dict[tuple[str, str], list[FlowRecord]] = defaultdict(list)
        for f in ctx.flows:
            if (
                f.protocol == "TCP"
                and (f.tcp_flags_fwd & TCP_SYN)
                and not (f.tcp_flags_fwd & TCP_ACK and f.packets_fwd == 1)
                and f.responder_port is not None
            ):
                grouped[(f.initiator_ip, f.responder_ip)].append(f)

        findings: list[StructuredFinding] = []
        for (src, dst), flows in sorted(grouped.items()):
            ports = sorted({f.responder_port for f in flows if f.responder_port is not None})
            if len(ports) < th.syn_scan_min_ports:
                continue
            unanswered = [f for f in flows if f.unanswered_attempt or f.packets_rev == 0]
            ratio = len(unanswered) / len(flows)
            if ratio < th.syn_scan_min_unanswered_ratio:
                continue
            pkts = [p for f in flows for p in f.packet_numbers[:5]]
            times = [f.first_seen for f in flows] + [f.last_seen for f in flows]
            fids = [f.flow_id for f in flows]
            eps = [src, dst]
            severity = "high" if len(ports) >= th.syn_scan_min_ports * 3 else "medium"
            conf = "high" if ratio >= 0.9 and len(ports) >= th.syn_scan_min_ports else "medium"
            sample_ports = ports[:20]

            findings.append(
                StructuredFinding(
                    finding_id=make_finding_id(self.spec.rule_id, f"{src}->{dst}|{len(ports)}"),
                    rule_id=self.spec.rule_id,
                    rule_name=self.spec.rule_name,
                    title=f"High-port-count TCP SYN probes: {src} -> {dst} ({len(ports)} ports)",
                    severity=severity,
                    confidence=conf,
                    observation=(
                        f"Source {src} initiated {len(flows)} TCP SYN flows targeting {len(ports)} "
                        f"distinct destination ports on {dst} (sample: {sample_ports}); "
                        f"{len(unanswered)}/{len(flows)} ({ratio:.0%}) were unanswered or reset before establishing."
                    ),
                    inference=(
                        "Pattern is consistent with TCP port enumeration (SYN probing) against a single host."
                    ),
                    alternative_explanation=(
                        "Could be authorized port/firewall verification, service discovery, misconfigured "
                        "health checks, or asymmetric capture missing return SYN-ACK packets."
                    ),
                    unknown=(
                        "Authorization status, initiating process/user on the source host, and whether "
                        "any dropped SYN packets reached the destination or triggered upstream alerts."
                    ),
                    evidence=make_evidence(
                        pkts,
                        times,
                        fids,
                        {
                            "src_ip": src,
                            "dst_ip": dst,
                            "unique_dst_ports": len(ports),
                            "sample_ports": sample_ports,
                            "unanswered_flows": len(unanswered),
                            "total_flows": len(flows),
                            "unanswered_ratio": round(ratio, 3),
                            "tcp_flags_observed": "SYN (without ACK)",
                        },
                    ),
                    related_endpoints=eps,
                    time_window=build_time_window(min(times), max(times)),
                    limitations=list(self.spec.limitations),
                    false_positive_notes=list(self.spec.false_positives),
                    thresholds_used={
                        "syn_scan_min_ports": th.syn_scan_min_ports,
                        "syn_scan_min_unanswered_ratio": th.syn_scan_min_unanswered_ratio,
                    },
                    manual_labels=labels_for_ips(eps, ctx.manual_labels),
                )
            )
        return findings


class HorizontalScanRule(DetectionRule):
    spec = RuleSpec(
        rule_id="HORIZONTAL_SCAN",
        rule_name="Horizontal Host Scanning Behaviour",
        logic=(
            "Groups outbound TCP SYN flows by (initiator_ip, responder_port). Flags when the "
            "initiator contacts >= horizontal_scan_min_hosts unique destination IPs on the same "
            "port with unanswered ratio >= horizontal_scan_min_unanswered_ratio."
        ),
        required_observations=(
            "TCP SYN flows from a single initiator to multiple destinations on a shared port",
            "Response presence per flow",
        ),
        threshold_keys=("horizontal_scan_min_hosts", "horizontal_scan_min_unanswered_ratio"),
        evidence_fields=("flow_ids", "packet_numbers", "tcp.dstport", "unique_hosts", "unanswered_ratio"),
        limitations=(
            "Legitimate fleet monitoring and subnet discovery generate identical packet shapes.",
            "Cannot determine intent or whether the host was authorized to sweep the segment.",
        ),
        false_positives=(
            "NMS/Prometheus/monitoring pollers checking SSH/HTTP across many hosts.",
            "Internal asset inventory scanners or orchestration platforms.",
            "Client retry storms against an unavailable subnet or DNS round-robin pool.",
        ),
    )

    def evaluate(self, ctx: DetectionContext) -> list[StructuredFinding]:
        th = ctx.thresholds
        grouped: dict[tuple[str, int], list[FlowRecord]] = defaultdict(list)
        for f in ctx.flows:
            if (
                f.protocol == "TCP"
                and (f.tcp_flags_fwd & TCP_SYN)
                and not (f.tcp_flags_fwd & TCP_ACK and f.packets_fwd == 1)
                and f.responder_port is not None
            ):
                grouped[(f.initiator_ip, f.responder_port)].append(f)

        findings: list[StructuredFinding] = []
        for (src, port), flows in sorted(grouped.items()):
            hosts = sorted({f.responder_ip for f in flows})
            if len(hosts) < th.horizontal_scan_min_hosts:
                continue
            unanswered = [f for f in flows if f.unanswered_attempt or f.packets_rev == 0]
            ratio = len(unanswered) / len(flows)
            if ratio < th.horizontal_scan_min_unanswered_ratio:
                continue
            pkts = [p for f in flows for p in f.packet_numbers[:3]]
            times = [f.first_seen for f in flows] + [f.last_seen for f in flows]
            fids = [f.flow_id for f in flows]
            eps = [src] + hosts[:12]
            severity = "high" if len(hosts) >= th.horizontal_scan_min_hosts * 3 else "medium"
            conf = "high" if ratio >= 0.85 else "medium"

            findings.append(
                StructuredFinding(
                    finding_id=make_finding_id(self.spec.rule_id, f"{src}|:{port}|{len(hosts)}"),
                    rule_id=self.spec.rule_id,
                    rule_name=self.spec.rule_name,
                    title=f"Horizontal TCP/{port} sweep from {src} ({len(hosts)} hosts)",
                    severity=severity,
                    confidence=conf,
                    observation=(
                        f"Source {src} sent TCP SYN attempts to port {port} across {len(hosts)} "
                        f"distinct hosts (sample: {hosts[:8]}); {len(unanswered)}/{len(flows)} "
                        f"({ratio:.0%}) received no completed handshake."
                    ),
                    inference=(
                        "Pattern resembles horizontal host discovery/scanning targeting a single service port."
                    ),
                    alternative_explanation=(
                        "Could be monitoring/telemetry polling, scheduled inventory scanning, peer-to-peer "
                        "discovery, or a broken upstream firewall/route during normal client connections."
                    ),
                    unknown=(
                        "Whether the sweep is authorized, which application generated the packets, and "
                        "whether hosts outside the capture span were also contacted."
                    ),
                    evidence=make_evidence(
                        pkts,
                        times,
                        fids,
                        {
                            "src_ip": src,
                            "dst_port": port,
                            "unique_dst_hosts": len(hosts),
                            "sample_hosts": hosts[:15],
                            "unanswered_ratio": round(ratio, 3),
                        },
                    ),
                    related_endpoints=eps,
                    time_window=build_time_window(min(times), max(times)),
                    limitations=list(self.spec.limitations),
                    false_positive_notes=list(self.spec.false_positives),
                    thresholds_used={
                        "horizontal_scan_min_hosts": th.horizontal_scan_min_hosts,
                        "horizontal_scan_min_unanswered_ratio": th.horizontal_scan_min_unanswered_ratio,
                    },
                    manual_labels=labels_for_ips(eps, ctx.manual_labels),
                )
            )
        return findings
