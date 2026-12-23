"""SIGNATURE FEATURE: Network Behaviour Casebook.

Offline behavioural comparison engine comparing a reference capture (baseline.pcap)
against an investigation capture (incident.pcap).

Core engineering principles:
1. Never compare raw totals without accounting for duration, packet volume,
   sampling/truncation, display filter, and capture scope.
2. Run explicit compatibility safeguards first and downgrade confidence (or mark
   captures incompatible) when evidence is insufficient or incomparable.
3. Cover all 10 behavioural comparison dimensions.
4. Separate OBSERVATION, INFERENCE, ALTERNATIVE EXPLANATION, and UNKNOWN for
   every difference. A behavioural difference is NOT automatically an incident.
"""

from __future__ import annotations

import hashlib
import statistics
import uuid
from collections import defaultdict
from pathlib import Path
from typing import Any

from src import __ruleset_version__, __version__
from src.analysis.pipeline import analyze_pcap
from src.config.profiles import AnalysisProfile, resolve_profile
from src.models import (
    AnalysisResult,
    BehaviourComparisonResult,
    BehaviourDiffItem,
    FlowRecord,
    SafeguardCheck,
)
from src.utils.time_utils import epoch_to_iso, format_bytes, format_duration, utc_now_iso


def _diff_id(category: str, seed: str) -> str:
    digest = hashlib.sha256(f"{category}|{seed}".encode("utf-8")).hexdigest()[:10].upper()
    return f"DIF-{digest}"


def _window_for_flows(flows: list[FlowRecord], fallback_res: AnalysisResult) -> str:
    if flows:
        start = min(f.first_seen for f in flows)
        end = max(f.last_seen for f in flows)
        return f"{epoch_to_iso(start)} -> {epoch_to_iso(end)}"
    if fallback_res.metadata.first_timestamp is not None:
        return (
            f"{epoch_to_iso(fallback_res.metadata.first_timestamp)} -> "
            f"{epoch_to_iso(fallback_res.metadata.last_timestamp)}"
        )
    return "unknown"


def _effective_duration(res: AnalysisResult) -> float:
    return max(res.metadata.duration_seconds, 0.0)


def _evaluate_safeguards(
    base: AnalysisResult,
    inv: AnalysisResult,
    profile: AnalysisProfile,
) -> tuple[list[SafeguardCheck], bool, str, str]:
    """Check capture compatibility and return (safeguards, compatible, summary, max_confidence)."""
    th = profile.thresholds
    checks: list[SafeguardCheck] = []
    warnings = 0
    incompatible = False

    # 1. Packet volume floor
    b_pkts = base.metadata.ip_packet_count
    i_pkts = inv.metadata.ip_packet_count
    if b_pkts == 0 or i_pkts == 0:
        incompatible = True
        checks.append(
            SafeguardCheck(
                name="packet_volume",
                status="incompatible",
                detail="One or both captures contain zero analyzable IP packets.",
                metric=f"baseline={b_pkts}, incident={i_pkts}",
            )
        )
    elif min(b_pkts, i_pkts) < th.compare_min_packets:
        warnings += 1
        checks.append(
            SafeguardCheck(
                name="packet_volume",
                status="warning",
                detail=(
                    f"Low packet volume (< {th.compare_min_packets} packets); "
                    "proportions and rates have weak statistical stability."
                ),
                metric=f"baseline={b_pkts}, incident={i_pkts}",
            )
        )
    else:
        checks.append(
            SafeguardCheck(
                name="packet_volume",
                status="ok",
                detail="Both captures meet the minimum packet count floor.",
                metric=f"baseline={b_pkts}, incident={i_pkts}",
            )
        )

    # 2. Capture duration comparability
    b_dur = _effective_duration(base)
    i_dur = _effective_duration(inv)
    if b_dur == 0.0 or i_dur == 0.0:
        warnings += 1
        checks.append(
            SafeguardCheck(
                name="duration_ratio",
                status="warning",
                detail="One or both captures have ~0s duration (single timestamp); rate normalization is unreliable.",
                metric=f"baseline={format_duration(b_dur)}, incident={format_duration(i_dur)}",
            )
        )
    else:
        dur_ratio = max(b_dur, i_dur) / min(b_dur, i_dur)
        if dur_ratio > th.compare_max_duration_ratio:
            warnings += 1
            checks.append(
                SafeguardCheck(
                    name="duration_ratio",
                    status="warning",
                    detail=(
                        f"Capture durations differ by {dur_ratio:.1f}x (> {th.compare_max_duration_ratio:.1f}x). "
                        "Differences are rate-normalized, but short captures may miss periodic traffic."
                    ),
                    metric=f"baseline={format_duration(b_dur)}, incident={format_duration(i_dur)} ({dur_ratio:.1f}x)",
                )
            )
        else:
            checks.append(
                SafeguardCheck(
                    name="duration_ratio",
                    status="ok",
                    detail="Capture durations are within the configured comparison window.",
                    metric=f"baseline={format_duration(b_dur)}, incident={format_duration(i_dur)} ({dur_ratio:.1f}x)",
                )
            )

    # 3. Link-layer type parity
    if (
        base.metadata.link_type is not None
        and inv.metadata.link_type is not None
        and base.metadata.link_type != inv.metadata.link_type
    ):
        warnings += 1
        checks.append(
            SafeguardCheck(
                name="link_type",
                status="warning",
                detail="Captures use different link-layer encapsulation types; header byte overhead may differ.",
                metric=f"baseline=DLT {base.metadata.link_type}, incident=DLT {inv.metadata.link_type}",
            )
        )
    else:
        checks.append(
            SafeguardCheck(
                name="link_type",
                status="ok",
                detail="Link-layer encapsulation matches or is uniform across backends.",
                metric=f"baseline={base.metadata.link_type}, incident={inv.metadata.link_type}",
            )
        )

    # 4. Snaplen / truncation check
    b_trunc = base.metadata.truncated_packets
    i_trunc = inv.metadata.truncated_packets
    if b_trunc > 0 or i_trunc > 0 or (
        base.metadata.snaplen is not None
        and inv.metadata.snaplen is not None
        and base.metadata.snaplen != inv.metadata.snaplen
    ):
        warnings += 1
        checks.append(
            SafeguardCheck(
                name="snaplen_truncation",
                status="warning",
                detail="Truncated packets or differing snaplen values detected; payload/DNS parsing may be incomplete.",
                metric=f"snaplen=({base.metadata.snaplen}, {inv.metadata.snaplen}), truncated=({b_trunc}, {i_trunc})",
            )
        )
    else:
        checks.append(
            SafeguardCheck(
                name="snaplen_truncation",
                status="ok",
                detail="No truncated packets or snaplen mismatches observed.",
                metric=f"snaplen=({base.metadata.snaplen}, {inv.metadata.snaplen})",
            )
        )

    # 5. Parsing backend parity
    if base.metadata.backend_name != inv.metadata.backend_name:
        incompatible = True
        checks.append(
            SafeguardCheck(
                name="backend_parity",
                status="incompatible",
                detail="Captures were parsed with different backends; protocol classification may not align.",
                metric=f"baseline={base.metadata.backend_name}, incident={inv.metadata.backend_name}",
            )
        )
    elif base.metadata.backend_is_limited:
        warnings += 1
        checks.append(
            SafeguardCheck(
                name="backend_parity",
                status="warning",
                detail=(
                    f"Both captures used limited fallback backend ({base.metadata.backend_name}); "
                    "install TShark for full L7 protocol comparison."
                ),
                metric=base.metadata.backend_name,
            )
        )
    else:
        checks.append(
            SafeguardCheck(
                name="backend_parity",
                status="ok",
                detail="Both captures were decoded with the same authoritative backend.",
                metric=base.metadata.backend_name,
            )
        )

    # 6. Capture scope (display filter / packet limit)
    if (base.metadata.display_filter or "") != (inv.metadata.display_filter or ""):
        warnings += 1
        checks.append(
            SafeguardCheck(
                name="display_filter_scope",
                status="warning",
                detail="Different display filters were applied to baseline and investigation captures.",
                metric=f"baseline='{base.metadata.display_filter or ''}', incident='{inv.metadata.display_filter or ''}'",
            )
        )
    elif base.metadata.limit_reached or inv.metadata.limit_reached:
        warnings += 1
        checks.append(
            SafeguardCheck(
                name="packet_limit_scope",
                status="warning",
                detail="Packet cap truncated one or both captures before EOF; results reflect a prefix sample.",
                metric=f"limit_reached=({base.metadata.limit_reached}, {inv.metadata.limit_reached})",
            )
        )
    else:
        checks.append(
            SafeguardCheck(
                name="capture_scope",
                status="ok",
                detail="Matching filter scope and full capture windows processed.",
                metric=f"filter='{base.metadata.display_filter or 'none'}'",
            )
        )

    # 7. Protocol overlap
    b_protos = set(base.protocol_counts)
    i_protos = set(inv.protocol_counts)
    if b_protos and i_protos and not (b_protos & i_protos):
        warnings += 1
        checks.append(
            SafeguardCheck(
                name="protocol_overlap",
                status="warning",
                detail="Zero protocol overlap between baseline and investigation captures; scope may differ.",
                metric=f"baseline={sorted(b_protos)}, incident={sorted(i_protos)}",
            )
        )
    else:
        checks.append(
            SafeguardCheck(
                name="protocol_overlap",
                status="ok",
                detail="Captures share observable network protocols.",
                metric=f"shared={sorted(b_protos & i_protos)}",
            )
        )

    if incompatible:
        return checks, False, "INCOMPATIBLE: Resolve safeguard failures before trusting behavioural diffs.", "low"
    if warnings >= 3:
        return checks, True, f"COMPARABLE WITH CAVEATS ({warnings} warnings): Confidence capped at low.", "low"
    if warnings > 0:
        return checks, True, f"COMPARABLE WITH {warnings} WARNING(S): Review caveats; confidence capped at medium.", "medium"
    return checks, True, "COMPATIBLE: All comparison safeguards passed.", "high"


def _cap_confidence(desired: str, cap: str) -> str:
    rank = {"low": 0, "medium": 1, "high": 2}
    return desired if rank.get(desired, 0) <= rank.get(cap, 0) else cap


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return ordered[idx]


def _repetition_map(res: AnalysisResult) -> dict[tuple[str, str, int | None, str], list[FlowRecord]]:
    groups: dict[tuple[str, str, int | None, str], list[FlowRecord]] = defaultdict(list)
    for f in res.flows:
        groups[(f.initiator_ip, f.responder_ip, f.responder_port, f.protocol)].append(f)
    return groups


def _beacon_cv(flows: list[FlowRecord]) -> tuple[float, float] | None:
    ordered = sorted(flows, key=lambda f: f.first_seen)
    deltas = [
        ordered[i].first_seen - ordered[i - 1].first_seen
        for i in range(1, len(ordered))
        if ordered[i].first_seen > ordered[i - 1].first_seen
    ]
    if len(deltas) < 3:
        return None
    mean_v = statistics.fmean(deltas)
    if mean_v <= 0:
        return None
    cv = statistics.pstdev(deltas) / mean_v
    return mean_v, cv


def compare_analyses(
    baseline: AnalysisResult,
    investigation: AnalysisResult,
    profile: AnalysisProfile | None = None,
) -> BehaviourComparisonResult:
    """Compare two AnalysisResult objects across all 10 Network Behaviour Casebook dimensions."""
    active_profile = profile or resolve_profile("baseline-comparison")
    th = active_profile.thresholds
    safeguards, compatible, compat_summary, conf_cap = _evaluate_safeguards(
        baseline, investigation, active_profile
    )
    diffs: list[BehaviourDiffItem] = []

    b_dur = _effective_duration(baseline)
    i_dur = _effective_duration(investigation)
    b_pkts = max(0, baseline.metadata.ip_packet_count)
    i_pkts = max(0, investigation.metadata.ip_packet_count)
    b_bytes = baseline.metadata.total_wire_bytes
    i_bytes = investigation.metadata.total_wire_bytes
    b_eps = {e.ip: e for e in baseline.endpoints}
    i_eps = {e.ip: e for e in investigation.endpoints}
    global_window = _window_for_flows(investigation.flows, investigation)

    # 1. Newly observed communication endpoints
    new_ips = sorted(set(i_eps) - set(b_eps))
    if new_ips:
        rel_flows = [f for f in investigation.flows if f.initiator_ip in new_ips or f.responder_ip in new_ips]
        inv_refs = [p for f in rel_flows[:20] for p in f.packet_numbers[:3]][:50]
        fids = [f.flow_id for f in rel_flows[:30]]
        labeled = [f"{ip} ({i_eps[ip].manual_label})" if i_eps[ip].manual_label else ip for ip in new_ips[:10]]
        sev = "medium" if len(new_ips) >= 5 else "low"
        conf = _cap_confidence("medium" if b_pkts >= th.compare_min_packets else "low", conf_cap)
        diffs.append(
            BehaviourDiffItem(
                diff_id=_diff_id("new_endpoints", "|".join(new_ips[:10])),
                category="new_endpoints",
                title=f"{len(new_ips)} newly observed endpoint(s) not present in baseline",
                severity=sev,
                confidence=conf,
                baseline_observation=f"{len(b_eps)} unique endpoint(s) observed in baseline.",
                investigation_observation=f"{len(i_eps)} unique endpoint(s); {len(new_ips)} new: {', '.join(labeled)}.",
                measured_difference=f"+{len(new_ips)} new IP(s) ({len(i_eps) - len(b_eps):+d} net count change).",
                time_window=_window_for_flows(rel_flows, investigation),
                related_endpoints=new_ips[:20],
                baseline_packet_refs=[],
                investigation_packet_refs=inv_refs,
                flow_ids=fids,
                observation=(
                    f"Investigation capture observed {len(new_ips)} IP address(es) absent from baseline: "
                    f"{', '.join(labeled)}."
                ),
                inference="New peers may reflect new services, cloud/CDN IP rotation, newly active hosts, or unexpected remote contacts.",
                alternative_explanation="CDNs, DNS round-robin, DHCP lease changes, OS updates, or normal browsing regularly introduce new IPs.",
                unknown="Whether these IPs appeared in traffic outside the baseline capture window or belong to approved infrastructure.",
                explanation="Compares distinct observed IP sets; flags endpoints present only in the investigation capture.",
                possible_benign_explanations=[
                    "Cloud/CDN IP churn for already-approved domains.",
                    "Software updates or normal user browsing.",
                    "Short baseline window that did not capture routine periodic hosts.",
                ],
            )
        )

    # 2. Newly observed destination ports
    b_ports = set(baseline.port_counts)
    i_ports = set(investigation.port_counts)
    new_ports = sorted(i_ports - b_ports)
    if new_ports:
        port_flows = [f for f in investigation.flows if f.responder_port in new_ports]
        inv_refs = [p for f in port_flows[:20] for p in f.packet_numbers[:3]][:50]
        fids = [f.flow_id for f in port_flows[:30]]
        eps = sorted({f.responder_ip for f in port_flows} | {f.initiator_ip for f in port_flows})[:15]
        sev = "medium" if len(new_ports) >= 8 else "low"
        conf = _cap_confidence("medium", conf_cap)
        diffs.append(
            BehaviourDiffItem(
                diff_id=_diff_id("new_ports", ",".join(str(p) for p in new_ports[:15])),
                category="new_destination_ports",
                title=f"{len(new_ports)} newly observed destination port(s)",
                severity=sev,
                confidence=conf,
                baseline_observation=f"{len(b_ports)} distinct destination port(s): {sorted(b_ports)[:15]}.",
                investigation_observation=f"New destination port(s) observed: {new_ports[:20]}.",
                measured_difference=f"+{len(new_ports)} destination port(s) absent from baseline.",
                time_window=_window_for_flows(port_flows, investigation),
                related_endpoints=eps,
                baseline_packet_refs=[],
                investigation_packet_refs=inv_refs,
                flow_ids=fids,
                observation=f"Destination port(s) {new_ports[:20]} appeared in the investigation capture but never in baseline.",
                inference="New destination ports may represent newly started services, ephemeral return traffic, or port probing.",
                alternative_explanation="Ephemeral ports on active protocols, new developer tools, VPNs, or routine app upgrades open new ports.",
                unknown="Whether the remote ports accepted connections or reflect authorized services.",
                explanation="Compares unique destination port sets across captures.",
                possible_benign_explanations=[
                    "New legitimate application or update.",
                    "Ephemeral client/server ports not seen in the baseline window.",
                    "Authorized network testing.",
                ],
            )
        )

    # 3. Changes in protocol distribution (percentage-point normalized)
    if b_pkts > 0 and i_pkts > 0:
        all_protos = sorted(set(baseline.protocol_counts) | set(investigation.protocol_counts))
        shifts: list[tuple[str, float, float, float]] = []
        for proto in all_protos:
            b_pct = (baseline.protocol_counts.get(proto, 0) / b_pkts) * 100.0
            i_pct = (investigation.protocol_counts.get(proto, 0) / i_pkts) * 100.0
            delta_pp = i_pct - b_pct
            if abs(delta_pp) >= th.compare_proto_shift_pp:
                shifts.append((proto, b_pct, i_pct, delta_pp))
        if shifts:
            shifts.sort(key=lambda x: -abs(x[3]))
            desc_parts = [f"{p}: {b:.1f}% -> {i:.1f}% ({d:+.1f} pp)" for p, b, i, d in shifts]
            top_proto = shifts[0][0]
            rel_flows = [f for f in investigation.flows if f.protocol == top_proto or top_proto in f.app_protocols]
            inv_refs = [p for f in rel_flows[:15] for p in f.packet_numbers[:3]][:40]
            base_flows = [f for f in baseline.flows if f.protocol == top_proto or top_proto in f.app_protocols]
            base_refs = [p for f in base_flows[:15] for p in f.packet_numbers[:3]][:40]
            conf = _cap_confidence("high" if min(b_pkts, i_pkts) >= 50 else "medium", conf_cap)
            diffs.append(
                BehaviourDiffItem(
                    diff_id=_diff_id("protocol_shift", "|".join(s[0] for s in shifts)),
                    category="protocol_distribution",
                    title=f"Protocol distribution shifted ({len(shifts)} protocol(s) >= {th.compare_proto_shift_pp:.1f} pp)",
                    severity="low" if abs(shifts[0][3]) < 30 else "medium",
                    confidence=conf,
                    baseline_observation=", ".join(f"{p} {b:.1f}%" for p, b, _, _ in shifts),
                    investigation_observation=", ".join(f"{p} {i:.1f}%" for p, _, i, _ in shifts),
                    measured_difference="; ".join(desc_parts),
                    time_window=_window_for_flows(rel_flows, investigation),
                    related_endpoints=sorted({f.initiator_ip for f in rel_flows[:10]} | {f.responder_ip for f in rel_flows[:10]})[:15],
                    baseline_packet_refs=base_refs,
                    investigation_packet_refs=inv_refs,
                    flow_ids=[f.flow_id for f in rel_flows[:20]],
                    observation=f"Share of packets shifted across {len(shifts)} protocol(s): {'; '.join(desc_parts)}.",
                    inference="Normalized traffic mix changed substantially between the two capture windows.",
                    alternative_explanation="A short file download, video call, or DNS burst easily shifts percentage shares when total capture volume is modest.",
                    unknown="Whether the shift reflects a sustained behavioural change or a brief transient workload.",
                    explanation="Compares packet proportions (percentage points) rather than raw counts so different capture lengths stay comparable.",
                    possible_benign_explanations=[
                        "Different user activity during the investigation window.",
                        "Single bursty workload (backup/update) dominating a short capture.",
                    ],
                )
            )

    # 4. Changes in communication frequency (flows/sec & packets/sec normalized)
    if b_dur > 0 and i_dur > 0:
        b_fps = len(baseline.flows) / b_dur
        i_fps = len(investigation.flows) / i_dur
        b_pps = baseline.packet_rate_per_sec
        i_pps = investigation.packet_rate_per_sec
        flow_factor = (i_fps / b_fps) if b_fps > 0 else float("inf")
        pkt_factor = (i_pps / b_pps) if b_pps > 0 else float("inf")
        if (
            (b_fps > 0 and flow_factor >= th.compare_rate_change_factor and (i_fps - b_fps) >= th.compare_min_rate_delta)
            or (b_fps > 0 and (b_fps / max(i_fps, 1e-9)) >= th.compare_rate_change_factor and (b_fps - i_fps) >= th.compare_min_rate_delta)
            or (b_pps > 0 and pkt_factor >= th.compare_rate_change_factor and (i_pps - b_pps) >= th.compare_min_rate_delta)
        ):
            conf = _cap_confidence("medium", conf_cap)
            sev = "medium" if pkt_factor >= th.compare_rate_change_factor * 2 or flow_factor >= th.compare_rate_change_factor * 2 else "low"
            diffs.append(
                BehaviourDiffItem(
                    diff_id=_diff_id("comm_frequency", f"{b_pps:.2f}|{i_pps:.2f}"),
                    category="communication_frequency",
                    title="Normalized communication rate changed significantly",
                    severity=sev,
                    confidence=conf,
                    baseline_observation=f"{b_pps:.2f} pkts/s, {b_fps:.2f} flows/s over {format_duration(b_dur)}.",
                    investigation_observation=f"{i_pps:.2f} pkts/s, {i_fps:.2f} flows/s over {format_duration(i_dur)}.",
                    measured_difference=(
                        f"Packet rate: {pkt_factor:.2f}x ({i_pps - b_pps:+.2f} pkts/s); "
                        f"Flow rate: {flow_factor:.2f}x ({i_fps - b_fps:+.2f} flows/s)."
                    ),
                    time_window=global_window,
                    related_endpoints=[e.ip for e in investigation.endpoints[:10]],
                    baseline_packet_refs=[p for f in baseline.flows[:5] for p in f.packet_numbers[:3]],
                    investigation_packet_refs=[p for f in investigation.flows[:5] for p in f.packet_numbers[:3]],
                    flow_ids=[f.flow_id for f in investigation.flows[:15]],
                    observation=(
                        f"Duration-normalized rate moved from {b_pps:.2f} pkts/s ({b_fps:.2f} flows/s) "
                        f"to {i_pps:.2f} pkts/s ({i_fps:.2f} flows/s)."
                    ),
                    inference="Connection/packet churn changed meaningfully per unit time.",
                    alternative_explanation="Peak work hours, package installations, automated CI builds, or short burst windows raise rates naturally.",
                    unknown="Long-term diurnal variance of this network segment (a single baseline may not capture normal peaks).",
                    explanation="Normalizes flow and packet counts by observed capture duration before calculating rate ratios.",
                    possible_benign_explanations=[
                        "Busy user/application activity compared to an idle baseline.",
                        "Scheduled backups, updates, or test runs.",
                    ],
                )
            )

    # 5. Changes in outbound and inbound traffic patterns
    b_io_total = baseline.inbound_bytes + baseline.outbound_bytes
    i_io_total = investigation.inbound_bytes + investigation.outbound_bytes
    if b_io_total > 0 and i_io_total > 0:
        b_out_share = (baseline.outbound_bytes / b_io_total) * 100.0
        i_out_share = (investigation.outbound_bytes / i_io_total) * 100.0
        share_delta = i_out_share - b_out_share
        b_out_rate = (baseline.outbound_bytes / b_dur) if b_dur > 0 else float(baseline.outbound_bytes)
        i_out_rate = (investigation.outbound_bytes / i_dur) if i_dur > 0 else float(investigation.outbound_bytes)
        if abs(share_delta) >= 15.0 or (b_out_rate > 0 and i_out_rate / b_out_rate >= th.compare_volume_change_factor):
            sev = "medium" if share_delta >= 25.0 else "low"
            conf = _cap_confidence("medium", conf_cap)
            diffs.append(
                BehaviourDiffItem(
                    diff_id=_diff_id("direction_pattern", f"{b_out_share:.1f}|{i_out_share:.1f}"),
                    category="inbound_outbound_pattern",
                    title=f"Outbound/inbound balance shifted ({b_out_share:.1f}% -> {i_out_share:.1f}% outbound)",
                    severity=sev,
                    confidence=conf,
                    baseline_observation=(
                        f"Outbound: {format_bytes(baseline.outbound_bytes)} ({b_out_share:.1f}%), "
                        f"Inbound: {format_bytes(baseline.inbound_bytes)} ({100 - b_out_share:.1f}%)."
                    ),
                    investigation_observation=(
                        f"Outbound: {format_bytes(investigation.outbound_bytes)} ({i_out_share:.1f}%), "
                        f"Inbound: {format_bytes(investigation.inbound_bytes)} ({100 - i_out_share:.1f}%)."
                    ),
                    measured_difference=(
                        f"Outbound share delta: {share_delta:+.1f} pp; "
                        f"Outbound rate: {b_out_rate:.0f} -> {i_out_rate:.0f} B/s."
                    ),
                    time_window=global_window,
                    related_endpoints=[e.ip for e in investigation.endpoints[:10]],
                    baseline_packet_refs=[],
                    investigation_packet_refs=[p for f in investigation.flows[:8] for p in f.packet_numbers[:3]][:30],
                    flow_ids=[f.flow_id for f in sorted(investigation.flows, key=lambda x: -x.bytes_fwd)[:10]],
                    observation=(
                        f"Share of RFC1918/private<->public outbound bytes shifted by {share_delta:+.1f} percentage points "
                        f"and outbound throughput changed from {b_out_rate:.0f} B/s to {i_out_rate:.0f} B/s."
                    ),
                    inference="Traffic directionality changed relative to the baseline capture.",
                    alternative_explanation="Uploading files, Git pushes, cloud sync, video calls, or switching from browsing to backup tasks shifts outbound share.",
                    unknown="Content of transferred data; byte shifts alone cannot establish exfiltration.",
                    explanation="Evaluates private<->public byte ratios and normalized bytes/sec.",
                    possible_benign_explanations=[
                        "Cloud backup or file upload.",
                        "Video conferencing / screen sharing.",
                        "Developer pushing commits or container images.",
                    ],
                )
            )

    # 6. Newly observed DNS domains
    b_domains = {d.domain for d in baseline.dns_summary.domains}
    i_domains_map = {d.domain: d for d in investigation.dns_summary.domains}
    new_domains = sorted(set(i_domains_map) - b_domains)
    if new_domains:
        dom_objs = [i_domains_map[name] for name in new_domains]
        inv_refs = [p for d in dom_objs[:20] for p in d.packet_numbers[:3]][:50]
        clients = sorted({c for d in dom_objs for c in d.clients})[:15]
        high_ent = [d.domain for d in dom_objs if d.shannon_entropy >= th.dns_entropy_threshold]
        sev = "medium" if high_ent or len(new_domains) >= 10 else "low"
        conf = _cap_confidence("medium", conf_cap)
        diffs.append(
            BehaviourDiffItem(
                diff_id=_diff_id("new_dns_domains", "|".join(new_domains[:10])),
                category="new_dns_domains",
                title=f"{len(new_domains)} newly observed DNS domain(s)",
                severity=sev,
                confidence=conf,
                baseline_observation=f"{len(b_domains)} unique DNS domain(s) queried in baseline.",
                investigation_observation=(
                    f"{len(new_domains)} new domain(s): {', '.join(new_domains[:10])}"
                    + (f" (high-entropy subset: {high_ent[:5]})" if high_ent else "")
                ),
                measured_difference=f"+{len(new_domains)} new queried domain(s).",
                time_window=global_window,
                related_endpoints=clients,
                baseline_packet_refs=[],
                investigation_packet_refs=inv_refs,
                flow_ids=[],
                observation=f"DNS queries targeted {len(new_domains)} domain(s) absent from baseline: {', '.join(new_domains[:10])}.",
                inference="Endpoints resolved previously unseen names; review any high-entropy or unexpected domains.",
                alternative_explanation="Normal browsing, CDN rotation, app updates, or short baseline capture windows introduce new domains.",
                unknown="Domain ownership/reputation (no external lookups are performed) and encrypted DoH/DoT queries.",
                explanation="Set difference of normalized DNS query names between baseline and investigation captures.",
                possible_benign_explanations=[
                    "New websites, SaaS endpoints, or software updates.",
                    "CDN/telemetry subdomains rotating across sessions.",
                ],
            )
        )

    # 7. Changes in DNS response behaviour (NXDOMAIN / SERVFAIL / unanswered ratios)
    b_dns = baseline.dns_summary
    i_dns = investigation.dns_summary
    if b_dns.total_queries > 0 or i_dns.total_queries > 0:
        b_nxd_pct = b_dns.nxdomain_ratio * 100.0
        i_nxd_pct = i_dns.nxdomain_ratio * 100.0
        nxd_delta = i_nxd_pct - b_nxd_pct
        b_sf_pct = (b_dns.servfail_total / max(1, b_dns.total_responses)) * 100.0 if b_dns.total_responses else 0.0
        i_sf_pct = (i_dns.servfail_total / max(1, i_dns.total_responses)) * 100.0 if i_dns.total_responses else 0.0
        sf_delta = i_sf_pct - b_sf_pct
        b_un_pct = (b_dns.unanswered_queries / max(1, b_dns.total_queries)) * 100.0 if b_dns.total_queries else 0.0
        i_un_pct = (i_dns.unanswered_queries / max(1, i_dns.total_queries)) * 100.0 if i_dns.total_queries else 0.0
        un_delta = i_un_pct - b_un_pct

        if abs(nxd_delta) >= 10.0 or abs(sf_delta) >= 10.0 or abs(un_delta) >= 20.0:
            nxd_doms = [d for d in i_dns.domains if d.nxdomain_count > 0 or d.servfail_count > 0]
            inv_refs = [p for d in nxd_doms[:10] for p in d.packet_numbers[:3]][:40]
            sev = "medium" if nxd_delta >= 20.0 or sf_delta >= 20.0 else "low"
            conf = _cap_confidence("medium" if min(b_dns.total_queries, i_dns.total_queries) >= 5 else "low", conf_cap)
            diffs.append(
                BehaviourDiffItem(
                    diff_id=_diff_id("dns_response_change", f"{nxd_delta:.1f}|{sf_delta:.1f}|{un_delta:.1f}"),
                    category="dns_response_behaviour",
                    title="DNS response behaviour changed (NXDOMAIN / SERVFAIL / unanswered ratio)",
                    severity=sev,
                    confidence=conf,
                    baseline_observation=(
                        f"NXDOMAIN {b_nxd_pct:.1f}%, SERVFAIL {b_sf_pct:.1f}%, unanswered {b_un_pct:.1f}% "
                        f"({b_dns.total_queries} queries / {b_dns.total_responses} responses)."
                    ),
                    investigation_observation=(
                        f"NXDOMAIN {i_nxd_pct:.1f}%, SERVFAIL {i_sf_pct:.1f}%, unanswered {i_un_pct:.1f}% "
                        f"({i_dns.total_queries} queries / {i_dns.total_responses} responses)."
                    ),
                    measured_difference=(
                        f"NXDOMAIN {nxd_delta:+.1f} pp, SERVFAIL {sf_delta:+.1f} pp, unanswered {un_delta:+.1f} pp."
                    ),
                    time_window=global_window,
                    related_endpoints=sorted(set(i_dns.dns_servers) | {c for d in nxd_doms for c in d.clients[:5]})[:15],
                    baseline_packet_refs=[],
                    investigation_packet_refs=inv_refs,
                    flow_ids=[],
                    observation=(
                        f"DNS error/unanswered ratios changed: NXDOMAIN {b_nxd_pct:.1f}%->{i_nxd_pct:.1f}%, "
                        f"SERVFAIL {b_sf_pct:.1f}%->{i_sf_pct:.1f}%, unanswered {b_un_pct:.1f}%->{i_un_pct:.1f}%."
                    ),
                    inference="Resolution reliability or domain validity shifted; elevated NXDOMAIN can reflect misconfiguration, sinkholing, or DGA-like lookups.",
                    alternative_explanation="Upstream DNS outage, Wi-Fi drop, typoed domains, search-suffix probing, or DNS ad-blockers change RCODE mixes.",
                    unknown="Resolver internal logs and whether queries were intentionally blocked by policy.",
                    explanation="Compares DNS response ratios normalized over each capture's query/response counts.",
                    possible_benign_explanations=[
                        "Temporary DNS resolver instability or packet loss.",
                        "Ad/tracker sinkhole returning NXDOMAIN.",
                        "Decommissioned internal hostname still polled by a service.",
                    ],
                )
            )

    # 8. Changes in connection durations (median & p90)
    b_durs = [f.duration_seconds for f in baseline.flows if f.total_packets >= 2]
    i_durs = [f.duration_seconds for f in investigation.flows if f.total_packets >= 2]
    if b_durs and i_durs:
        b_med = statistics.median(b_durs)
        i_med = statistics.median(i_durs)
        b_p90 = _percentile(b_durs, 90)
        i_p90 = _percentile(i_durs, 90)
        p90_ratio = (i_p90 / b_p90) if b_p90 > 0.01 else (i_p90 / 0.01 if i_p90 > 1.0 else 1.0)
        med_ratio = (i_med / b_med) if b_med > 0.01 else (i_med / 0.01 if i_med > 1.0 else 1.0)
        if (
            (p90_ratio >= th.compare_duration_change_factor and i_p90 >= 1.0)
            or (b_p90 >= 1.0 and i_p90 > 0 and (b_p90 / i_p90) >= th.compare_duration_change_factor)
            or (med_ratio >= th.compare_duration_change_factor and i_med >= 1.0)
        ):
            longest = sorted(investigation.flows, key=lambda f: -f.duration_seconds)[:10]
            conf = _cap_confidence("medium", conf_cap)
            diffs.append(
                BehaviourDiffItem(
                    diff_id=_diff_id("conn_durations", f"{b_p90:.2f}|{i_p90:.2f}"),
                    category="connection_durations",
                    title="Flow duration profile shifted significantly",
                    severity="low",
                    confidence=conf,
                    baseline_observation=f"Median {format_duration(b_med)}, P90 {format_duration(b_p90)} ({len(b_durs)} multi-pkt flows).",
                    investigation_observation=f"Median {format_duration(i_med)}, P90 {format_duration(i_p90)} ({len(i_durs)} multi-pkt flows).",
                    measured_difference=f"P90 delta: {i_p90 - b_p90:+.2f}s ({p90_ratio:.2f}x); Median delta: {i_med - b_med:+.2f}s.",
                    time_window=_window_for_flows(longest, investigation),
                    related_endpoints=sorted({f.initiator_ip for f in longest} | {f.responder_ip for f in longest})[:15],
                    baseline_packet_refs=[],
                    investigation_packet_refs=[p for f in longest for p in f.packet_numbers[:3]][:30],
                    flow_ids=[f.flow_id for f in longest],
                    observation=f"P90 flow duration moved from {format_duration(b_p90)} to {format_duration(i_p90)} (median {format_duration(b_med)} -> {format_duration(i_med)}).",
                    inference="Connections stayed open longer or ended much faster than in baseline.",
                    alternative_explanation="Persistent HTTP/2, SSH, WebSocket, VPN, or larger capture duration naturally extends observable P90 flow duration.",
                    unknown="Whether flows remained active with application data or merely idle between keep-alives.",
                    explanation="Compares multi-packet flow duration percentiles rather than raw single-packet counts.",
                    possible_benign_explanations=[
                        "Longer capture window allowing flows to run longer.",
                        "Persistent SSH, streaming, or VPN sessions.",
                    ],
                )
            )

    # 9. Repeated communication patterns (newly repeating tuples / periodic patterns)
    b_rep = _repetition_map(baseline)
    i_rep = _repetition_map(investigation)
    new_repeats: list[tuple[tuple[str, str, int | None, str], list[FlowRecord], tuple[float, float] | None]] = []
    for key, flows in i_rep.items():
        base_count = len(b_rep.get(key, []))
        if len(flows) >= max(4, th.repeated_conn_min_attempts - 1) and len(flows) > base_count * 2:
            new_repeats.append((key, flows, _beacon_cv(flows)))
    if new_repeats:
        new_repeats.sort(key=lambda x: -len(x[1]))
        top_key, top_flows, top_beacon = new_repeats[0]
        src, dst, port, proto = top_key
        beacon_note = (
            f" (periodic mean={top_beacon[0]:.1f}s, CV={top_beacon[1]:.2f})"
            if top_beacon is not None and top_beacon[1] <= 0.25
            else ""
        )
        inv_refs = [p for _, flist, _ in new_repeats[:5] for f in flist[:6] for p in f.packet_numbers[:2]][:40]
        fids = [f.flow_id for _, flist, _ in new_repeats[:5] for f in flist[:8]][:30]
        eps = sorted({k[0] for k, _, _ in new_repeats[:6]} | {k[1] for k, _, _ in new_repeats[:6]})[:15]
        sev = "medium" if (top_beacon is not None and top_beacon[1] <= 0.20) else "low"
        conf = _cap_confidence("medium", conf_cap)
        diffs.append(
            BehaviourDiffItem(
                diff_id=_diff_id("repeated_patterns", f"{src}->{dst}:{port}|{len(new_repeats)}"),
                category="repeated_patterns",
                title=f"{len(new_repeats)} newly repeating communication pattern(s){beacon_note}",
                severity=sev,
                confidence=conf,
                baseline_observation=f"Top tuple {src}->{dst}:{port}/{proto} appeared {len(b_rep.get(top_key, []))} time(s) in baseline.",
                investigation_observation=f"Top tuple {src}->{dst}:{port}/{proto} appeared {len(top_flows)} time(s){beacon_note}.",
                measured_difference=f"{len(new_repeats)} tuple(s) more than doubled session repetition vs baseline.",
                time_window=_window_for_flows(top_flows, investigation),
                related_endpoints=eps,
                baseline_packet_refs=[p for f in b_rep.get(top_key, [])[:5] for p in f.packet_numbers[:2]],
                investigation_packet_refs=inv_refs,
                flow_ids=fids,
                observation=f"Repeated {proto} connections emerged between {src} and {dst}:{port} ({len(top_flows)} vs {len(b_rep.get(top_key, []))} sessions){beacon_note}.",
                inference="New repetitive or periodic session cadence may indicate automated polling, retry loops, or beacon-like behaviour.",
                alternative_explanation="Newly started monitoring agents, update checkers, broken services retrying connections, or chat/email pollers.",
                unknown="Process identity and encrypted payload semantics.",
                explanation="Compares per-tuple flow counts and checks inter-arrival variance (CV) for periodicity.",
                possible_benign_explanations=[
                    "Application retry loop during transient outage.",
                    "Monitoring agent, telemetry, or scheduled sync.",
                ],
            )
        )

    # 10. Unusual traffic volume changes (normalized bytes/sec)
    if b_dur > 0 and i_dur > 0 and b_bytes > 0:
        b_bps = baseline.bytes_per_sec
        i_bps = investigation.bytes_per_sec
        vol_ratio = (i_bps / b_bps) if b_bps > 0 else float("inf")
        if vol_ratio >= th.compare_volume_change_factor or (i_bps > 0 and b_bps / i_bps >= th.compare_volume_change_factor):
            top_eps = [e.ip for e in investigation.endpoints[:8]]
            top_flows = sorted(investigation.flows, key=lambda f: -f.total_bytes)[:10]
            conf = _cap_confidence("medium", conf_cap)
            sev = "medium" if vol_ratio >= th.compare_volume_change_factor * 2 else "low"
            diffs.append(
                BehaviourDiffItem(
                    diff_id=_diff_id("traffic_volume", f"{b_bps:.0f}|{i_bps:.0f}"),
                    category="traffic_volume",
                    title=f"Normalized traffic volume changed {vol_ratio:.2f}x",
                    severity=sev,
                    confidence=conf,
                    baseline_observation=f"{format_bytes(b_bytes)} total ({b_bps:.0f} B/s over {format_duration(b_dur)}).",
                    investigation_observation=f"{format_bytes(i_bytes)} total ({i_bps:.0f} B/s over {format_duration(i_dur)}).",
                    measured_difference=f"{vol_ratio:.2f}x bytes/sec ({i_bps - b_bps:+.0f} B/s delta).",
                    time_window=_window_for_flows(top_flows, investigation),
                    related_endpoints=top_eps,
                    baseline_packet_refs=[p for f in baseline.flows[:5] for p in f.packet_numbers[:2]],
                    investigation_packet_refs=[p for f in top_flows for p in f.packet_numbers[:3]][:30],
                    flow_ids=[f.flow_id for f in top_flows],
                    observation=f"Average throughput shifted from {b_bps:.0f} B/s to {i_bps:.0f} B/s ({vol_ratio:.2f}x).",
                    inference="Network data transfer intensity changed significantly per unit time.",
                    alternative_explanation="OS updates, video streaming, cloud backup, or large artifact downloads easily multiply bytes/sec.",
                    unknown="Content of transferred payloads and whether the spike represents expected scheduled activity.",
                    explanation="Normalizes total wire bytes by capture duration before comparing ratios.",
                    possible_benign_explanations=[
                        "Large file download/upload or software update.",
                        "Media streaming or screen-sharing session.",
                    ],
                )
            )

    sev_rank = {"high": 0, "medium": 1, "low": 2, "info": 3}
    diffs.sort(key=lambda d: (sev_rank.get(d.severity, 9), d.category, d.diff_id))

    summary_stats: dict[str, Any] = {
        "baseline_packets": b_pkts,
        "investigation_packets": i_pkts,
        "baseline_duration_sec": round(b_dur, 3),
        "investigation_duration_sec": round(i_dur, 3),
        "baseline_flows": len(baseline.flows),
        "investigation_flows": len(investigation.flows),
        "baseline_bytes": b_bytes,
        "investigation_bytes": i_bytes,
        "baseline_bytes_per_sec": baseline.bytes_per_sec,
        "investigation_bytes_per_sec": investigation.bytes_per_sec,
        "baseline_pkt_rate": baseline.packet_rate_per_sec,
        "investigation_pkt_rate": investigation.packet_rate_per_sec,
        "new_endpoints_count": len(new_ips),
        "new_ports_count": len(new_ports),
        "new_dns_domains_count": len(new_domains),
        "total_diffs": len(diffs),
        "confidence_cap": conf_cap,
    }

    all_warnings = list(dict.fromkeys(baseline.warnings + investigation.warnings))
    if not compatible:
        all_warnings.append("Comparison marked INCOMPATIBLE by safeguards; interpret diffs cautiously.")

    return BehaviourComparisonResult(
        comparison_id=f"CMP-{uuid.uuid4().hex[:8].upper()}",
        baseline_meta=baseline.metadata,
        investigation_meta=investigation.metadata,
        safeguards=safeguards,
        compatible=compatible,
        compatibility_summary=compat_summary,
        diffs=diffs,
        summary_stats=summary_stats,
        created_at=utc_now_iso(),
        tool_version=__version__,
        ruleset_version=__ruleset_version__,
        profile_name=active_profile.name,
        warnings=all_warnings,
    )


def compare_pcaps(
    baseline_path: Path | str,
    investigation_path: Path | str,
    profile: AnalysisProfile | str | None = None,
    backend_pref: str = "auto",
    display_filter: str | None = None,
    max_packets: int | None = None,
    manual_labels: dict[str, dict[str, str]] | None = None,
) -> tuple[BehaviourComparisonResult, AnalysisResult, AnalysisResult]:
    """Run full pipeline on baseline and investigation captures and compare behaviours."""
    active_profile = (
        resolve_profile(profile)
        if isinstance(profile, str)
        else (profile or resolve_profile("baseline-comparison"))
    )
    base_res = analyze_pcap(
        baseline_path,
        profile=active_profile,
        backend_pref=backend_pref,
        display_filter=display_filter,
        max_packets=max_packets,
        manual_labels=manual_labels,
    )
    inv_res = analyze_pcap(
        investigation_path,
        profile=active_profile,
        backend_pref=backend_pref,
        display_filter=display_filter,
        max_packets=max_packets,
        manual_labels=manual_labels,
    )
    comp = compare_analyses(base_res, inv_res, profile=active_profile)
    return comp, base_res, inv_res
