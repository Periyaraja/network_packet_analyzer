"""Core data models shared across parsing, flow analysis, comparison, detection, and UI.

Every investigative output separates:
- OBSERVATION: directly evidenced by packets.
- INFERENCE: plausible technical interpretation of the observation.
- ALTERNATIVE EXPLANATION: benign/legitimate activity that can look similar.
- UNKNOWN: what cannot be determined from the available capture.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

# TCP flag bitmasks (RFC 9293)
TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20
TCP_ECE = 0x40
TCP_CWR = 0x80

_FLAG_NAMES = (
    (TCP_FIN, "F"),
    (TCP_SYN, "S"),
    (TCP_RST, "R"),
    (TCP_PSH, "P"),
    (TCP_ACK, "A"),
    (TCP_URG, "U"),
    (TCP_ECE, "E"),
    (TCP_CWR, "C"),
)


def format_tcp_flags(mask: int) -> str:
    """Format a TCP flag bitmask in deterministic compact notation (e.g. 'SA', 'PA')."""
    if mask <= 0:
        return ""
    return "".join(char for bit, char in _FLAG_NAMES if mask & bit)


def parse_tcp_flags_str(value: str | int | None) -> int:
    """Parse either a hex/int TCP flag value (from TShark) or flag letters into a bitmask."""
    if value is None or value == "":
        return 0
    if isinstance(value, int):
        return value & 0xFF
    text = str(value).strip()
    if not text:
        return 0
    if text.lower().startswith("0x"):
        try:
            return int(text, 16) & 0xFF
        except ValueError:
            return 0
    if text.isdigit():
        return int(text) & 0xFF
    mask = 0
    mapping = {char: bit for bit, char in _FLAG_NAMES}
    for ch in text.upper():
        mask |= mapping.get(ch, 0)
    return mask


DNS_RCODE_NAMES: dict[int, str] = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}


@dataclass(slots=True)
class PacketRecord:
    """Normalized packet representation extracted by TShark, PyShark, or fallback reader."""

    packet_number: int
    timestamp: float
    length: int
    wire_length: int
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: int | None = None
    dst_port: int | None = None
    l4_protocol: str = ""
    tcp_flags: int = 0
    app_protocol: str | None = None
    dns_query: str | None = None
    dns_qtype: str | None = None
    dns_is_response: bool | None = None
    dns_rcode: int | None = None
    dns_ttl: int | None = None
    dns_answers: tuple[str, ...] = ()
    dns_txid: int | None = None
    info: str = ""
    truncated: bool = False

    @property
    def tcp_flags_str(self) -> str:
        return format_tcp_flags(self.tcp_flags)

    @property
    def dns_rcode_name(self) -> str | None:
        if self.dns_rcode is None:
            return None
        return DNS_RCODE_NAMES.get(self.dns_rcode, f"RCODE_{self.dns_rcode}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "packet_number": self.packet_number,
            "timestamp": self.timestamp,
            "length": self.length,
            "wire_length": self.wire_length,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "l4_protocol": self.l4_protocol,
            "tcp_flags": self.tcp_flags,
            "tcp_flags_str": self.tcp_flags_str,
            "app_protocol": self.app_protocol,
            "dns_query": self.dns_query,
            "dns_qtype": self.dns_qtype,
            "dns_is_response": self.dns_is_response,
            "dns_rcode": self.dns_rcode,
            "dns_rcode_name": self.dns_rcode_name,
            "dns_ttl": self.dns_ttl,
            "dns_answers": list(self.dns_answers),
            "dns_txid": self.dns_txid,
            "info": self.info,
            "truncated": self.truncated,
        }


@dataclass
class CaptureMetadata:
    """Provenance and capture-scope metadata recorded for every analyzed PCAP."""

    path: str
    filename: str
    sha256: str
    size_bytes: int
    backend_name: str
    backend_is_limited: bool = False
    link_type: int | None = None
    snaplen: int | None = None
    packet_count: int = 0
    ip_packet_count: int = 0
    non_ip_packet_count: int = 0
    malformed_count: int = 0
    truncated_packets: int = 0
    first_timestamp: float | None = None
    last_timestamp: float | None = None
    duration_seconds: float = 0.0
    total_wire_bytes: int = 0
    display_filter: str | None = None
    packet_limit_applied: int | None = None
    limit_reached: bool = False
    capture_warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FlowRecord:
    """Reconstructed bidirectional network flow with deterministic canonical flow_id."""

    flow_id: str
    initiator_ip: str
    initiator_port: int | None
    responder_ip: str
    responder_port: int | None
    protocol: str
    session_index: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    packets_fwd: int = 0
    packets_rev: int = 0
    bytes_fwd: int = 0
    bytes_rev: int = 0
    tcp_flags_fwd: int = 0
    tcp_flags_rev: int = 0
    state_progression: list[str] = field(default_factory=list)
    current_state: str = "OBSERVED"
    unanswered_attempt: bool = False
    terminated: bool = False
    termination_reason: str | None = None
    syn_only: bool = False
    packet_numbers: list[int] = field(default_factory=list)
    packet_refs_capped: bool = False
    app_protocols: list[str] = field(default_factory=list)
    dns_domains: list[str] = field(default_factory=list)
    initiator_label: str | None = None
    responder_label: str | None = None

    @property
    def total_packets(self) -> int:
        return self.packets_fwd + self.packets_rev

    @property
    def total_bytes(self) -> int:
        return self.bytes_fwd + self.bytes_rev

    @property
    def duration_seconds(self) -> float:
        return max(0.0, self.last_seen - self.first_seen)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["total_packets"] = self.total_packets
        data["total_bytes"] = self.total_bytes
        data["duration_seconds"] = self.duration_seconds
        data["tcp_flags_fwd_str"] = format_tcp_flags(self.tcp_flags_fwd)
        data["tcp_flags_rev_str"] = format_tcp_flags(self.tcp_flags_rev)
        return data


@dataclass
class DnsDomainStats:
    """Aggregated DNS observations per queried domain name."""

    domain: str
    query_count: int = 0
    response_count: int = 0
    nxdomain_count: int = 0
    servfail_count: int = 0
    refused_count: int = 0
    rcode_counts: dict[str, int] = field(default_factory=dict)
    qtypes: dict[str, int] = field(default_factory=dict)
    clients: list[str] = field(default_factory=list)
    resolved_ips: list[str] = field(default_factory=list)
    min_ttl: int | None = None
    max_ttl: int | None = None
    ttl_sum: int = 0
    ttl_samples: int = 0
    first_seen: float | None = None
    last_seen: float | None = None
    packet_numbers: list[int] = field(default_factory=list)
    query_timestamps: list[float] = field(default_factory=list)
    shannon_entropy: float = 0.0

    @property
    def avg_ttl(self) -> float | None:
        if self.ttl_samples == 0:
            return None
        return self.ttl_sum / self.ttl_samples

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["avg_ttl"] = self.avg_ttl
        return data


@dataclass
class DnsSummary:
    """Capture-level DNS investigation summary."""

    total_queries: int = 0
    total_responses: int = 0
    unanswered_queries: int = 0
    nxdomain_total: int = 0
    servfail_total: int = 0
    refused_total: int = 0
    unique_domains: int = 0
    rcode_distribution: dict[str, int] = field(default_factory=dict)
    qtype_distribution: dict[str, int] = field(default_factory=dict)
    dns_servers: list[str] = field(default_factory=list)
    domains: list[DnsDomainStats] = field(default_factory=list)
    per_minute_counts: dict[str, int] = field(default_factory=dict)
    response_latencies_ms: list[float] = field(default_factory=list)

    @property
    def nxdomain_ratio(self) -> float:
        denom = self.total_responses or self.total_queries
        if denom == 0:
            return 0.0
        return self.nxdomain_total / denom

    @property
    def avg_latency_ms(self) -> float | None:
        if not self.response_latencies_ms:
            return None
        return sum(self.response_latencies_ms) / len(self.response_latencies_ms)

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_queries": self.total_queries,
            "total_responses": self.total_responses,
            "unanswered_queries": self.unanswered_queries,
            "nxdomain_total": self.nxdomain_total,
            "servfail_total": self.servfail_total,
            "refused_total": self.refused_total,
            "unique_domains": self.unique_domains,
            "nxdomain_ratio": self.nxdomain_ratio,
            "avg_latency_ms": self.avg_latency_ms,
            "rcode_distribution": dict(self.rcode_distribution),
            "qtype_distribution": dict(self.qtype_distribution),
            "dns_servers": list(self.dns_servers),
            "domains": [d.to_dict() for d in self.domains],
            "per_minute_counts": dict(self.per_minute_counts),
        }


@dataclass
class EndpointSummary:
    """Observed endpoint metrics joined with optional manually-assigned notebook label."""

    ip: str
    packets_sent: int = 0
    packets_received: int = 0
    bytes_sent: int = 0
    bytes_received: int = 0
    unique_peers: int = 0
    dst_ports_contacted: list[int] = field(default_factory=list)
    dst_ports_served: list[int] = field(default_factory=list)
    protocols: list[str] = field(default_factory=list)
    dns_queries: int = 0
    dns_nxdomain: int = 0
    first_seen: float | None = None
    last_seen: float | None = None
    is_private: bool = False
    manual_label: str | None = None
    manual_category: str | None = None
    manual_notes: str | None = None

    @property
    def total_bytes(self) -> int:
        return self.bytes_sent + self.bytes_received

    @property
    def send_receive_ratio(self) -> float | None:
        if self.bytes_received == 0:
            return None if self.bytes_sent == 0 else float("inf")
        return self.bytes_sent / self.bytes_received

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["total_bytes"] = self.total_bytes
        data["send_receive_ratio"] = (
            "inf"
            if self.send_receive_ratio == float("inf")
            else self.send_receive_ratio
        )
        data["label_source"] = "manual" if self.manual_label else "none"
        return data


@dataclass
class EvidenceRef:
    """Direct links from a finding or diff item back to packet evidence."""

    packet_numbers: list[int] = field(default_factory=list)
    timestamps: list[str] = field(default_factory=list)
    flow_ids: list[str] = field(default_factory=list)
    protocol_fields: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class StructuredFinding:
    """Evidence-first finding separating observation, inference, alternative, and unknown."""

    finding_id: str
    rule_id: str
    rule_name: str
    title: str
    severity: str  # info | low | medium | high
    confidence: str  # low | medium | high
    observation: str
    inference: str
    alternative_explanation: str
    unknown: str
    evidence: EvidenceRef = field(default_factory=EvidenceRef)
    related_endpoints: list[str] = field(default_factory=list)
    time_window: str = ""
    status: str = "open"  # open | benign | unresolved
    hypothesis_state: str = "pending"  # pending | accepted | rejected
    limitations: list[str] = field(default_factory=list)
    false_positive_notes: list[str] = field(default_factory=list)
    thresholds_used: dict[str, Any] = field(default_factory=dict)
    manual_labels: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        return data


@dataclass
class TimelineEvent:
    """Chronological event tying flows, DNS observations, findings, and annotations together."""

    event_id: str
    timestamp: float
    timestamp_iso: str
    event_type: str  # flow_start | flow_end | dns | finding | note | diff | milestone
    severity: str
    summary: str
    related_endpoints: list[str] = field(default_factory=list)
    flow_id: str | None = None
    packet_numbers: list[int] = field(default_factory=list)
    ref_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SafeguardCheck:
    """Result of a baseline-vs-incident comparison compatibility check."""

    name: str
    status: str  # ok | warning | incompatible
    detail: str
    metric: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BehaviourDiffItem:
    """One normalized behavioural difference between a baseline and investigation capture."""

    diff_id: str
    category: str
    title: str
    severity: str  # info | low | medium | high
    confidence: str  # low | medium | high
    baseline_observation: str
    investigation_observation: str
    measured_difference: str
    time_window: str
    related_endpoints: list[str] = field(default_factory=list)
    baseline_packet_refs: list[int] = field(default_factory=list)
    investigation_packet_refs: list[int] = field(default_factory=list)
    flow_ids: list[str] = field(default_factory=list)
    observation: str = ""
    inference: str = ""
    alternative_explanation: str = ""
    unknown: str = ""
    explanation: str = ""
    possible_benign_explanations: list[str] = field(default_factory=list)
    status: str = "open"  # open | benign | unresolved
    hypothesis_state: str = "pending"  # pending | accepted | rejected

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BehaviourComparisonResult:
    """Full output of the Network Behaviour Casebook engine."""

    comparison_id: str
    baseline_meta: CaptureMetadata
    investigation_meta: CaptureMetadata
    safeguards: list[SafeguardCheck]
    compatible: bool
    compatibility_summary: str
    diffs: list[BehaviourDiffItem]
    summary_stats: dict[str, Any]
    created_at: str
    tool_version: str
    ruleset_version: str
    profile_name: str
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "comparison_id": self.comparison_id,
            "baseline_meta": self.baseline_meta.to_dict(),
            "investigation_meta": self.investigation_meta.to_dict(),
            "safeguards": [s.to_dict() for s in self.safeguards],
            "compatible": self.compatible,
            "compatibility_summary": self.compatibility_summary,
            "diffs": [d.to_dict() for d in self.diffs],
            "summary_stats": dict(self.summary_stats),
            "created_at": self.created_at,
            "tool_version": self.tool_version,
            "ruleset_version": self.ruleset_version,
            "profile_name": self.profile_name,
            "warnings": list(self.warnings),
        }


@dataclass
class AnalysisResult:
    """Complete single-capture analysis output."""

    analysis_id: str
    metadata: CaptureMetadata
    flows: list[FlowRecord]
    dns_summary: DnsSummary
    endpoints: list[EndpointSummary]
    timeline: list[TimelineEvent]
    findings: list[StructuredFinding]
    protocol_counts: dict[str, int]
    port_counts: dict[int, int]
    packet_rate_per_sec: float
    bytes_per_sec: float
    inbound_bytes: int
    outbound_bytes: int
    profile_name: str
    config_snapshot: dict[str, Any]
    tool_version: str
    ruleset_version: str
    analyzed_at: str
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "analysis_id": self.analysis_id,
            "metadata": self.metadata.to_dict(),
            "flows": [f.to_dict() for f in self.flows],
            "dns_summary": self.dns_summary.to_dict(),
            "endpoints": [e.to_dict() for e in self.endpoints],
            "timeline": [t.to_dict() for t in self.timeline],
            "findings": [f.to_dict() for f in self.findings],
            "protocol_counts": dict(self.protocol_counts),
            "port_counts": {str(k): v for k, v in self.port_counts.items()},
            "packet_rate_per_sec": self.packet_rate_per_sec,
            "bytes_per_sec": self.bytes_per_sec,
            "inbound_bytes": self.inbound_bytes,
            "outbound_bytes": self.outbound_bytes,
            "profile_name": self.profile_name,
            "config_snapshot": dict(self.config_snapshot),
            "tool_version": self.tool_version,
            "ruleset_version": self.ruleset_version,
            "analyzed_at": self.analyzed_at,
            "warnings": list(self.warnings),
        }


@dataclass
class EvidenceManifest:
    """Tamper-evident manifest for an exported investigation (not legal chain-of-custody)."""

    manifest_version: str
    tool_version: str
    ruleset_version: str
    owner: str
    disclaimer: str
    capture_filename: str
    capture_sha256: str
    analysis_timestamp: str
    config_snapshot: dict[str, Any]
    finding_ids: list[str]
    evidence_references: dict[str, Any]
    investigator_annotations: dict[str, Any]
    section_digests: dict[str, str]
    manifest_digest: str
    secondary_capture_filename: str | None = None
    secondary_capture_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
