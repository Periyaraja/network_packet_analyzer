"""Base abstractions for modular, explainable, evidence-first detection rules.

Every rule explicitly documents:
- Detection logic.
- Required observations.
- Configurable thresholds.
- Evidence collected.
- Limitations.
- False-positive considerations.

Rules never claim malware, compromise, or exfiltration when packet evidence
cannot establish intent or host state.
"""

from __future__ import annotations

import hashlib
from abc import ABC, abstractmethod
from dataclasses import dataclass

from src.config.profiles import AnalysisThresholds
from src.models import (
    CaptureMetadata,
    DnsSummary,
    EndpointSummary,
    EvidenceRef,
    FlowRecord,
    StructuredFinding,
)
from src.utils.time_utils import epoch_to_iso


@dataclass(frozen=True)
class RuleSpec:
    """Self-documenting metadata attached to every detection rule."""

    rule_id: str
    rule_name: str
    logic: str
    required_observations: tuple[str, ...]
    threshold_keys: tuple[str, ...]
    evidence_fields: tuple[str, ...]
    limitations: tuple[str, ...]
    false_positives: tuple[str, ...]


@dataclass
class DetectionContext:
    """Normalized inputs passed to every detection rule."""

    metadata: CaptureMetadata
    flows: list[FlowRecord]
    dns_summary: DnsSummary
    endpoints: list[EndpointSummary]
    thresholds: AnalysisThresholds
    manual_labels: dict[str, str]


def make_finding_id(rule_id: str, seed: str) -> str:
    digest = hashlib.sha256(f"{rule_id}|{seed}".encode("utf-8")).hexdigest()[:10].upper()
    return f"FND-{digest}"


def build_time_window(first_ts: float | None, last_ts: float | None) -> str:
    if first_ts is None:
        return "unknown"
    if last_ts is None or abs(last_ts - first_ts) < 0.001:
        return epoch_to_iso(first_ts)
    return f"{epoch_to_iso(first_ts)} -> {epoch_to_iso(last_ts)}"


def labels_for_ips(ips: list[str], manual_labels: dict[str, str]) -> dict[str, str]:
    return {ip: manual_labels[ip] for ip in ips if ip in manual_labels}


def make_evidence(
    packet_numbers: list[int],
    timestamps: list[float],
    flow_ids: list[str],
    protocol_fields: dict[str, object],
) -> EvidenceRef:
    dedup_pkts = sorted(dict.fromkeys(packet_numbers))[:60]
    dedup_flows = list(dict.fromkeys(flow_ids))[:40]
    ts_isos = [epoch_to_iso(ts) for ts in sorted(set(timestamps))[:20]]
    return EvidenceRef(
        packet_numbers=dedup_pkts,
        timestamps=ts_isos,
        flow_ids=dedup_flows,
        protocol_fields=protocol_fields,
    )


class DetectionRule(ABC):
    """Abstract base class for every explainable detection rule."""

    spec: RuleSpec

    @abstractmethod
    def evaluate(self, ctx: DetectionContext) -> list[StructuredFinding]:
        ...
