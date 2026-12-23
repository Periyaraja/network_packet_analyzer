"""Detection engine executing modular explainable rules by active profile."""

from __future__ import annotations

from src.config.profiles import AnalysisProfile
from src.detection.base import DetectionContext, DetectionRule, RuleSpec
from src.detection.rules_behaviour import (
    BeaconLikeTrafficRule,
    LongLivedConnectionRule,
    RepeatedConnectionRule,
    TrafficAsymmetryRule,
    UnusualDestinationRule,
)
from src.detection.rules_dns import DnsAnomalyRule, DnsQueryFrequencyRule
from src.detection.rules_scanning import HorizontalScanRule, TcpSynScanRule
from src.models import (
    CaptureMetadata,
    DnsSummary,
    EndpointSummary,
    FlowRecord,
    StructuredFinding,
)

ALL_RULES: tuple[DetectionRule, ...] = (
    TcpSynScanRule(),
    HorizontalScanRule(),
    DnsAnomalyRule(),
    DnsQueryFrequencyRule(),
    RepeatedConnectionRule(),
    BeaconLikeTrafficRule(),
    UnusualDestinationRule(),
    TrafficAsymmetryRule(),
    LongLivedConnectionRule(),
)

_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def list_rule_specs() -> list[RuleSpec]:
    return [rule.spec for rule in ALL_RULES]


class DetectionEngine:
    """Runs configured detection rules and sorts findings by severity and id."""

    def __init__(self, rules: tuple[DetectionRule, ...] = ALL_RULES) -> None:
        self.rules = rules

    def run(
        self,
        metadata: CaptureMetadata,
        flows: list[FlowRecord],
        dns_summary: DnsSummary,
        endpoints: list[EndpointSummary],
        profile: AnalysisProfile,
        manual_labels: dict[str, str] | None = None,
    ) -> list[StructuredFinding]:
        enabled = set(profile.enabled_rules)
        ctx = DetectionContext(
            metadata=metadata,
            flows=flows,
            dns_summary=dns_summary,
            endpoints=endpoints,
            thresholds=profile.thresholds,
            manual_labels=dict(manual_labels or {}),
        )
        findings: list[StructuredFinding] = []
        for rule in self.rules:
            if rule.spec.rule_id not in enabled:
                continue
            rule_findings = rule.evaluate(ctx)
            if metadata.backend_is_limited:
                for f in rule_findings:
                    limitation_note = (
                        f"Analyzed with limited backend ({metadata.backend_name}); "
                        "install TShark for complete protocol dissection."
                    )
                    if limitation_note not in f.limitations:
                        f.limitations.append(limitation_note)
            findings.extend(rule_findings)

        findings.sort(
            key=lambda f: (_SEVERITY_ORDER.get(f.severity, 9), f.rule_id, f.finding_id)
        )
        return findings
