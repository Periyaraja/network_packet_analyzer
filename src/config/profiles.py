"""Analysis profiles controlling thresholds, enabled rules, filters, and output style.

Profiles never alter raw packet evidence — they only control how observations are
filtered, thresholded, and presented.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

ALL_RULE_IDS: tuple[str, ...] = (
    "SYN_SCAN",
    "HORIZONTAL_SCAN",
    "DNS_ANOMALY",
    "DNS_QUERY_FREQUENCY",
    "REPEATED_CONNECTION",
    "BEACON_LIKE",
    "UNUSUAL_DESTINATION",
    "TRAFFIC_ASYMMETRY",
    "LONG_LIVED_CONNECTION",
)


@dataclass
class AnalysisThresholds:
    """Configurable thresholds shared by flow reconstruction, rules, and comparison."""

    # Flow reconstruction
    flow_idle_timeout_sec: float = 120.0
    flow_active_timeout_sec: float = 3600.0
    max_packet_refs_per_flow: int = 200

    # Scanning rules
    syn_scan_min_ports: int = 8
    syn_scan_min_unanswered_ratio: float = 0.7
    horizontal_scan_min_hosts: int = 6
    horizontal_scan_min_unanswered_ratio: float = 0.6

    # DNS rules
    dns_nxdomain_ratio_threshold: float = 0.25
    dns_min_queries_for_ratio: int = 10
    dns_entropy_threshold: float = 3.7
    dns_min_label_length: int = 18
    dns_freq_per_minute: int = 30
    dns_freq_min_total: int = 20

    # Behaviour rules
    repeated_conn_min_attempts: int = 6
    beacon_min_intervals: int = 5
    beacon_max_cv: float = 0.20  # coefficient of variation threshold for regularity
    beacon_min_period_sec: float = 2.0
    unusual_port_min_flows: int = 1
    traffic_asymmetry_ratio: float = 8.0
    traffic_asymmetry_min_bytes: int = 100_000
    long_lived_duration_sec: float = 1800.0

    # Behaviour comparison safeguards and sensitivity
    compare_min_packets: int = 10
    compare_max_duration_ratio: float = 10.0
    compare_rate_change_factor: float = 2.0
    compare_min_rate_delta: float = 0.5
    compare_proto_shift_pp: float = 10.0  # percentage points
    compare_volume_change_factor: float = 2.5
    compare_duration_change_factor: float = 2.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AnalysisThresholds":
        defaults = asdict(cls())
        for key, value in data.items():
            if key in defaults:
                defaults[key] = value
        return cls(**defaults)


@dataclass
class AnalysisProfile:
    """Named analysis profile controlling rules, thresholds, filters, and presentation."""

    name: str
    description: str
    enabled_rules: list[str] = field(default_factory=lambda: list(ALL_RULE_IDS))
    thresholds: AnalysisThresholds = field(default_factory=AnalysisThresholds)
    default_display_filter: str = ""
    max_packets: int = 50_000
    compact_tables: bool = False
    is_builtin: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "enabled_rules": list(self.enabled_rules),
            "thresholds": self.thresholds.to_dict(),
            "default_display_filter": self.default_display_filter,
            "max_packets": self.max_packets,
            "compact_tables": self.compact_tables,
            "is_builtin": self.is_builtin,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AnalysisProfile":
        return cls(
            name=str(data["name"]),
            description=str(data.get("description", "")),
            enabled_rules=list(data.get("enabled_rules", ALL_RULE_IDS)),
            thresholds=AnalysisThresholds.from_dict(dict(data.get("thresholds", {}))),
            default_display_filter=str(data.get("default_display_filter", "")),
            max_packets=int(data.get("max_packets", 50_000)),
            compact_tables=bool(data.get("compact_tables", False)),
            is_builtin=bool(data.get("is_builtin", False)),
        )


def get_builtin_profiles() -> dict[str, AnalysisProfile]:
    """Return the five standard workbench profiles."""
    return {
        "quick-triage": AnalysisProfile(
            name="quick-triage",
            description="Quick Triage — fast packet cap with high-signal scanning and DNS checks.",
            enabled_rules=[
                "SYN_SCAN",
                "HORIZONTAL_SCAN",
                "DNS_ANOMALY",
                "DNS_QUERY_FREQUENCY",
                "TRAFFIC_ASYMMETRY",
            ],
            thresholds=AnalysisThresholds(
                syn_scan_min_ports=6,
                horizontal_scan_min_hosts=5,
                dns_freq_per_minute=25,
                traffic_asymmetry_ratio=6.0,
                traffic_asymmetry_min_bytes=50_000,
            ),
            max_packets=10_000,
            compact_tables=True,
            is_builtin=True,
        ),
        "deep-investigation": AnalysisProfile(
            name="deep-investigation",
            description="Deep Investigation — all detection rules enabled with full packet budget.",
            enabled_rules=list(ALL_RULE_IDS),
            thresholds=AnalysisThresholds(
                syn_scan_min_ports=5,
                horizontal_scan_min_hosts=4,
                dns_nxdomain_ratio_threshold=0.20,
                dns_min_queries_for_ratio=6,
                dns_freq_per_minute=20,
                dns_freq_min_total=12,
                repeated_conn_min_attempts=5,
                beacon_min_intervals=4,
                beacon_max_cv=0.22,
                long_lived_duration_sec=600.0,
                traffic_asymmetry_ratio=5.0,
                traffic_asymmetry_min_bytes=32_000,
            ),
            max_packets=0,  # 0 = unlimited
            compact_tables=False,
            is_builtin=True,
        ),
        "dns-audit": AnalysisProfile(
            name="dns-audit",
            description="DNS Audit — focused on DNS anomalies, query bursts, and unusual destinations.",
            enabled_rules=[
                "DNS_ANOMALY",
                "DNS_QUERY_FREQUENCY",
                "UNUSUAL_DESTINATION",
                "BEACON_LIKE",
            ],
            thresholds=AnalysisThresholds(
                dns_nxdomain_ratio_threshold=0.15,
                dns_min_queries_for_ratio=5,
                dns_entropy_threshold=3.5,
                dns_min_label_length=14,
                dns_freq_per_minute=15,
                dns_freq_min_total=10,
            ),
            default_display_filter="dns",
            max_packets=50_000,
            compact_tables=False,
            is_builtin=True,
        ),
        "baseline-comparison": AnalysisProfile(
            name="baseline-comparison",
            description="Baseline Comparison — balanced thresholds for Network Behaviour Casebook diffs.",
            enabled_rules=list(ALL_RULE_IDS),
            thresholds=AnalysisThresholds(
                compare_min_packets=10,
                compare_max_duration_ratio=10.0,
                compare_rate_change_factor=1.75,
                compare_min_rate_delta=0.25,
                compare_proto_shift_pp=8.0,
                compare_volume_change_factor=2.0,
                compare_duration_change_factor=1.75,
            ),
            max_packets=100_000,
            compact_tables=False,
            is_builtin=True,
        ),
        "custom": AnalysisProfile(
            name="custom",
            description="Custom Profile — editable starting profile for personal lab experiments.",
            enabled_rules=list(ALL_RULE_IDS),
            thresholds=AnalysisThresholds(),
            max_packets=50_000,
            compact_tables=False,
            is_builtin=False,
        ),
    }


def resolve_profile(name: str, custom_profiles: dict[str, AnalysisProfile] | None = None) -> AnalysisProfile:
    """Look up a profile by case-insensitive name across custom and built-in sets."""
    key = name.strip().lower().replace("_", "-").replace(" ", "-")
    aliases = {
        "quick": "quick-triage",
        "triage": "quick-triage",
        "deep": "deep-investigation",
        "dns": "dns-audit",
        "compare": "baseline-comparison",
        "baseline": "baseline-comparison",
    }
    key = aliases.get(key, key)
    if custom_profiles and key in custom_profiles:
        return custom_profiles[key]
    builtins = get_builtin_profiles()
    if key in builtins:
        return builtins[key]
    available = ", ".join(sorted(set(builtins) | set(custom_profiles or {})))
    raise ValueError(f"Unknown profile '{name}'. Available profiles: {available}")
