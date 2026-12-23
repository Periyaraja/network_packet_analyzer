"""Workbench settings, customizable layouts, and conflict-checked keybindings."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

WORKSPACE_IDS: tuple[str, ...] = (
    "home",
    "live",
    "pcap_lab",
    "compare",
    "flows",
    "findings",
    "dns",
    "endpoints",
    "timeline",
    "casebook",
    "reports",
    "preferences",
)

WORKSPACE_LABELS: dict[str, str] = {
    "home": "Home / Overview",
    "live": "Live Capture",
    "pcap_lab": "PCAP Lab",
    "compare": "Behaviour Diff",
    "flows": "Flow Explorer",
    "findings": "Threat Findings",
    "dns": "DNS Lab",
    "endpoints": "Endpoints",
    "timeline": "Timeline",
    "casebook": "Casebook",
    "reports": "Reports",
    "preferences": "Preferences",
}

HOME_PANELS: tuple[str, ...] = (
    "stats_bar",
    "active_case",
    "recent_findings",
    "recent_pcaps",
    "saved_cases",
)

HOME_STATS: tuple[str, ...] = (
    "packets",
    "flows",
    "findings",
    "endpoints",
    "dns_queries",
    "duration",
)

DEFAULT_KEYBINDINGS: dict[str, str] = {
    "command_palette": "ctrl+p",
    "help": "question_mark",
    "search": "slash",
    "bookmark": "b",
    "note": "n",
    "compare_baseline": "c",
    "generate_report": "r",
    "toggle_pause_ui": "space",
    "ws_home": "1",
    "ws_live": "2",
    "ws_pcap_lab": "3",
    "ws_compare": "4",
    "ws_flows": "5",
    "ws_findings": "6",
    "ws_dns": "7",
    "ws_endpoints": "8",
    "ws_timeline": "9",
    "ws_casebook": "0",
    "ws_reports": "minus",
    "ws_preferences": "equals_sign",
}

KEYBINDING_DESCRIPTIONS: dict[str, str] = {
    "command_palette": "Open Command Palette",
    "help": "Show keyboard shortcuts",
    "search": "Focus search/filter input",
    "bookmark": "Bookmark selected evidence",
    "note": "Create investigation note",
    "compare_baseline": "Compare against saved baseline",
    "generate_report": "Generate investigation report",
    "toggle_pause_ui": "Pause/resume live view (capture continues)",
    "ws_home": "Workspace 1: Home / Overview",
    "ws_live": "Workspace 2: Live Capture Monitor",
    "ws_pcap_lab": "Workspace 3: PCAP Laboratory",
    "ws_compare": "Workspace 4: Behaviour Comparison",
    "ws_flows": "Workspace 5: Flow Explorer",
    "ws_findings": "Workspace 6: Threat Findings",
    "ws_dns": "Workspace 7: DNS Investigation",
    "ws_endpoints": "Workspace 8: Endpoint Inventory",
    "ws_timeline": "Workspace 9: Evidence Timeline",
    "ws_casebook": "Workspace 10: Investigation Casebook",
    "ws_reports": "Workspace 11: Report Manager",
    "ws_preferences": "Workspace 12: Preferences & Shortcuts",
}


def detect_keybinding_conflicts(bindings: dict[str, str]) -> dict[str, list[str]]:
    """Return mapping of normalized key -> list of conflicting action names."""
    by_key: dict[str, list[str]] = {}
    for action, key in bindings.items():
        norm = key.strip().lower()
        if not norm:
            continue
        by_key.setdefault(norm, []).append(action)
    return {key: actions for key, actions in by_key.items() if len(actions) > 1}


@dataclass
class WorkspaceLayout:
    """User-customizable home layout configuration."""

    name: str = "default"
    panel_order: list[str] = field(default_factory=lambda: list(HOME_PANELS))
    hidden_panels: list[str] = field(default_factory=list)
    selected_stats: list[str] = field(default_factory=lambda: list(HOME_STATS))
    compact_tables: bool = False

    def visible_panels(self) -> list[str]:
        hidden = set(self.hidden_panels)
        ordered = [p for p in self.panel_order if p in HOME_PANELS and p not in hidden]
        for p in HOME_PANELS:
            if p not in ordered and p not in hidden:
                ordered.append(p)
        return ordered

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "WorkspaceLayout":
        return cls(
            name=str(data.get("name", "default")),
            panel_order=list(data.get("panel_order", HOME_PANELS)),
            hidden_panels=list(data.get("hidden_panels", [])),
            selected_stats=list(data.get("selected_stats", HOME_STATS)),
            compact_tables=bool(data.get("compact_tables", False)),
        )


@dataclass
class WorkbenchPreferences:
    """Persistent user preferences for both CLI and TUI."""

    default_workspace: str = "home"
    active_profile: str = "baseline-comparison"
    color_mode: str = "dark"  # dark | none
    compact_tables: bool = False
    active_layout: str = "default"
    keybindings: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_KEYBINDINGS))

    def validate_keybindings(self) -> dict[str, list[str]]:
        return detect_keybinding_conflicts(self.keybindings)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "WorkbenchPreferences":
        merged_keys = dict(DEFAULT_KEYBINDINGS)
        if isinstance(data.get("keybindings"), dict):
            for k, v in data["keybindings"].items():
                if k in merged_keys and isinstance(v, str) and v.strip():
                    merged_keys[k] = v.strip().lower()
        ws = str(data.get("default_workspace", "home"))
        if ws not in WORKSPACE_IDS:
            ws = "home"
        color = str(data.get("color_mode", "dark")).lower()
        if color not in ("dark", "none"):
            color = "dark"
        return cls(
            default_workspace=ws,
            active_profile=str(data.get("active_profile", "baseline-comparison")),
            color_mode=color,
            compact_tables=bool(data.get("compact_tables", False)),
            active_layout=str(data.get("active_layout", "default")),
            keybindings=merged_keys,
        )
