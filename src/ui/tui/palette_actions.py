"""Pure-Python Command Palette actions and fuzzy matcher (no Textual dependency)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PaletteAction:
    action_id: str
    title: str
    category: str
    keywords: str = ""


DEFAULT_PALETTE_ACTIONS: tuple[PaletteAction, ...] = (
    # Workspaces
    PaletteAction("nav:home", "Open Home / Operations Overview", "Workspace", "home overview dashboard 1"),
    PaletteAction("nav:live", "Open Live Capture Monitor", "Workspace", "live capture interface sniff 2"),
    PaletteAction("nav:pcap_lab", "Open PCAP Laboratory", "Workspace", "pcap lab analyze open file 3"),
    PaletteAction("nav:compare", "Compare PCAP files", "Compare", "compare diff baseline incident pcaps behaviour 4"),
    PaletteAction("action:compare_baseline", "Compare against saved baseline", "Compare", "compare saved baseline diff reference"),
    PaletteAction("nav:compare_prev", "View previous comparison", "Compare", "compare previous history saved casebook diff"),
    PaletteAction("nav:flows", "Open Flow Explorer", "Workspace", "flow bidirectional tcp state explorer 5"),
    PaletteAction("nav:findings", "Open Threat Findings", "Workspace", "findings rules threats alerts 6"),
    PaletteAction("action:show_dns_findings", "Show DNS findings", "DNS", "dns findings nxdomain anomaly frequency"),
    PaletteAction("nav:dns", "Open DNS Lab", "DNS", "dns investigation domains rcode entropy 7"),
    PaletteAction("action:filter_dns", "Filter DNS packets", "DNS", "dns filter packets flows"),
    PaletteAction("action:dns_stats", "View DNS statistics", "DNS", "dns stats summary rcode qtype"),
    PaletteAction("nav:endpoints", "Open Endpoint Inventory", "Workspace", "endpoints inventory notebook labels 8"),
    PaletteAction("nav:timeline", "Open Evidence Timeline", "Workspace", "timeline events chronological 9"),
    PaletteAction("nav:casebook", "Open Investigation Casebook", "Workspace", "casebook cases notes bookmarks resume 0"),
    PaletteAction("nav:reports", "Open Report Manager", "Workspace", "reports export manifest verify"),
    PaletteAction("nav:preferences", "Open Preferences & Shortcut Manager", "Workspace", "preferences shortcuts keybindings layout color profile"),
    # Actions
    PaletteAction("action:note", "Create investigation note", "Investigation", "note annotate comment"),
    PaletteAction("action:bookmark", "Bookmark selected evidence", "Investigation", "bookmark save star evidence"),
    PaletteAction("action:report", "Generate investigation report", "Report", "report export markdown json manifest"),
    PaletteAction("action:pause_ui", "Pause/resume live view updates", "Capture", "pause resume space freeze ui live"),
    PaletteAction("action:label_endpoint", "Add/edit manual endpoint label", "Notebook", "label name endpoint notebook ip"),
    PaletteAction("action:toggle_color", "Toggle colour / colour-free mode", "Display", "color colour monochrome no-color ssh"),
    PaletteAction("action:toggle_compact", "Toggle compact / detailed tables", "Display", "compact detailed density table"),
    PaletteAction("action:help", "Show keyboard shortcut reference", "Help", "help shortcuts keys ?"),
)


def fuzzy_score(query: str, text: str) -> int:
    """Deterministic subsequence fuzzy matcher (higher = better, -1 = no match)."""
    q = query.strip().lower()
    if not q:
        return 1
    t = text.lower()
    if q in t:
        return 100 + (50 if t.startswith(q) else 0) - len(t) // 4
    qi = 0
    score = 0
    consecutive = 0
    for ch in t:
        if qi < len(q) and ch == q[qi]:
            qi += 1
            consecutive += 1
            score += 2 + consecutive
        else:
            consecutive = 0
    return score if qi == len(q) else -1


def filter_palette_actions(
    query: str,
    actions: tuple[PaletteAction, ...] = DEFAULT_PALETTE_ACTIONS,
) -> list[PaletteAction]:
    scored: list[tuple[int, int, PaletteAction]] = []
    for idx, act in enumerate(actions):
        haystack = f"{act.title} {act.category} {act.keywords}"
        score = fuzzy_score(query, haystack)
        if score >= 0:
            scored.append((score, -idx, act))
    scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
    return [item[2] for item in scored]
