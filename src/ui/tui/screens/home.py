"""Workspace 1: htop-style Operations Overview (compact, dense, zero form bloat)."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Vertical, VerticalScroll
from textual.widgets import DataTable, Static

from src.capture.interfaces import check_capture_permission, list_interfaces
from src.ui.tui.screens.base import BaseWorkspace


class HomeWorkspace(BaseWorkspace):
    workspace_id = "home"

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="home-scroll"):
            yield Static("", id="home-status-strip", classes="sub-bar")
            yield Vertical(id="home-panels-container")

    def on_mount(self) -> None:
        self.refresh_workspace()

    def refresh_workspace(self) -> None:
        app = self.wb_app
        prefs = app.prefs
        layouts = app.db.list_layouts()
        layout = layouts.get(prefs.active_layout) or layouts.get("default")
        visible = layout.visible_panels() if layout else ["active_case", "recent_findings", "recent_pcaps", "saved_cases"]

        ifaces = [i.name for i in list_interfaces(include_extcap=False)]
        perm_ok, _perm_detail, _perm_hint = check_capture_permission()
        cap_badge = "READY" if perm_ok else "LOCKED(run: sudo usermod -aG wireshark $USER)"
        self.query_one("#home-status-strip", Static).update(
            f"NICs: {','.join(ifaces[:5]) or 'none'}  |  Capture: {cap_badge}  |  "
            f"Layout: {prefs.active_layout}  |  Commands: :demo  :live <nic>  :analyze <pcap>  :compare <b> <i>"
        )

        container = self.query_one("#home-panels-container", Vertical)
        container.remove_children()

        for panel_id in visible:
            if panel_id == "stats_bar":
                # Meters are always rendered cleanly in the top htop header — skip duplicate cards.
                continue
            if panel_id == "active_case":
                ctx = app.ctx
                live = ctx.live_session
                live_txt = (
                    f"ACTIVE {live.interface} ({'PAUSED VIEW' if live.ui_paused else 'LIVE'})"
                    if (live and live.is_running)
                    else "idle"
                )
                comp = ctx.active_comparison or {}
                compat = comp.get("compatibility_summary", "none")
                container.mount(
                    Static(
                        f" CASE  {ctx.active_case_id or 'none'} — {ctx.active_case_title}  |  "
                        f"LIVE: {live_txt}  |  DIFF: {len(comp.get('diffs', []))} ({compat[:48]})",
                        classes="section-title",
                    )
                )
            elif panel_id == "recent_findings":
                an = app.ctx.active_analysis or {}
                findings = an.get("findings", [])[:8]
                tbl = DataTable(id="home-findings-tbl", cursor_type="row", zebra_stripes=True)
                tbl.add_columns("SEV", "ID", "RULE", "CONF", "TITLE")
                for f in findings:
                    tbl.add_row(
                        f.get("severity", "").upper(),
                        f.get("finding_id", ""),
                        f.get("rule_id", ""),
                        f.get("confidence", ""),
                        f.get("title", "")[:68],
                    )
                container.mount(Static(f" FINDINGS ({len(findings)})  — press 6 / F6 to inspect 4-part evidence", classes="section-title"))
                container.mount(tbl)
            elif panel_id == "recent_pcaps":
                pcaps = app.db.list_recent_pcaps(limit=6)
                tbl = DataTable(id="home-pcaps-tbl", cursor_type="row", zebra_stripes=True)
                tbl.add_columns("FILE", "PKTS", "SHA-256", "LAST OPENED")
                for p in pcaps:
                    tbl.add_row(p["filename"], str(p["packet_count"]), (p["sha256"] or "")[:16], p["last_opened"])
                container.mount(Static(f" RECENT PCAPS ({len(pcaps)})  — press 3 for PCAP Lab or run :demo", classes="section-title"))
                container.mount(tbl)
            elif panel_id == "saved_cases":
                cases = app.db.list_cases(limit=6)
                tbl = DataTable(id="home-cases-tbl", cursor_type="row", zebra_stripes=True)
                tbl.add_columns("CASE ID", "STATUS", "PROFILE", "TITLE", "UPDATED")
                for c in cases:
                    tbl.add_row(c["case_id"], c["status"], c["profile_name"], c["title"][:44], c["updated_at"])
                container.mount(Static(f" SAVED CASES ({len(cases)})  — press 0 to resume in Casebook", classes="section-title"))
                container.mount(tbl)
