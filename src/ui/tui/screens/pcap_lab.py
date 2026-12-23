"""Workspace 3: PCAP Laboratory — open, filter, select profile, analyze, inspect recent PCAPs."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Horizontal
from textual.widgets import Button, DataTable, Input, Select, Static

from src.ui.tui.screens.base import BaseWorkspace


class PcapLabWorkspace(BaseWorkspace):
    workspace_id = "pcap_lab"

    def compose(self) -> ComposeResult:
        yield Static("PCAP Laboratory — Offline Capture Analysis", classes="section-title")
        with Horizontal(classes="toolbar"):
            yield Input("", placeholder="Path to PCAP/PCAPNG file...", id="lab-path")
            yield Input("", placeholder="Display filter (optional, e.g. dns)", id="lab-filter")
        with Horizontal(classes="toolbar"):
            yield Select([], prompt="Profile", id="lab-profile")
            yield Select(
                [("auto", "auto"), ("tshark", "tshark"), ("pyshark", "pyshark"), ("basic", "basic")],
                value="auto",
                allow_blank=False,
                id="lab-backend",
            )
            yield Button("Analyze", variant="success", id="lab-run")
            yield Button("SaveBase", id="lab-save-base")
            yield Button("SaveFlt", id="lab-save-filter")
        yield Static("Ready to analyze a PCAP file.", id="lab-status", classes="muted-text")
        yield Static("Recent PCAP Files (select row to populate path)", classes="section-title")
        yield DataTable(id="lab-recent-table", cursor_type="row")
        yield Static("Saved Display Filters", classes="section-title")
        yield DataTable(id="lab-filters-table", cursor_type="row")

    def on_mount(self) -> None:
        self.query_one("#lab-recent-table", DataTable).add_columns("Filename", "Packets", "SHA-256", "Path")
        self.query_one("#lab-filters-table", DataTable).add_columns("Name", "Expression", "Scope")
        self.refresh_workspace()

    def refresh_workspace(self) -> None:
        app = self.wb_app
        profiles = sorted(app.db.list_profiles().keys())
        sel = self.query_one("#lab-profile", Select)
        sel.set_options([(name, name) for name in profiles])
        if app.prefs.active_profile in profiles:
            sel.value = app.prefs.active_profile

        rec_tbl = self.query_one("#lab-recent-table", DataTable)
        rec_tbl.clear()
        for row in app.db.list_recent_pcaps(limit=20):
            rec_tbl.add_row(row["filename"], str(row["packet_count"]), row["sha256"][:16], row["path"], key=row["path"])

        flt_tbl = self.query_one("#lab-filters-table", DataTable)
        flt_tbl.clear()
        for row in app.db.list_saved_filters():
            flt_tbl.add_row(row["name"], row["expression"], row["scope"], key=row["expression"])

    def focus_search(self) -> bool:
        self.query_one("#lab-filter", Input).focus()
        return True

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id == "lab-recent-table" and event.row_key.value:
            self.query_one("#lab-path", Input).value = str(event.row_key.value)
        elif event.data_table.id == "lab-filters-table" and event.row_key.value:
            self.query_one("#lab-filter", Input).value = str(event.row_key.value)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        app = self.wb_app
        path = self.query_one("#lab-path", Input).value.strip()
        flt = self.query_one("#lab-filter", Input).value.strip() or None
        status_w = self.query_one("#lab-status", Static)

        if event.button.id == "lab-save-filter":
            if not flt:
                status_w.update("Enter a display filter expression to save.")
                return
            name = f"flt-{len(app.db.list_saved_filters()) + 1}"
            app.db.save_filter(name, flt, scope="pcap")
            status_w.update(f"Saved filter '{name}': {flt}")
            self.refresh_workspace()
            return

        if event.button.id == "lab-save-base":
            if not path:
                status_w.update("Enter a baseline PCAP path first.")
                return
            try:
                from src.utils.hashing import sha256_file
                from pathlib import Path
                p = Path(path).expanduser()
                digest = sha256_file(p)
                app.db.save_baseline(p.stem, str(p), digest, "Saved from PCAP Lab")
                status_w.update(f"Saved baseline '{p.stem}' (sha256:{digest[:12]}...)")
                app.set_status(f"Baseline '{p.stem}' saved.")
            except OSError as exc:
                status_w.update(f"Error: {exc}")
            return

        if event.button.id == "lab-run":
            if not path:
                status_w.update("Enter a PCAP path to analyze.")
                return
            prof_val = self.query_one("#lab-profile", Select).value
            prof_name = str(prof_val) if prof_val != Select.BLANK else app.prefs.active_profile
            backend_val = str(self.query_one("#lab-backend", Select).value)
            try:
                cid, res = app.casebook.open_analysis_case(
                    pcap_path=path,
                    profile_name=prof_name,
                    backend_pref=backend_val,
                    display_filter=flt,
                    save_case=True,
                )
            except Exception as exc:
                status_w.update(f"Analysis failed: {exc}")
                app.set_status(f"Analysis error: {exc}")
                return
            if cid:
                app.load_case_into_context(cid)
            status_w.update(
                f"Opened {cid}: {res.metadata.ip_packet_count} IP pkts, "
                f"{len(res.flows)} flows, {len(res.findings)} findings ({res.metadata.backend_name})."
            )
            self.refresh_workspace()
