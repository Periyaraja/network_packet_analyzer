"""Workspace 11: Report Manager — export Markdown/JSON + verify tamper-evident manifests."""

from __future__ import annotations

import json
from pathlib import Path

from textual.app import ComposeResult
from textual.containers import Horizontal
from textual.widgets import Button, DataTable, Input, Select, Static

from src.reports.manifest import verify_manifest
from src.ui.tui.screens.base import BaseWorkspace


class ReportsWorkspace(BaseWorkspace):
    workspace_id = "reports"

    def compose(self) -> ComposeResult:
        yield Static("Report Manager — Export & Tamper-Evident Manifest Verification", classes="section-title")
        with Horizontal(classes="toolbar"):
            yield Select([("markdown", "markdown"), ("json", "json")], value="markdown", allow_blank=False, id="rpt-fmt")
            yield Input("", placeholder="Optional output path (blank = workspace reports dir)", id="rpt-out")
            yield Button("Export Active Case", variant="success", id="rpt-export")
        with Horizontal(classes="toolbar"):
            yield Input("", placeholder="Path to .manifest.json to verify...", id="rpt-manifest-path")
            yield Button("Verify Manifest", id="rpt-verify")
        yield Static("Ready.", id="rpt-status", classes="muted-text")
        yield Static("Recently Generated Reports", classes="section-title")
        yield DataTable(id="rpt-table", cursor_type="row")

    def on_mount(self) -> None:
        self.query_one("#rpt-table", DataTable).add_columns("Report ID", "Case", "Format", "Digest", "Output Path")
        self.refresh_workspace()

    def refresh_workspace(self) -> None:
        tbl = self.query_one("#rpt-table", DataTable)
        tbl.clear()
        for r in self.wb_app.db.list_reports(limit=40):
            tbl.add_row(
                r["report_id"],
                r.get("case_id") or "-",
                r["format"],
                (r.get("manifest_digest") or "")[:16],
                r["output_path"],
                key=r.get("manifest_path") or r["report_id"],
            )

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id == "rpt-table" and event.row_key.value and str(event.row_key.value).endswith(".json"):
            self.query_one("#rpt-manifest-path", Input).value = str(event.row_key.value)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        app = self.wb_app
        status_w = self.query_one("#rpt-status", Static)
        if event.button.id == "rpt-export":
            if not app.ctx.active_case_id:
                status_w.update("No active saved case. Analyze or resume a case first.")
                return
            fmt = str(self.query_one("#rpt-fmt", Select).value)
            out = self.query_one("#rpt-out", Input).value.strip() or None
            try:
                exported = app.casebook.export_case(app.ctx.active_case_id, output_path=out, fmt=fmt)
                status_w.update(
                    f"Exported {exported['report_path']} + manifest (sha256:{exported['manifest_digest'][:16]}...)"
                )
                app.set_status("Report and tamper-evident manifest exported.")
                self.refresh_workspace()
            except Exception as exc:
                status_w.update(f"Export failed: {exc}")
        elif event.button.id == "rpt-verify":
            mpath = self.query_one("#rpt-manifest-path", Input).value.strip()
            if not mpath:
                status_w.update("Enter a .manifest.json path to verify.")
                return
            try:
                data = json.loads(Path(mpath).expanduser().read_text(encoding="utf-8"))
                ok, errors = verify_manifest(data)
                if ok:
                    status_w.update(f"VALID manifest digest: sha256:{data.get('manifest_digest')}")
                else:
                    status_w.update(f"INVALID manifest: {'; '.join(errors)}")
            except Exception as exc:
                status_w.update(f"Verification error: {exc}")
