"""Workspace 6: Threat Findings — 4-part evidence-first reasoning and hypothesis triage."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Horizontal
from textual.widgets import Button, DataTable, Input, Static

from src.ui.tui.modals import DetailModal
from src.ui.tui.screens.base import BaseWorkspace


class FindingsWorkspace(BaseWorkspace):
    workspace_id = "findings"

    def compose(self) -> ComposeResult:
        yield Static("Threat Findings — Observation / Inference / Alternative / Unknown", classes="section-title")
        with Horizontal(classes="toolbar"):
            yield Input("", placeholder="Filter by rule, severity, endpoint, text...", id="fnd-filter")
            yield Button("Accept Hyp.", id="fnd-accept")
            yield Button("Reject Hyp.", id="fnd-reject")
            yield Button("Mark Benign", id="fnd-benign")
            yield Button("Unresolved", id="fnd-unresolved")
        yield DataTable(id="fnd-table", cursor_type="row")
        yield Static("Select a finding row to inspect evidence, limitations, and false-positive notes.", id="fnd-detail", classes="detail-pane", markup=False)

    def on_mount(self) -> None:
        self.query_one("#fnd-table", DataTable).add_columns(
            "Sev", "Finding ID", "Rule", "Conf", "Status", "Hypothesis", "Title"
        )
        self.refresh_workspace()

    def _findings(self) -> list[dict]:
        an = self.wb_app.ctx.active_analysis or {}
        return list(an.get("findings", []))

    def refresh_workspace(self) -> None:
        needle = self.query_one("#fnd-filter", Input).value.strip().lower()
        tbl = self.query_one("#fnd-table", DataTable)
        tbl.clear()
        decisions = self.wb_app.ctx.decisions
        for f in self._findings():
            hay = f"{f.get('rule_id')} {f.get('severity')} {f.get('title')} {' '.join(f.get('related_endpoints', []))}".lower()
            if needle and needle not in hay:
                continue
            fid = f["finding_id"]
            dec = decisions.get(fid, {})
            tbl.add_row(
                f["severity"].upper(),
                fid,
                f["rule_id"],
                f["confidence"],
                dec.get("status", f.get("status", "open")),
                dec.get("hypothesis_state", f.get("hypothesis_state", "pending")),
                f["title"][:56],
                key=fid,
            )

    def set_filter(self, value: str) -> None:
        self.query_one("#fnd-filter", Input).value = value
        self.refresh_workspace()

    def focus_search(self) -> bool:
        self.query_one("#fnd-filter", Input).focus()
        return True

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "fnd-filter":
            self.refresh_workspace()

    def _find(self, fid: str) -> dict | None:
        for f in self._findings():
            if f.get("finding_id") == fid:
                return f
        return None

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.data_table.id == "fnd-table" and event.row_key.value:
            f = self._find(str(event.row_key.value))
            if not f:
                return
            self.wb_app.ctx.set_selection("finding", f["finding_id"], f["title"], f)
            ev = f.get("evidence", {})
            labels = ", ".join(f"{k}={v} [manual]" for k, v in (f.get("manual_labels") or {}).items())
            text = (
                f"{f['finding_id']} [{f['rule_id']}] — {f['title']}\n"
                f"OBSERVATION: {f['observation']}\n"
                f"INFERENCE:   {f['inference']}\n"
                f"ALTERNATIVE: {f['alternative_explanation']}\n"
                f"UNKNOWN:     {f['unknown']}\n"
                f"EVIDENCE:    pkts={ev.get('packet_numbers', [])[:15]} | flows={ev.get('flow_ids', [])[:8]}"
            )
            if labels:
                text += f"\nMANUAL LABELS: {labels}"
            if f.get("limitations"):
                text += f"\nLIMITATIONS: {'; '.join(f['limitations'][:3])}"
            self.query_one("#fnd-detail", Static).update(text)

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id == "fnd-table" and event.row_key.value:
            f = self._find(str(event.row_key.value))
            if f:
                self.wb_app.push_screen(DetailModal(f"Finding {f['finding_id']}", f))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        app = self.wb_app
        sel = app.ctx.selected
        if sel.target_type != "finding" or not sel.target_id or not app.ctx.active_case_id:
            app.set_status("Select a finding in an active saved case first.")
            return
        cid = app.ctx.active_case_id
        if event.button.id == "fnd-accept":
            app.casebook.set_hypothesis(cid, sel.target_id, "accepted")
        elif event.button.id == "fnd-reject":
            app.casebook.set_hypothesis(cid, sel.target_id, "rejected")
        elif event.button.id == "fnd-benign":
            app.casebook.set_finding_status(cid, sel.target_id, "benign")
        elif event.button.id == "fnd-unresolved":
            app.casebook.set_finding_status(cid, sel.target_id, "unresolved")
        app.ctx.decisions = app.db.get_finding_decisions(cid)
        app.set_status(f"Updated decision for {sel.target_id}.")
        self.refresh_workspace()
