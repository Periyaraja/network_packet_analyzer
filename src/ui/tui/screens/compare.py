"""Workspace 4: Behaviour Comparison — Network Behaviour Casebook diff workbench."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Horizontal
from textual.widgets import Button, DataTable, Input, Static

from src.ui.tui.modals import DetailModal
from src.ui.tui.screens.base import BaseWorkspace


class CompareWorkspace(BaseWorkspace):
    workspace_id = "compare"

    def compose(self) -> ComposeResult:
        yield Static("Network Behaviour Casebook — Baseline vs Investigation Comparison", classes="section-title")
        with Horizontal(classes="toolbar"):
            yield Input("", placeholder="Baseline PCAP path...", id="cmp-base")
            yield Input("", placeholder="Investigation PCAP path...", id="cmp-inv")
            yield Button("Run Diff", variant="success", id="cmp-run")
            yield Button("Use Saved Baseline", id="cmp-use-saved")
        yield Static("No comparison loaded yet.", id="cmp-compat-line", classes="muted-text")
        yield Static("Compatibility Safeguards", classes="section-title")
        yield DataTable(id="cmp-safeguards-tbl", cursor_type="row")
        yield Static("Behavioural Differences (Enter to inspect, A/X/B/U via buttons)", classes="section-title")
        yield DataTable(id="cmp-diffs-tbl", cursor_type="row")
        with Horizontal(classes="toolbar"):
            yield Button("Accept Hyp.", id="cmp-accept")
            yield Button("Reject Hyp.", id="cmp-reject")
            yield Button("Mark Benign", id="cmp-benign")
            yield Button("Mark Unresolved", id="cmp-unresolved")
        yield Static("Select a behavioural difference row to view OBSERVATION / INFERENCE / ALTERNATIVE / UNKNOWN.", id="cmp-detail", classes="detail-pane", markup=False)

    def on_mount(self) -> None:
        self.query_one("#cmp-safeguards-tbl", DataTable).add_columns("Safeguard", "Status", "Metric", "Detail")
        self.query_one("#cmp-diffs-tbl", DataTable).add_columns("Sev", "Diff ID", "Category", "Conf", "Status", "Hyp", "Title")
        self.refresh_workspace()

    def _diff_lookup(self) -> dict[str, dict]:
        comp = self.wb_app.ctx.active_comparison or {}
        return {d["diff_id"]: d for d in comp.get("diffs", [])}

    def refresh_workspace(self) -> None:
        comp = self.wb_app.ctx.active_comparison
        compat_w = self.query_one("#cmp-compat-line", Static)
        sg_tbl = self.query_one("#cmp-safeguards-tbl", DataTable)
        d_tbl = self.query_one("#cmp-diffs-tbl", DataTable)
        sg_tbl.clear()
        d_tbl.clear()

        if not comp:
            compat_w.update("No comparison loaded. Provide baseline + incident PCAPs or select a comparison case in Casebook.")
            return

        compat_w.update(
            f"{comp.get('compatibility_summary', '')}  |  "
            f"Baseline: {comp.get('baseline_meta', {}).get('filename', '?')}  vs  "
            f"Investigation: {comp.get('investigation_meta', {}).get('filename', '?')}  |  "
            f"Diffs: {len(comp.get('diffs', []))}"
        )
        for s in comp.get("safeguards", []):
            sg_tbl.add_row(s["name"], s["status"].upper(), s.get("metric", ""), s.get("detail", ""))

        decisions = self.wb_app.ctx.decisions
        for d in comp.get("diffs", []):
            did = d["diff_id"]
            dec = decisions.get(did, {})
            d_tbl.add_row(
                d["severity"].upper(),
                did,
                d["category"],
                d["confidence"],
                dec.get("status", d.get("status", "open")),
                dec.get("hypothesis_state", d.get("hypothesis_state", "pending")),
                d["title"][:56],
                key=did,
            )

    def _show_diff(self, diff_id: str) -> None:
        diff = self._diff_lookup().get(diff_id)
        if not diff:
            return
        self.wb_app.ctx.set_selection("diff", diff_id, diff["title"], diff)
        text = (
            f"{diff_id} [{diff['category']}] — {diff['title']}\n"
            f"BASELINE:      {diff['baseline_observation']}\n"
            f"INVESTIGATION: {diff['investigation_observation']}\n"
            f"DELTA:         {diff['measured_difference']}\n"
            f"WINDOW:        {diff['time_window']}\n"
            f"OBSERVATION:   {diff['observation']}\n"
            f"INFERENCE:     {diff['inference']}\n"
            f"ALTERNATIVE:   {diff['alternative_explanation']}\n"
            f"UNKNOWN:       {diff['unknown']}\n"
            f"PACKETS:       base={diff.get('baseline_packet_refs', [])[:12]} inc={diff.get('investigation_packet_refs', [])[:12]}"
        )
        self.query_one("#cmp-detail", Static).update(text)

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.data_table.id == "cmp-diffs-tbl" and event.row_key.value:
            self._show_diff(str(event.row_key.value))

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id == "cmp-diffs-tbl" and event.row_key.value:
            did = str(event.row_key.value)
            diff = self._diff_lookup().get(did)
            if diff:
                self.wb_app.push_screen(DetailModal(f"Behaviour Diff {did}", diff))

    def focus_search(self) -> bool:
        self.query_one("#cmp-inv", Input).focus()
        return True

    def on_button_pressed(self, event: Button.Pressed) -> None:
        app = self.wb_app
        if event.button.id == "cmp-use-saved":
            latest = app.db.get_latest_baseline()
            if latest:
                self.query_one("#cmp-base", Input).value = latest["pcap_path"]
                app.set_status(f"Loaded saved baseline '{latest['name']}'.")
            else:
                app.set_status("No saved baseline found. Save one in PCAP Lab or via `npa baseline save`.")
            return
        if event.button.id == "cmp-run":
            base_p = self.query_one("#cmp-base", Input).value.strip()
            inv_p = self.query_one("#cmp-inv", Input).value.strip()
            if not base_p or not inv_p:
                app.set_status("Provide both baseline and investigation PCAP paths.")
                return
            try:
                cid, _comp, _b, _i = app.casebook.open_comparison_case(
                    baseline_path=base_p,
                    incident_path=inv_p,
                    profile_name=app.prefs.active_profile,
                    save_case=True,
                )
            except Exception as exc:
                app.set_status(f"Comparison failed: {exc}")
                return
            if cid:
                app.load_case_into_context(cid)
            self.refresh_workspace()
            return

        sel = app.ctx.selected
        if sel.target_type != "diff" or not sel.target_id or not app.ctx.active_case_id:
            app.set_status("Select a diff row in an active saved case first.")
            return
        cid = app.ctx.active_case_id
        if event.button.id == "cmp-accept":
            app.casebook.set_hypothesis(cid, sel.target_id, "accepted")
        elif event.button.id == "cmp-reject":
            app.casebook.set_hypothesis(cid, sel.target_id, "rejected")
        elif event.button.id == "cmp-benign":
            app.casebook.set_finding_status(cid, sel.target_id, "benign")
        elif event.button.id == "cmp-unresolved":
            app.casebook.set_finding_status(cid, sel.target_id, "unresolved")
        app.ctx.decisions = app.db.get_finding_decisions(cid)
        self.refresh_workspace()
