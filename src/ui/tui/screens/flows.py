"""Workspace 5: Flow Explorer — bidirectional flows with deterministic IDs and TCP progression."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Horizontal
from textual.widgets import Button, DataTable, Input, Static

from src.ui.tui.modals import DetailModal
from src.ui.tui.screens.base import BaseWorkspace
from src.utils.time_utils import format_bytes, format_duration


class FlowExplorerWorkspace(BaseWorkspace):
    workspace_id = "flows"

    def compose(self) -> ComposeResult:
        yield Static("Flow Explorer — Bidirectional Reconstructed Flows", classes="section-title")
        with Horizontal(classes="toolbar"):
            yield Input("", placeholder="Filter by IP, port, protocol, DNS, state, flow ID...", id="flow-filter")
            yield Button("Clear", id="flow-clear")
        yield Static("0 flows shown", id="flow-count", classes="muted-text")
        yield DataTable(id="flow-table", cursor_type="row")
        yield Static("Highlight a flow for TCP state progression and packet refs (Enter for full detail, B to bookmark).", id="flow-detail", classes="detail-pane", markup=False)

    def on_mount(self) -> None:
        self.query_one("#flow-table", DataTable).add_columns(
            "Flow ID", "Proto", "Initiator", "Responder", "Pkts F/R", "Bytes", "Duration", "State"
        )
        self.refresh_workspace()

    def _flows_list(self) -> list[dict]:
        an = self.wb_app.ctx.active_analysis or {}
        return list(an.get("flows", []))

    def refresh_workspace(self) -> None:
        flt_input = self.query_one("#flow-filter", Input)
        if self.wb_app.ctx.active_filter and not flt_input.value:
            flt_input.value = self.wb_app.ctx.active_filter
        needle = flt_input.value.strip().lower()
        tbl = self.query_one("#flow-table", DataTable)
        tbl.clear()
        shown = 0
        for f in self._flows_list():
            hay = " ".join(
                [
                    str(f.get("flow_id", "")),
                    str(f.get("protocol", "")),
                    str(f.get("initiator_ip", "")),
                    str(f.get("responder_ip", "")),
                    str(f.get("initiator_port", "")),
                    str(f.get("responder_port", "")),
                    str(f.get("current_state", "")),
                    " ".join(f.get("dns_domains", [])),
                    str(f.get("initiator_label") or ""),
                    str(f.get("responder_label") or ""),
                ]
            ).lower()
            if needle and needle not in hay:
                continue
            init_lbl = f" [{f['initiator_label']}]" if f.get("initiator_label") else ""
            resp_lbl = f" [{f['responder_label']}]" if f.get("responder_label") else ""
            ip_s = f"{f['initiator_ip']}{init_lbl}" + (f":{f['initiator_port']}" if f.get("initiator_port") is not None else "")
            rp_s = f"{f['responder_ip']}{resp_lbl}" + (f":{f['responder_port']}" if f.get("responder_port") is not None else "")
            tbl.add_row(
                f["flow_id"],
                f["protocol"],
                ip_s,
                rp_s,
                f"{f['packets_fwd']}/{f['packets_rev']}",
                format_bytes(int(f.get("total_bytes", 0))),
                format_duration(f.get("duration_seconds", 0.0)),
                f.get("current_state", ""),
                key=f["flow_id"],
            )
            shown += 1
        self.query_one("#flow-count", Static).update(f"{shown} flow(s) displayed")

    def focus_search(self) -> bool:
        self.query_one("#flow-filter", Input).focus()
        return True

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "flow-filter":
            self.wb_app.ctx.active_filter = event.value
            self.refresh_workspace()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "flow-clear":
            self.wb_app.ctx.active_filter = ""
            self.query_one("#flow-filter", Input).value = ""
            self.refresh_workspace()

    def _get_flow(self, flow_id: str) -> dict | None:
        for f in self._flows_list():
            if f.get("flow_id") == flow_id:
                return f
        return None

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.data_table.id == "flow-table" and event.row_key.value:
            f = self._get_flow(str(event.row_key.value))
            if not f:
                return
            self.wb_app.ctx.set_selection(
                "flow",
                f["flow_id"],
                f"{f['protocol']} {f['initiator_ip']} -> {f['responder_ip']} [{f['current_state']}]",
                f,
            )
            prog = " -> ".join(f.get("state_progression", []))
            self.query_one("#flow-detail", Static).update(
                f"{f['flow_id']} | Progression: {prog}\n"
                f"Flags fwd/rev: {f.get('tcp_flags_fwd_str', '') or '-'} / {f.get('tcp_flags_rev_str', '') or '-'} | "
                f"Unanswered: {f.get('unanswered_attempt')} | Terminated: {f.get('terminated')} ({f.get('termination_reason')})\n"
                f"Packet refs: {f.get('packet_numbers', [])[:25]}"
            )

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id == "flow-table" and event.row_key.value:
            f = self._get_flow(str(event.row_key.value))
            if f:
                self.wb_app.push_screen(DetailModal(f"Flow {f['flow_id']}", f))
