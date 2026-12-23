"""Workspace 9: Evidence Timeline — chronological view of flows, DNS events, and findings."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Horizontal
from textual.widgets import DataTable, Input, Select, Static

from src.ui.tui.modals import DetailModal
from src.ui.tui.screens.base import BaseWorkspace


class TimelineWorkspace(BaseWorkspace):
    workspace_id = "timeline"

    def compose(self) -> ComposeResult:
        yield Static("Evidence Timeline — Chronological Investigation Sequence", classes="section-title")
        with Horizontal(classes="toolbar"):
            yield Input("", placeholder="Filter timeline by endpoint, rule, or text...", id="tl-filter")
            yield Select(
                [("all", "all"), ("finding", "finding"), ("dns", "dns"), ("flow_start", "flow_start")],
                value="all",
                allow_blank=False,
                id="tl-type",
            )
        yield DataTable(id="tl-table", cursor_type="row")
        yield Static("Highlight an event for packet/flow references (Enter for full detail, B to bookmark).", id="tl-detail", classes="detail-pane", markup=False)

    def on_mount(self) -> None:
        self.query_one("#tl-table", DataTable).add_columns("Timestamp (UTC)", "Type", "Sev", "Event ID", "Summary")
        self.refresh_workspace()

    def _events(self) -> list[dict]:
        an = self.wb_app.ctx.active_analysis or {}
        return list(an.get("timeline", []))

    def refresh_workspace(self) -> None:
        needle = self.query_one("#tl-filter", Input).value.strip().lower()
        kind = str(self.query_one("#tl-type", Select).value)
        tbl = self.query_one("#tl-table", DataTable)
        tbl.clear()
        for ev in self._events():
            if kind != "all" and ev.get("event_type") != kind:
                continue
            hay = f"{ev.get('summary')} {' '.join(ev.get('related_endpoints', []))} {ev.get('ref_id') or ''}".lower()
            if needle and needle not in hay:
                continue
            tbl.add_row(
                ev.get("timestamp_iso", ""),
                ev.get("event_type", ""),
                ev.get("severity", "").upper(),
                ev.get("event_id", ""),
                ev.get("summary", "")[:72],
                key=ev["event_id"],
            )

    def focus_search(self) -> bool:
        self.query_one("#tl-filter", Input).focus()
        return True

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "tl-filter":
            self.refresh_workspace()

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "tl-type":
            self.refresh_workspace()

    def _get_ev(self, eid: str) -> dict | None:
        for ev in self._events():
            if ev.get("event_id") == eid:
                return ev
        return None

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.data_table.id == "tl-table" and event.row_key.value:
            ev = self._get_ev(str(event.row_key.value))
            if not ev:
                return
            self.wb_app.ctx.set_selection("timeline", ev["event_id"], ev["summary"], ev)
            self.query_one("#tl-detail", Static).update(
                f"{ev['event_id']} [{ev['event_type']}] {ev['timestamp_iso']}\n"
                f"{ev['summary']}\n"
                f"Endpoints: {', '.join(ev.get('related_endpoints', []))} | Flow: {ev.get('flow_id') or '-'} | "
                f"Packets: {ev.get('packet_numbers', [])[:15]}"
            )

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id == "tl-table" and event.row_key.value:
            ev = self._get_ev(str(event.row_key.value))
            if ev:
                self.wb_app.push_screen(DetailModal(f"Timeline Event {ev['event_id']}", ev))
