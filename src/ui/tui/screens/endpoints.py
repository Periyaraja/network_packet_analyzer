"""Workspace 8: Endpoint Inventory & Manual Endpoint Notebook."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Horizontal
from textual.widgets import Button, DataTable, Input, Static

from src.ui.tui.modals import DetailModal, LabelEditorModal
from src.ui.tui.screens.base import BaseWorkspace
from src.utils.time_utils import format_bytes


class EndpointsWorkspace(BaseWorkspace):
    workspace_id = "endpoints"

    def compose(self) -> ComposeResult:
        yield Static("Endpoint Inventory — Observed Traffic + Manual Notebook Labels", classes="section-title")
        with Horizontal(classes="toolbar"):
            yield Input("", placeholder="Filter IP, manual label, category, protocol...", id="ep-filter")
            yield Button("Edit / Add Label", variant="success", id="ep-edit-label")
            yield Button("Delete Label", id="ep-del-label")
        yield Static("Manual labels are analyst annotations stored locally and tagged [manual] to stay distinct from observed facts.", classes="muted-text")
        yield DataTable(id="ep-table", cursor_type="row")
        yield Static("Select an endpoint to inspect observed metrics and manual notes.", id="ep-detail", classes="detail-pane", markup=False)

    def on_mount(self) -> None:
        self.query_one("#ep-table", DataTable).add_columns(
            "IP", "Label [manual]", "Category", "Scope", "Sent", "Recv", "Peers", "DNS"
        )
        self.refresh_workspace()

    def _endpoints(self) -> list[dict]:
        an = self.wb_app.ctx.active_analysis or {}
        labels = self.wb_app.db.get_endpoint_labels()
        rows: list[dict] = []
        seen: set[str] = set()
        for e in an.get("endpoints", []):
            item = dict(e)
            lbl = labels.get(item["ip"])
            if lbl:
                item["manual_label"] = lbl["label"]
                item["manual_category"] = lbl["category"]
                item["manual_notes"] = lbl["notes"]
            rows.append(item)
            seen.add(item["ip"])
        # Also list saved notebook entries not in the current capture so users can manage them
        for ip, lbl in sorted(labels.items()):
            if ip not in seen:
                rows.append(
                    {
                        "ip": ip,
                        "manual_label": lbl["label"],
                        "manual_category": lbl["category"],
                        "manual_notes": lbl["notes"],
                        "is_private": False,
                        "bytes_sent": 0,
                        "bytes_received": 0,
                        "unique_peers": 0,
                        "dns_queries": 0,
                        "protocols": [],
                        "dst_ports_contacted": [],
                        "dst_ports_served": [],
                        "notebook_only": True,
                    }
                )
        return rows

    def refresh_workspace(self) -> None:
        needle = self.query_one("#ep-filter", Input).value.strip().lower()
        tbl = self.query_one("#ep-table", DataTable)
        tbl.clear()
        for e in self._endpoints():
            hay = f"{e['ip']} {e.get('manual_label') or ''} {e.get('manual_category') or ''} {' '.join(e.get('protocols', []))}".lower()
            if needle and needle not in hay:
                continue
            scope = "notebook" if e.get("notebook_only") else ("private" if e.get("is_private") else "external")
            tbl.add_row(
                e["ip"],
                e.get("manual_label") or "-",
                e.get("manual_category") or "-",
                scope,
                format_bytes(int(e.get("bytes_sent", 0))),
                format_bytes(int(e.get("bytes_received", 0))),
                str(e.get("unique_peers", 0)),
                str(e.get("dns_queries", 0)),
                key=e["ip"],
            )

    def focus_search(self) -> bool:
        self.query_one("#ep-filter", Input).focus()
        return True

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "ep-filter":
            self.refresh_workspace()

    def _get_ep(self, ip: str) -> dict | None:
        for e in self._endpoints():
            if e["ip"] == ip:
                return e
        return None

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.data_table.id == "ep-table" and event.row_key.value:
            e = self._get_ep(str(event.row_key.value))
            if not e:
                return
            lbl = e.get("manual_label") or "(unlabeled)"
            self.wb_app.ctx.set_selection("endpoint", e["ip"], f"{e['ip']} [{lbl}]", e)
            self.query_one("#ep-detail", Static).update(
                f"IP: {e['ip']}  |  Manual Label: {lbl} ({e.get('manual_category') or '-'})\n"
                f"Observed Protocols: {', '.join(e.get('protocols', [])) or 'none'}\n"
                f"Dst Ports Contacted: {e.get('dst_ports_contacted', [])[:15]}\n"
                f"Dst Ports Served: {e.get('dst_ports_served', [])[:15]}\n"
                f"Manual Notes: {e.get('manual_notes') or '-'}"
            )

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id == "ep-table" and event.row_key.value:
            e = self._get_ep(str(event.row_key.value))
            if e:
                self.wb_app.push_screen(DetailModal(f"Endpoint {e['ip']}", e))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        app = self.wb_app
        sel = app.ctx.selected
        if event.button.id == "ep-edit-label":
            cur = self._get_ep(sel.target_id) if sel.target_type == "endpoint" else None
            modal = LabelEditorModal(
                ip=cur["ip"] if cur else "",
                label=str(cur.get("manual_label") or "") if cur else "",
                category=str(cur.get("manual_category") or "host") if cur else "host",
                notes=str(cur.get("manual_notes") or "") if cur else "",
            )

            def _after(data: dict[str, str] | None) -> None:
                if data:
                    app.db.set_endpoint_label(data["ip"], data["label"], data["category"], data["notes"])
                    app.set_status(f"Saved manual label {data['ip']} -> {data['label']}.")
                    self.refresh_workspace()

            app.push_screen(modal, _after)
        elif event.button.id == "ep-del-label":
            if sel.target_type == "endpoint" and sel.target_id:
                app.db.delete_endpoint_label(sel.target_id)
                app.set_status(f"Removed manual label for {sel.target_id}.")
                self.refresh_workspace()
