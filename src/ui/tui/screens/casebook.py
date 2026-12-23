"""Workspace 10: Investigation Casebook — saved cases, notes, bookmarks, favourite commands."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Horizontal
from textual.widgets import Button, DataTable, Static

from src.ui.tui.screens.base import BaseWorkspace


class CasebookWorkspace(BaseWorkspace):
    workspace_id = "casebook"

    def compose(self) -> ComposeResult:
        yield Static("Investigation Casebook — Resume Cases, Notes, Bookmarks & Favourites", classes="section-title")
        with Horizontal(classes="toolbar"):
            yield Button("Resume Case", variant="success", id="cb-resume")
            yield Button("Note (N)", id="cb-add-note")
            yield Button("Export (R)", id="cb-export")
            yield Button("Del Bmk", id="cb-del-bm")
        yield Static("Saved Cases", classes="section-title")
        yield DataTable(id="cb-cases-tbl", cursor_type="row")
        yield Static("Investigator Notes (active case)", classes="section-title")
        yield DataTable(id="cb-notes-tbl", cursor_type="row")
        yield Static("Bookmarked Evidence", classes="section-title")
        yield DataTable(id="cb-bm-tbl", cursor_type="row")

    def on_mount(self) -> None:
        self.query_one("#cb-cases-tbl", DataTable).add_columns("Case ID", "Status", "Profile", "Title", "Updated")
        self.query_one("#cb-notes-tbl", DataTable).add_columns("Note ID", "Target", "Created", "Content")
        self.query_one("#cb-bm-tbl", DataTable).add_columns("Bookmark ID", "Type", "Target ID", "Summary")
        self.refresh_workspace()

    def refresh_workspace(self) -> None:
        app = self.wb_app
        c_tbl = self.query_one("#cb-cases-tbl", DataTable)
        c_tbl.clear()
        for c in app.db.list_cases(limit=50):
            c_tbl.add_row(c["case_id"], c["status"], c["profile_name"], c["title"][:44], c["updated_at"], key=c["case_id"])

        n_tbl = self.query_one("#cb-notes-tbl", DataTable)
        n_tbl.clear()
        for n in app.db.list_notes(case_id=app.ctx.active_case_id):
            n_tbl.add_row(n["note_id"], f"{n['target_type']}:{n['target_id']}", n["created_at"], n["content"][:64], key=n["note_id"])

        b_tbl = self.query_one("#cb-bm-tbl", DataTable)
        b_tbl.clear()
        for b in app.db.list_bookmarks(case_id=app.ctx.active_case_id):
            b_tbl.add_row(b["bookmark_id"], b["target_type"], b["target_id"], b["summary"][:56], key=b["bookmark_id"])

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id == "cb-cases-tbl" and event.row_key.value:
            self.wb_app.load_case_into_context(str(event.row_key.value))
            self.refresh_workspace()

    def _selected_row_key(self, table_id: str) -> str | None:
        tbl = self.query_one(f"#{table_id}", DataTable)
        if tbl.row_count == 0 or tbl.cursor_row is None:
            return None
        try:
            row_key, _ = tbl.coordinate_to_cell_key(tbl.cursor_coordinate)
            return str(row_key.value) if row_key.value is not None else None
        except Exception:
            return None

    def on_button_pressed(self, event: Button.Pressed) -> None:
        app = self.wb_app
        if event.button.id == "cb-resume":
            cid = self._selected_row_key("cb-cases-tbl")
            if cid:
                app.load_case_into_context(cid)
                self.refresh_workspace()
        elif event.button.id == "cb-add-note":
            app.action_note()
        elif event.button.id == "cb-export":
            app.action_generate_report()
        elif event.button.id == "cb-del-bm":
            bid = self._selected_row_key("cb-bm-tbl")
            if bid:
                app.db.delete_bookmark(bid)
                app.set_status(f"Deleted bookmark {bid}.")
                self.refresh_workspace()
