"""Workspace 12: Preferences & Shortcut Manager (profiles, layouts, color, keybinding conflict detection)."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.widgets import Button, DataTable, Input, Select, Static

from src.config.settings import (
    DEFAULT_KEYBINDINGS,
    HOME_PANELS,
    HOME_STATS,
    KEYBINDING_DESCRIPTIONS,
    WORKSPACE_IDS,
    WorkspaceLayout,
    detect_keybinding_conflicts,
)
from src.ui.tui.screens.base import BaseWorkspace


class PreferencesWorkspace(BaseWorkspace):
    workspace_id = "preferences"

    def compose(self) -> ComposeResult:
        with VerticalScroll():
            yield Static("Preferences, Analysis Profiles, Layouts & Shortcut Manager", classes="section-title")
            with Horizontal(classes="toolbar"):
                yield Select([], prompt="Active Profile", id="pref-profile")
                yield Select([(w, w) for w in WORKSPACE_IDS], value="home", allow_blank=False, id="pref-default-ws")
                yield Select([("dark", "dark"), ("none", "none")], value="dark", allow_blank=False, id="pref-color")
                yield Button("Compact", id="pref-compact")
                yield Button("Save", variant="success", id="pref-save")
            yield Static("Home Layout Customization (comma-separated)", classes="section-title")
            yield Static(f"Available panels: {', '.join(HOME_PANELS)}  |  Stats: {', '.join(HOME_STATS)}", classes="muted-text")
            with Horizontal(classes="toolbar"):
                yield Input("default", placeholder="Layout name", id="pref-layout-name")
                yield Input(",".join(HOME_PANELS), placeholder="Panel order", id="pref-panel-order")
                yield Input("", placeholder="Hidden panels", id="pref-hidden-panels")
                yield Input(",".join(HOME_STATS), placeholder="Dashboard stats", id="pref-stats")
                yield Button("Save Layout", id="pref-save-layout")
            yield Static("Keyboard Shortcut Manager (with live conflict detection)", classes="section-title")
            with Horizontal(classes="toolbar"):
                yield Select(
                    [(k, k) for k in DEFAULT_KEYBINDINGS],
                    value="bookmark",
                    allow_blank=False,
                    id="pref-bind-action",
                )
                yield Input("", placeholder="New key (e.g. b, ctrl+b, f2)", id="pref-bind-key")
                yield Button("Update Binding", id="pref-bind-apply")
                yield Button("Reset Defaults", id="pref-bind-reset")
            yield Static("", id="pref-status", classes="muted-text")
            yield DataTable(id="pref-keys-tbl", cursor_type="row")

    def on_mount(self) -> None:
        self.query_one("#pref-keys-tbl", DataTable).add_columns("Action", "Key", "Status", "Description")
        self.refresh_workspace()

    def refresh_workspace(self) -> None:
        app = self.wb_app
        prefs = app.prefs
        profiles = sorted(app.db.list_profiles().keys())
        sel_prof = self.query_one("#pref-profile", Select)
        sel_prof.set_options([(p, p) for p in profiles])
        if prefs.active_profile in profiles:
            sel_prof.value = prefs.active_profile
        self.query_one("#pref-default-ws", Select).value = prefs.default_workspace
        self.query_one("#pref-color", Select).value = prefs.color_mode

        layouts = app.db.list_layouts()
        cur_layout = layouts.get(prefs.active_layout) or layouts.get("default") or WorkspaceLayout()
        self.query_one("#pref-layout-name", Input).value = cur_layout.name
        self.query_one("#pref-panel-order", Input).value = ",".join(cur_layout.panel_order)
        self.query_one("#pref-hidden-panels", Input).value = ",".join(cur_layout.hidden_panels)
        self.query_one("#pref-stats", Input).value = ",".join(cur_layout.selected_stats)

        conflicts = detect_keybinding_conflicts(prefs.keybindings)
        tbl = self.query_one("#pref-keys-tbl", DataTable)
        tbl.clear()
        for action, key in prefs.keybindings.items():
            st = "CONFLICT" if key.lower() in conflicts else "OK"
            tbl.add_row(action, key, st, KEYBINDING_DESCRIPTIONS.get(action, action))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        app = self.wb_app
        status_w = self.query_one("#pref-status", Static)

        if event.button.id == "pref-compact":
            app.action_toggle_compact()
            status_w.update(f"Compact tables set to {app.prefs.compact_tables}.")
            return

        if event.button.id == "pref-save":
            prof_val = self.query_one("#pref-profile", Select).value
            if prof_val != Select.BLANK:
                app.prefs.active_profile = str(prof_val)
            app.prefs.default_workspace = str(self.query_one("#pref-default-ws", Select).value)
            app.prefs.color_mode = str(self.query_one("#pref-color", Select).value)
            app.db.save_preferences(app.prefs)
            app.apply_display_preferences()
            status_w.update("Preferences saved locally.")
            return

        if event.button.id == "pref-save-layout":
            name = self.query_one("#pref-layout-name", Input).value.strip() or "default"
            order = [x.strip() for x in self.query_one("#pref-panel-order", Input).value.split(",") if x.strip() in HOME_PANELS]
            hidden = [x.strip() for x in self.query_one("#pref-hidden-panels", Input).value.split(",") if x.strip() in HOME_PANELS]
            stats = [x.strip() for x in self.query_one("#pref-stats", Input).value.split(",") if x.strip() in HOME_STATS]
            layout = WorkspaceLayout(
                name=name,
                panel_order=order or list(HOME_PANELS),
                hidden_panels=hidden,
                selected_stats=stats or list(HOME_STATS),
                compact_tables=app.prefs.compact_tables,
            )
            app.db.save_layout(layout)
            app.prefs.active_layout = name
            app.db.save_preferences(app.prefs)
            status_w.update(f"Saved layout '{name}' and set active.")
            return

        if event.button.id == "pref-bind-apply":
            action = str(self.query_one("#pref-bind-action", Select).value)
            new_key = self.query_one("#pref-bind-key", Input).value.strip().lower()
            if not new_key:
                status_w.update("Enter a key name first.")
                return
            candidate = dict(app.prefs.keybindings)
            candidate[action] = new_key
            conflicts = detect_keybinding_conflicts(candidate)
            if conflicts:
                msg = "; ".join(f"'{k}' conflicts with {v}" for k, v in conflicts.items())
                status_w.update(f"BLOCKED — keybinding conflict detected: {msg}")
                return
            app.prefs.keybindings = candidate
            app.db.save_preferences(app.prefs)
            status_w.update(f"Updated '{action}' -> '{new_key}'.")
            self.refresh_workspace()
            return

        if event.button.id == "pref-bind-reset":
            app.prefs.keybindings = dict(DEFAULT_KEYBINDINGS)
            app.db.save_preferences(app.prefs)
            status_w.update("Keybindings reset to defaults.")
            self.refresh_workspace()
