"""Reusable Textual modals: Help, Confirm, Note Editor (unsaved guard), Drill-Down, Labels, Compare."""

from __future__ import annotations

import json
from typing import Any

from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Static, TextArea

from src.config.settings import KEYBINDING_DESCRIPTIONS


class ConfirmModal(ModalScreen[bool]):
    """Simple yes/no confirmation modal."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def __init__(self, title: str, message: str, confirm_label: str = "Confirm") -> None:
        super().__init__()
        self._title = title
        self._message = message
        self._confirm_label = confirm_label

    def compose(self) -> ComposeResult:
        with Vertical(id="modal-card"):
            yield Static(self._title, id="modal-title")
            yield Static(self._message)
            with Horizontal(id="modal-actions"):
                yield Button("Cancel", id="btn-cancel")
                yield Button(self._confirm_label, variant="warning", id="btn-confirm")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "btn-confirm")

    def action_cancel(self) -> None:
        self.dismiss(False)


class HelpModal(ModalScreen[None]):
    """Displays active configurable keyboard shortcuts and workspace numbers."""

    BINDINGS = [("escape", "close", "Close"), ("q", "close", "Close")]

    def __init__(self, keybindings: dict[str, str]) -> None:
        super().__init__()
        self._keybindings = keybindings

    def compose(self) -> ComposeResult:
        lines: list[str] = ["Active Keyboard Shortcuts (configurable in Preferences):"]
        lines.append("")
        for action, key in self._keybindings.items():
            desc = KEYBINDING_DESCRIPTIONS.get(action, action)
            lines.append(f"  {key:<16}  {desc}")
        lines.append("")
        lines.append("  F1-F10            Help / Live / Filter / Diff / Flows / Find / DNS / Hosts / Note / Quit")
        lines.append("  :                 Command line (demo | live <nic> | stop | analyze | compare | filter | note | export | doctor | rules | q)")
        lines.append("  Tab / Shift+Tab   Cycle focused panel")
        lines.append("  Enter             Drill into selected row")
        lines.append("  Esc               Back / dismiss modal / exit text input")
        lines.append("")
        lines.append("Safety: Shortcuts pause automatically while typing in text inputs.")
        with Vertical(id="modal-card"):
            yield Static("Keyboard Shortcut Reference", id="modal-title")
            with VerticalScroll():
                yield Static("\n".join(lines))
            with Horizontal(id="modal-actions"):
                yield Button("Close", id="btn-close")

    def on_button_pressed(self, _event: Button.Pressed) -> None:
        self.dismiss(None)

    def action_close(self) -> None:
        self.dismiss(None)


class DetailModal(ModalScreen[None]):
    """Displays structured drill-down details for a packet, flow, finding, diff, or endpoint."""

    BINDINGS = [("escape", "close", "Close"), ("enter", "close", "Close")]

    def __init__(self, title: str, payload: dict[str, Any]) -> None:
        super().__init__()
        self._title = title
        self._payload = payload

    def compose(self) -> ComposeResult:
        text = json.dumps(self._payload, indent=2, default=str)
        with Vertical(id="modal-card"):
            yield Static(self._title, id="modal-title", markup=False)
            with VerticalScroll():
                yield Static(text, markup=False)
            with Horizontal(id="modal-actions"):
                yield Button("Close", id="btn-close")

    def on_button_pressed(self, _event: Button.Pressed) -> None:
        self.dismiss(None)

    def action_close(self) -> None:
        self.dismiss(None)


class NoteEditorModal(ModalScreen[str | None]):
    """Investigation note editor with unsaved-changes discard warning."""

    BINDINGS = [("escape", "try_dismiss", "Close")]

    def __init__(self, title: str = "New Investigation Note", context_label: str = "") -> None:
        super().__init__()
        self._title = title
        self._context_label = context_label
        self._initial = ""

    def compose(self) -> ComposeResult:
        with Vertical(id="modal-card"):
            yield Static(self._title, id="modal-title")
            if self._context_label:
                yield Static(f"Target: {self._context_label}", classes="muted-text")
            yield TextArea("", id="note-editor")
            with Horizontal(id="modal-actions"):
                yield Button("Discard", id="btn-cancel")
                yield Button("Save Note", variant="success", id="btn-save")

    def on_mount(self) -> None:
        self.query_one("#note-editor", TextArea).focus()

    def _is_dirty(self) -> bool:
        return bool(self.query_one("#note-editor", TextArea).text.strip() != self._initial)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-save":
            text = self.query_one("#note-editor", TextArea).text.strip()
            self.dismiss(text if text else None)
        else:
            self.action_try_dismiss()

    def action_try_dismiss(self) -> None:
        if not self._is_dirty():
            self.dismiss(None)
            return

        def _after_confirm(discard: bool | None) -> None:
            if discard:
                self.dismiss(None)

        self.app.push_screen(
            ConfirmModal(
                "Discard Unsaved Note?",
                "You have unsaved investigation note text. Discard changes?",
                confirm_label="Discard",
            ),
            _after_confirm,
        )


class LabelEditorModal(ModalScreen[dict[str, str] | None]):
    """Manual Endpoint Notebook label editor (stored as manual metadata only)."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def __init__(self, ip: str = "", label: str = "", category: str = "host", notes: str = "") -> None:
        super().__init__()
        self._ip = ip
        self._label = label
        self._category = category
        self._notes = notes

    def compose(self) -> ComposeResult:
        with Vertical(id="modal-card"):
            yield Static("Endpoint Notebook — Manual Label", id="modal-title")
            yield Static("Labels are manual analyst notes and are kept distinct from packet observations.", classes="muted-text")
            yield Static("IP Address:")
            yield Input(self._ip, placeholder="e.g. 192.168.1.10", id="lbl-ip")
            yield Static("Manual Label:")
            yield Input(self._label, placeholder="e.g. My Laptop", id="lbl-name")
            yield Static("Category:")
            yield Input(self._category, placeholder="host / router / server / vm / dns", id="lbl-cat")
            yield Static("Notes:")
            yield Input(self._notes, placeholder="Optional context", id="lbl-notes")
            with Horizontal(id="modal-actions"):
                yield Button("Cancel", id="btn-cancel")
                yield Button("Save Label", variant="success", id="btn-save")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id != "btn-save":
            self.dismiss(None)
            return
        ip = self.query_one("#lbl-ip", Input).value.strip()
        name = self.query_one("#lbl-name", Input).value.strip()
        cat = self.query_one("#lbl-cat", Input).value.strip() or "host"
        notes = self.query_one("#lbl-notes", Input).value.strip()
        if not ip or not name:
            return
        self.dismiss({"ip": ip, "label": name, "category": cat, "notes": notes})

    def action_cancel(self) -> None:
        self.dismiss(None)
