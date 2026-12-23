"""Textual Command Palette modal wrapping `palette_actions`."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Input, OptionList, Static
from textual.widgets.option_list import Option

from src.ui.tui.palette_actions import (
    DEFAULT_PALETTE_ACTIONS,
    PaletteAction,
    filter_palette_actions,
    fuzzy_score,
)

__all__ = [
    "CommandPaletteModal",
    "DEFAULT_PALETTE_ACTIONS",
    "PaletteAction",
    "filter_palette_actions",
    "fuzzy_score",
]


class CommandPaletteModal(ModalScreen[str | None]):
    """Ctrl+P fuzzy command palette returning the selected action_id."""

    BINDINGS = [("escape", "cancel", "Close")]

    def __init__(self, actions: tuple[PaletteAction, ...] = DEFAULT_PALETTE_ACTIONS) -> None:
        super().__init__()
        self._all_actions = actions
        self._filtered: list[PaletteAction] = list(actions)

    def compose(self) -> ComposeResult:
        with Vertical(id="modal-card"):
            yield Static("Command Palette  (type to fuzzy-search actions)", id="modal-title")
            yield Input("", placeholder="Search: compare, dns, note, report, layout...", id="palette-input")
            yield OptionList(id="palette-list")
            with Horizontal(id="modal-actions"):
                yield Button("Cancel", id="btn-cancel")

    def on_mount(self) -> None:
        self._populate("")
        self.query_one("#palette-input", Input).focus()

    def _populate(self, query: str) -> None:
        self._filtered = filter_palette_actions(query, self._all_actions)
        opt_list = self.query_one("#palette-list", OptionList)
        opt_list.clear_options()
        for act in self._filtered:
            opt_list.add_option(Option(f"[{act.category}] {act.title}", id=act.action_id))
        if self._filtered:
            opt_list.highlighted = 0

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "palette-input":
            self._populate(event.value)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "palette-input" and self._filtered:
            opt_list = self.query_one("#palette-list", OptionList)
            idx = opt_list.highlighted if opt_list.highlighted is not None else 0
            idx = max(0, min(idx, len(self._filtered) - 1))
            self.dismiss(self._filtered[idx].action_id)

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        if event.option_id is not None:
            self.dismiss(str(event.option_id))

    def on_button_pressed(self, _event: Button.Pressed) -> None:
        self.dismiss(None)

    def action_cancel(self) -> None:
        self.dismiss(None)
