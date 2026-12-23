"""Base widget class for all 12 independent workbench workspaces."""

from __future__ import annotations

from typing import TYPE_CHECKING

from textual.containers import Vertical

if TYPE_CHECKING:
    from src.ui.tui.app import NpaWorkbenchApp


class BaseWorkspace(Vertical):
    """Common contract for workspace panes mounted inside `#workspace-host`."""

    workspace_id: str = "base"

    @property
    def wb_app(self) -> "NpaWorkbenchApp":
        return self.app  # type: ignore[return-value]

    def refresh_workspace(self) -> None:
        """Refresh displayed widgets from shared context & SQLite state."""

    def focus_search(self) -> bool:
        """Focus the workspace's primary filter/search input when `/` is pressed."""
        return False
