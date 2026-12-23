"""Shared workbench session state preserved across all 12 TUI workspaces."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from src.capture.live_capture import LiveCaptureSession
from src.config.settings import WORKSPACE_LABELS


@dataclass
class SelectedEvidence:
    """Currently highlighted object across tables for B (bookmark), N (note), and Enter drill-down."""

    target_type: str = ""
    target_id: str = ""
    summary: str = ""
    detail: dict[str, Any] = field(default_factory=dict)

    @property
    def is_set(self) -> bool:
        return bool(self.target_type and self.target_id)


@dataclass
class WorkbenchContext:
    """Holds active investigation context independently from individual screen widgets."""

    active_workspace: str = "home"
    active_case_id: str | None = None
    active_case_title: str = "No active case"
    active_analysis: dict[str, Any] | None = None
    active_comparison: dict[str, Any] | None = None
    decisions: dict[str, dict[str, str]] = field(default_factory=dict)
    selected: SelectedEvidence = field(default_factory=SelectedEvidence)
    live_session: LiveCaptureSession | None = None
    active_filter: str = ""
    pending_note_dirty: bool = False
    status_message: str = "Ready. Press Ctrl+P for Command Palette or ? for shortcuts."

    def workspace_title(self) -> str:
        return WORKSPACE_LABELS.get(self.active_workspace, self.active_workspace)

    def clear_selection(self) -> None:
        self.selected = SelectedEvidence()

    def set_selection(
        self,
        target_type: str,
        target_id: str,
        summary: str,
        detail: dict[str, Any] | None = None,
    ) -> None:
        self.selected = SelectedEvidence(
            target_type=target_type,
            target_id=target_id,
            summary=summary,
            detail=dict(detail or {}),
        )
