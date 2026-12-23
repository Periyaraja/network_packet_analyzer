"""Textual Pilot tests covering all 12 workspaces, palette, shortcuts, and safety guards."""

from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path

from src.ui.tui.palette_actions import filter_palette_actions

try:
    import textual  # noqa: F401
    HAS_TEXTUAL = True
except ImportError:
    HAS_TEXTUAL = False


class TestPaletteLogic(unittest.TestCase):
    def test_fuzzy_palette_compare_and_dns(self) -> None:
        cmp_hits = [a.title for a in filter_palette_actions("compare")]
        self.assertIn("Compare PCAP files", cmp_hits)
        self.assertIn("Compare against saved baseline", cmp_hits)
        self.assertIn("View previous comparison", cmp_hits)

        dns_hits = [a.title for a in filter_palette_actions("dns")]
        self.assertIn("Open DNS Lab", dns_hits)
        self.assertIn("Show DNS findings", dns_hits)
        self.assertIn("Filter DNS packets", dns_hits)
        self.assertIn("View DNS statistics", dns_hits)


@unittest.skipUnless(HAS_TEXTUAL, "Textual not installed; install `.[tui]` to run TUI Pilot tests")
class TestTuiWorkspaces(unittest.TestCase):
    def test_all_12_workspaces_palette_shortcuts_and_note_guard(self) -> None:
        from src.casebook.manager import CasebookManager
        from src.storage.workspace_db import WorkspaceDB
        from src.ui.tui.app import NpaWorkbenchApp
        from tests.pcap_factory import generate_baseline_pcap, generate_incident_pcap

        async def _run() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                db = WorkspaceDB(root / "ws.db")
                mgr = CasebookManager(db)
                base = generate_baseline_pcap(root / "baseline.pcap")
                inc = generate_incident_pcap(root / "incident.pcap")
                mgr.open_comparison_case(base, inc, backend_pref="basic", save_case=True)

                app = NpaWorkbenchApp(db=db)
                async with app.run_test(size=(120, 36)) as pilot:
                    await pilot.pause()
                    # Navigate all 12 workspaces via keyboard
                    expected_keys = [
                        ("1", "home"),
                        ("2", "live"),
                        ("3", "pcap_lab"),
                        ("4", "compare"),
                        ("5", "flows"),
                        ("6", "findings"),
                        ("7", "dns"),
                        ("8", "endpoints"),
                        ("9", "timeline"),
                        ("0", "casebook"),
                        ("-", "reports"),
                        ("=", "preferences"),
                    ]
                    for key, ws_id in expected_keys:
                        await pilot.press(key)
                        await pilot.pause()
                        self.assertEqual(app.ctx.active_workspace, ws_id)

                    # Command palette opens via Ctrl+P and searches
                    await pilot.press("ctrl+p")
                    await pilot.pause()
                    self.assertGreater(len(app.screen_stack), 1)
                    await pilot.press("escape")
                    await pilot.pause()

                    # Help modal via ?
                    await pilot.press("?")
                    await pilot.pause()
                    self.assertGreater(len(app.screen_stack), 1)
                    await pilot.press("escape")
                    await pilot.pause()

                    # Resize test (smaller SSH terminal)
                    await pilot.resize_terminal(80, 24)
                    await pilot.pause()
                    await pilot.press("1")
                    await pilot.pause()
                    self.assertEqual(app.ctx.active_workspace, "home")

                    # Unsaved note warning guard
                    await pilot.press("n")
                    await pilot.pause()
                    await pilot.press("a", "b", "c")
                    await pilot.press("escape")
                    await pilot.pause()
                    # Should push ConfirmModal on top of NoteEditorModal (stack depth == 3)
                    self.assertGreaterEqual(len(app.screen_stack), 3)

                    # Dismiss ConfirmModal and NoteEditorModal cleanly
                    await pilot.press("escape")
                    await pilot.pause()

                    # Verify extcap plugins are never returned as default capture interfaces
                    from src.capture.interfaces import EXTCAP_NAMES, list_interfaces
                    ifaces = list_interfaces(include_extcap=False)
                    for iface in ifaces:
                        self.assertNotIn(iface.name.lower(), EXTCAP_NAMES)

        asyncio.run(_run())

    def test_command_bar_demo_and_live_screen_render(self) -> None:
        from src.storage.workspace_db import WorkspaceDB
        from src.ui.tui.app import NpaWorkbenchApp

        async def _run() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                db = WorkspaceDB(root / "ws.db")
                app = NpaWorkbenchApp(db=db)
                async with app.run_test(size=(120, 32)) as pilot:
                    await pilot.pause()
                    app._run_command("demo")
                    await pilot.pause()
                    self.assertEqual(app.ctx.active_workspace, "compare", msg=app.ctx.status_message)
                    self.assertIsNotNone(app.ctx.active_comparison)
                    self.assertGreater(len(app.ctx.active_comparison["diffs"]), 0)
                    await pilot.press("f2")
                    await pilot.pause()
                    self.assertEqual(app.ctx.active_workspace, "live")
                    await pilot.press("f5")
                    await pilot.pause()
                    self.assertEqual(app.ctx.active_workspace, "flows")

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
