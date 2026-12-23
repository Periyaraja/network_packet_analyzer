"""Permanent automated verification checklist for UI geometry, REPL, shortcuts, and capture checks."""

from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path

from src.capture.interfaces import EXTCAP_NAMES, check_capture_permission, list_interfaces

try:
    import textual  # noqa: F401
    HAS_TEXTUAL = True
except ImportError:
    HAS_TEXTUAL = False

_WORKSPACES = [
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


class TestInterfaceAndPermissionChecklist(unittest.TestCase):
    def test_no_extcap_in_default_interface_list(self) -> None:
        ifaces = list_interfaces(include_extcap=False)
        for iface in ifaces:
            self.assertNotIn(iface.name.lower(), EXTCAP_NAMES)

    def test_permission_check_returns_structured_tuple(self) -> None:
        ok, detail, hint = check_capture_permission()
        self.assertIsInstance(ok, bool)
        self.assertTrue(detail)
        if not ok:
            self.assertTrue(hint)

    def test_validate_interface_name_blocks_injection_and_traversal(self) -> None:
        from src.capture.live_capture import validate_interface_name
        self.assertEqual(validate_interface_name("wlp0s20f3"), "wlp0s20f3")
        self.assertEqual(validate_interface_name("eth0.10"), "eth0.10")
        for bad in ("", "  ", "-Xlua_script:evil", "../escape", "eth0/foo", "eth0;id"):
            with self.assertRaises(ValueError, msg=f"Should reject {bad!r}"):
                validate_interface_name(bad)


@unittest.skipUnless(HAS_TEXTUAL, "Textual not installed")
class TestTuiChecklistAudit(unittest.TestCase):
    def test_zero_clipping_and_stack_overlap_across_sizes(self) -> None:
        from src.storage.workspace_db import WorkspaceDB
        from src.ui.tui.app import NpaWorkbenchApp

        async def _run() -> None:
            for cols, rows in ((80, 24), (120, 30), (160, 40)):
                with tempfile.TemporaryDirectory() as tmp:
                    db = WorkspaceDB(Path(tmp) / "ws.db")
                    app = NpaWorkbenchApp(db=db)
                    async with app.run_test(size=(cols, rows)) as pilot:
                        await pilot.pause()
                        app._run_command("demo")
                        await pilot.pause()
                        hb = app.query_one("#header-block").region
                        mh = app.query_one("#workspace-host").region
                        fb = app.query_one("#footer-block").region
                        self.assertEqual(hb.bottom, mh.y)
                        self.assertEqual(mh.bottom, fb.y)
                        self.assertEqual(fb.bottom, rows)
                        for key, ws in _WORKSPACES:
                            await pilot.press(key)
                            await pilot.pause()
                            self.assertEqual(app.ctx.active_workspace, ws, f"{cols}x{rows} key={key}")
                            for tb in app.query(".toolbar"):
                                tbr = tb.region
                                for ch in tb.children:
                                    cr = ch.region
                                    self.assertGreater(cr.width, 0, f"{cols}x{rows} {ws} {ch}")
                                    self.assertGreater(cr.height, 0, f"{cols}x{rows} {ws} {ch}")
                                    self.assertLessEqual(cr.right, tbr.right, f"{cols}x{rows} {ws} {ch} clipped")
                                    self.assertLessEqual(cr.bottom, tbr.bottom, f"{cols}x{rows} {ws} {ch} clipped-b")
                        for btn in app.query(".fkey-btn"):
                            self.assertFalse(btn.can_focus)
                            self.assertLessEqual(btn.region.right, cols)

        asyncio.run(_run())

    def test_repl_commands_and_typing_guard(self) -> None:
        from textual.widgets import Input
        from src.storage.workspace_db import WorkspaceDB
        from src.ui.tui.app import NpaWorkbenchApp

        async def _run() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                db = WorkspaceDB(Path(tmp) / "ws.db")
                app = NpaWorkbenchApp(db=db)
                async with app.run_test(size=(120, 30)) as pilot:
                    await pilot.pause()
                    app._run_command("demo")
                    await pilot.pause()
                    self.assertIsNotNone(app.ctx.active_comparison)

                    # Typing shortcuts inside :command input must NOT switch workspaces or trigger modals
                    cmd_inp = app.query_one("#cmd-input", Input)
                    cmd_inp.focus()
                    await pilot.press("1", "b", "n", "c", "r", "space")
                    await pilot.pause()
                    self.assertEqual(app.ctx.active_workspace, "compare")
                    self.assertEqual(len(app.screen_stack), 1)
                    await pilot.press("escape")
                    await pilot.pause()

                    # Test core REPL commands
                    app._run_command("iface")
                    self.assertIn("NICs", app.ctx.status_message)
                    app._run_command("note Verified via automated checklist.")
                    self.assertGreaterEqual(len(db.list_notes(app.ctx.active_case_id)), 1)
                    app._run_command("label 192.168.1.10 TestLaptop host")
                    self.assertEqual(db.get_endpoint_labels()["192.168.1.10"]["label"], "TestLaptop")
                    app._run_command("filter DNS")
                    await pilot.pause()
                    self.assertEqual(app.ctx.active_workspace, "flows")
                    app._run_command("clear")
                    self.assertEqual(app.ctx.active_filter, "")
                    app._run_command("export markdown")
                    self.assertIn("Report exported", app.ctx.status_message) if "Report exported" in app.ctx.status_message else self.assertIn("Exported", app.ctx.status_message)
                    app._run_command("profile dns-audit")
                    self.assertEqual(app.prefs.active_profile, "dns-audit")
                    app._run_command("doctor")
                    await pilot.pause()
                    self.assertGreater(len(app.screen_stack), 1)
                    await pilot.press("escape")
                    await pilot.pause()
                    app._run_command("rules")
                    await pilot.pause()
                    self.assertGreater(len(app.screen_stack), 1)
                    await pilot.press("escape")
                    await pilot.pause()
                    app._run_command("nosuchcmd")
                    self.assertIn("Unknown command", app.ctx.status_message)

                    # F-keys all route cleanly
                    for fk, expected_ws in (("f2", "live"), ("f4", "compare"), ("f5", "flows"), ("f6", "findings"), ("f7", "dns"), ("f8", "endpoints")):
                        await pilot.press(fk)
                        await pilot.pause()
                        self.assertEqual(app.ctx.active_workspace, expected_ws)

                    # Live toolbar inputs and buttons are all visible side-by-side
                    await pilot.press("f2")
                    await pilot.pause()
                    iface_r = app.query_one("#live-iface").region
                    flt_r = app.query_one("#live-filter").region
                    start_r = app.query_one("#live-start").region
                    self.assertGreater(iface_r.width, 8)
                    self.assertGreater(flt_r.width, 8)
                    self.assertLessEqual(start_r.right, 120)

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
