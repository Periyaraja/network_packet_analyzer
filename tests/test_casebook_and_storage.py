"""Tests for SQLite casebook persistence, notes, hypotheses, bookmarks, labels, and layouts."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from src.casebook.manager import CasebookManager
from src.config.settings import DEFAULT_KEYBINDINGS, WorkspaceLayout, detect_keybinding_conflicts
from src.storage.workspace_db import WorkspaceDB
from tests.pcap_factory import generate_incident_pcap


class TestCasebookAndStorage(unittest.TestCase):
    def test_case_notes_hypotheses_status_bookmarks_labels(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = WorkspaceDB(root / "ws.db")
            mgr = CasebookManager(db)

            db.set_endpoint_label("192.168.1.10", "My Laptop", category="workstation", notes="Primary dev machine")
            pcap = generate_incident_pcap(root / "inc.pcap")
            cid, res = mgr.open_analysis_case(pcap, backend_pref="basic", save_case=True)
            assert cid is not None
            self.assertTrue(res.findings)

            # Manual label propagates into endpoint inventory
            ep_map = {e.ip: e for e in res.endpoints}
            self.assertEqual(ep_map["192.168.1.10"].manual_label, "My Laptop")

            first_fid = res.findings[0].finding_id
            mgr.set_hypothesis(cid, first_fid, "rejected")
            mgr.set_finding_status(cid, first_fid, "benign")
            note = mgr.add_note(cid, "Expected lab test scan.", target_type="finding", target_id=first_fid)
            bm = db.add_bookmark("finding", first_fid, "Scan finding", "Review later", case_id=cid)

            full = mgr.load_case_full(cid)
            self.assertEqual(full["decisions"][first_fid]["hypothesis_state"], "rejected")
            self.assertEqual(full["decisions"][first_fid]["status"], "benign")
            self.assertEqual(full["notes"][0]["note_id"], note["note_id"])
            self.assertEqual(full["bookmarks"][0]["bookmark_id"], bm["bookmark_id"])

            # Evidence inspection helper
            ev = mgr.inspect_evidence(cid, first_fid)
            self.assertEqual(ev["kind"], "finding")

            # Filters, favourites, baselines, layouts
            db.save_filter("dns-only", "dns", "all")
            self.assertEqual(db.list_saved_filters()[0]["expression"], "dns")
            db.save_favourite_command("quick-dns", "npa analyze cap.pcap --profile dns-audit")
            self.assertEqual(len(db.list_favourite_commands()), 1)
            layout = WorkspaceLayout(name="minimal", panel_order=["active_case", "recent_findings"], hidden_panels=["recent_pcaps"])
            db.save_layout(layout)
            self.assertEqual(db.list_layouts()["minimal"].visible_panels()[:2], ["active_case", "recent_findings"])

    def test_keybinding_conflict_detection(self) -> None:
        self.assertEqual(detect_keybinding_conflicts(DEFAULT_KEYBINDINGS), {})
        bad = dict(DEFAULT_KEYBINDINGS)
        bad["note"] = bad["bookmark"]
        conflicts = detect_keybinding_conflicts(bad)
        self.assertIn("b", conflicts)
        self.assertEqual(set(conflicts["b"]), {"bookmark", "note"})


if __name__ == "__main__":
    unittest.main()
