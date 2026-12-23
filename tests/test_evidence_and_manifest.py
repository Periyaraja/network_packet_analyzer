"""Tests for evidence integrity, manifest creation/verification, and non-mutation of PCAPs."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from src.casebook.manager import CasebookManager
from src.reports.manifest import verify_manifest
from src.storage.workspace_db import WorkspaceDB
from src.utils.hashing import sha256_file
from tests.pcap_factory import generate_baseline_pcap, generate_incident_pcap


class TestEvidenceAndManifest(unittest.TestCase):
    def test_export_manifest_verifies_and_detects_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = WorkspaceDB(root / "ws.db")
            mgr = CasebookManager(db)
            base = generate_baseline_pcap(root / "baseline.pcap")
            inc = generate_incident_pcap(root / "incident.pcap")
            orig_base_hash = sha256_file(base)
            orig_inc_hash = sha256_file(inc)

            cid, _comp, _b, _i = mgr.open_comparison_case(base, inc, backend_pref="basic", save_case=True)
            assert cid is not None
            mgr.add_note(cid, "Verified host 192.168.1.10 belongs to test lab.")
            exported = mgr.export_case(cid, output_path=root / "report.md", fmt="markdown")

            manifest_path = Path(exported["manifest_path"])
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            ok, errs = verify_manifest(manifest)
            self.assertTrue(ok, f"Unexpected verification errors: {errs}")
            self.assertEqual(manifest["capture_sha256"], orig_inc_hash)
            self.assertEqual(manifest["secondary_capture_sha256"], orig_base_hash)
            self.assertIn("NOT constitute legal chain-of-custody", manifest["disclaimer"])

            # Verify original PCAP files untouched
            self.assertEqual(sha256_file(base), orig_base_hash)
            self.assertEqual(sha256_file(inc), orig_inc_hash)

            # Tamper with investigator annotations and confirm detection
            manifest["investigator_annotations"]["notes"][0]["content"] = "TAMPERED"
            ok_tampered, errs_tampered = verify_manifest(manifest)
            self.assertFalse(ok_tampered)
            self.assertTrue(any("investigator_annotations" in e for e in errs_tampered))

            # Also verify JSON export format
            exported_json = mgr.export_case(cid, output_path=root / "report.json", fmt="json")
            data = json.loads(Path(exported_json["report_path"]).read_text(encoding="utf-8"))
            self.assertIn("manifest", data)
            ok_j, _ = verify_manifest(data["manifest"])
            self.assertTrue(ok_j)


if __name__ == "__main__":
    unittest.main()
