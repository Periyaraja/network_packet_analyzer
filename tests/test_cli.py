"""End-to-end headless CLI tests (independent of Rich/Textual)."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from src.ui.cli import main
from tests.pcap_factory import generate_baseline_pcap, generate_incident_pcap


class TestCLI(unittest.TestCase):
    def _run_cli(self, argv: list[str], env_home: Path) -> tuple[int, str]:
        buf = io.StringIO()
        with patch.dict(os.environ, {"NPA_HOME": str(env_home), "NO_COLOR": "1"}):
            with redirect_stdout(buf):
                code = main(argv)
        return code, buf.getvalue()

    def test_analyze_compare_case_and_manifest_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "npa_home"
            base = generate_baseline_pcap(root / "baseline.pcap")
            inc = generate_incident_pcap(root / "incident.pcap")

            # doctor JSON
            _c, doc_out = self._run_cli(["doctor", "--json"], home)
            doc_data = json.loads(doc_out)
            self.assertTrue(any(r["name"] == "Python" for r in doc_data))

            # rules & profile & labels & baselines
            code, rules_out = self._run_cli(["rules"], home)
            self.assertEqual(code, 0)
            self.assertIn("SYN_SCAN", rules_out)

            code, _ = self._run_cli(["label", "set", "192.168.1.10", "My Laptop", "--category", "host"], home)
            self.assertEqual(code, 0)
            code, lbl_out = self._run_cli(["label", "list"], home)
            self.assertIn("My Laptop", lbl_out)

            code, _ = self._run_cli(["baseline", "save", "clean-lab", str(base)], home)
            self.assertEqual(code, 0)

            # analyze JSON
            code, an_out = self._run_cli(["analyze", str(inc), "--backend", "basic", "--save-case", "--json"], home)
            self.assertEqual(code, 0)
            an_data = json.loads(an_out)
            self.assertIn("case_id", an_data)
            cid = an_data["case_id"]

            # compare JSON + export
            rpt = root / "case_diff.md"
            code, cmp_out = self._run_cli(
                ["compare", str(base), str(inc), "--backend", "basic", "--save-case", "--export", str(rpt), "--json"],
                home,
            )
            self.assertEqual(code, 0)
            cmp_data = json.loads(cmp_out)
            self.assertTrue(cmp_data["diffs"])
            self.assertTrue(rpt.exists())
            manifest_path = root / "case_diff.manifest.json"
            self.assertTrue(manifest_path.exists())

            # verify manifest
            code, ver_out = self._run_cli(["verify-manifest", str(manifest_path)], home)
            self.assertEqual(code, 0)
            self.assertIn("VALID manifest", ver_out)

            # case note, hypothesis, status, show
            code, _ = self._run_cli(["case", "note", cid, "Checked during triage."], home)
            self.assertEqual(code, 0)
            first_fid = an_data["findings"][0]["finding_id"]
            code, _ = self._run_cli(["case", "hypothesis", cid, first_fid, "accept"], home)
            self.assertEqual(code, 0)
            code, _ = self._run_cli(["case", "status", cid, first_fid, "unresolved"], home)
            self.assertEqual(code, 0)
            code, show_out = self._run_cli(["case", "show", cid], home)
            self.assertEqual(code, 0)
            self.assertIn("Checked during triage.", show_out)

            # bookmark
            code, _ = self._run_cli(["bookmark", "add", "finding", first_fid, "Flagged item", "--case-id", cid], home)
            self.assertEqual(code, 0)
            code, bm_out = self._run_cli(["bookmark", "list", "--case-id", cid], home)
            self.assertIn(first_fid, bm_out)


if __name__ == "__main__":
    unittest.main()
