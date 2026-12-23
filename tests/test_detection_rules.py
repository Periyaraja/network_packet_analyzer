"""Unit tests for all 9 explainable detection rules and metadata documentation."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from src.analysis.pipeline import analyze_pcap
from src.config.profiles import resolve_profile
from src.detection.engine import list_rule_specs
from tests.pcap_factory import (
    generate_baseline_pcap,
    generate_incident_pcap,
    make_tcp_handshake_frames,
    write_pcap,
)


class TestDetectionRules(unittest.TestCase):
    def test_all_nine_rules_are_self_documented(self) -> None:
        specs = list_rule_specs()
        self.assertEqual(len(specs), 9)
        for s in specs:
            self.assertTrue(s.logic)
            self.assertTrue(s.required_observations)
            self.assertTrue(s.threshold_keys)
            self.assertTrue(s.evidence_fields)
            self.assertTrue(s.limitations)
            self.assertTrue(s.false_positives)

    def test_incident_triggers_expected_rules_with_four_part_structure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pcap = generate_incident_pcap(Path(tmp) / "incident.pcap")
            res = analyze_pcap(
                pcap,
                profile=resolve_profile("deep-investigation"),
                backend_pref="basic",
                manual_labels={"192.168.1.10": {"label": "My Laptop", "category": "host", "notes": ""}},
            )
            rule_ids = {f.rule_id for f in res.findings}
            for expected in (
                "SYN_SCAN",
                "HORIZONTAL_SCAN",
                "DNS_ANOMALY",
                "DNS_QUERY_FREQUENCY",
                "REPEATED_CONNECTION",
                "BEACON_LIKE",
                "UNUSUAL_DESTINATION",
                "TRAFFIC_ASYMMETRY",
            ):
                self.assertIn(expected, rule_ids, f"Missing expected rule {expected}; got {rule_ids}")

            for f in res.findings:
                self.assertTrue(f.observation)
                self.assertTrue(f.inference)
                self.assertTrue(f.alternative_explanation)
                self.assertTrue(f.unknown)
                self.assertTrue(f.limitations)
                self.assertTrue(f.false_positive_notes)
                # Ensure no over-claim keywords asserting confirmed compromise/malware
                combined = f"{f.title} {f.observation} {f.inference}".lower()
                self.assertNotIn("confirmed malware", combined)
                self.assertNotIn("compromised host", combined)

    def test_long_lived_connection_rule(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            frames = make_tcp_handshake_frames(
                1_700_000_000.0,
                "192.168.1.10",
                "198.51.100.10",
                55000,
                22,
                payload_bytes=50,
                duration=750.0,
            )
            pcap = write_pcap(Path(tmp) / "long.pcap", frames)
            profile = resolve_profile("deep-investigation")
            profile.thresholds.flow_idle_timeout_sec = 900.0
            res = analyze_pcap(pcap, profile=profile, backend_pref="basic")
            self.assertIn("LONG_LIVED_CONNECTION", {f.rule_id for f in res.findings})

    def test_baseline_produces_no_high_severity_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pcap = generate_baseline_pcap(Path(tmp) / "baseline.pcap")
            res = analyze_pcap(pcap, profile=resolve_profile("baseline-comparison"), backend_pref="basic")
            high_or_med = [f for f in res.findings if f.severity in ("high", "medium")]
            self.assertEqual(high_or_med, [])


if __name__ == "__main__":
    unittest.main()
