"""Tests for the signature Network Behaviour Casebook comparison engine."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from src.analysis.behaviour_compare import compare_analyses, compare_pcaps
from src.analysis.pipeline import analyze_pcap
from src.config.profiles import resolve_profile
from tests.pcap_factory import (
    build_ipv4_tcp,
    generate_baseline_pcap,
    generate_incident_pcap,
    write_pcap,
)
from src.models import TCP_SYN


class TestBehaviourComparison(unittest.TestCase):
    def test_identical_captures_yield_zero_diffs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p1 = generate_baseline_pcap(Path(tmp) / "base1.pcap")
            p2 = generate_baseline_pcap(Path(tmp) / "base2.pcap")
            comp, _b, _i = compare_pcaps(p1, p2, backend_pref="basic")
            self.assertTrue(comp.compatible)
            self.assertEqual(len(comp.diffs), 0)

    def test_detects_all_key_behavioural_dimensions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = generate_baseline_pcap(Path(tmp) / "baseline.pcap")
            inc = generate_incident_pcap(Path(tmp) / "incident.pcap")
            comp, _b, _i = compare_pcaps(base, inc, backend_pref="basic")
            self.assertTrue(comp.compatible)
            cats = {d.category for d in comp.diffs}
            for expected in (
                "new_endpoints",
                "new_destination_ports",
                "protocol_distribution",
                "communication_frequency",
                "inbound_outbound_pattern",
                "new_dns_domains",
                "dns_response_behaviour",
                "repeated_patterns",
                "traffic_volume",
            ):
                self.assertIn(expected, cats, f"Missing diff category {expected}; got {cats}")

            for d in comp.diffs:
                self.assertTrue(d.baseline_observation)
                self.assertTrue(d.investigation_observation)
                self.assertTrue(d.measured_difference)
                self.assertTrue(d.observation)
                self.assertTrue(d.inference)
                self.assertTrue(d.alternative_explanation)
                self.assertTrue(d.unknown)
                self.assertIn(d.confidence, ("low", "medium", "high"))

    def test_safeguards_warn_on_low_volume_and_duration_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            short = write_pcap(
                Path(tmp) / "short.pcap",
                [
                    (1_700_000_000.0, build_ipv4_tcp("192.168.1.10", "10.0.0.2", 50000, 80, TCP_SYN), None),
                    (1_700_000_001.0, build_ipv4_tcp("192.168.1.10", "10.0.0.2", 50001, 80, TCP_SYN), None),
                ],
            )
            long_p = generate_baseline_pcap(Path(tmp) / "long.pcap")
            comp, _b, _i = compare_pcaps(short, long_p, backend_pref="basic")
            statuses = {s.name: s.status for s in comp.safeguards}
            self.assertEqual(statuses["packet_volume"], "warning")
            self.assertEqual(statuses["duration_ratio"], "warning")
            self.assertIn(comp.summary_stats["confidence_cap"], ("low", "medium"))

    def test_safeguard_marks_backend_mismatch_incompatible(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = generate_baseline_pcap(Path(tmp) / "base.pcap")
            a = analyze_pcap(p, profile=resolve_profile("baseline-comparison"), backend_pref="basic")
            b = analyze_pcap(p, profile=resolve_profile("baseline-comparison"), backend_pref="basic")
            b.metadata.backend_name = "tshark"
            comp = compare_analyses(a, b)
            self.assertFalse(comp.compatible)


if __name__ == "__main__":
    unittest.main()
