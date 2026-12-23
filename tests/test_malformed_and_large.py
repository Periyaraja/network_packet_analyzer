"""Tests for malformed captures, truncated PCAPs, and large capture streaming."""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from src.analysis.pipeline import analyze_pcap
from tests.pcap_factory import build_ipv4_tcp, write_pcap
from src.models import TCP_ACK


class TestMalformedAndLarge(unittest.TestCase):
    def test_empty_and_invalid_magic_raise_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty.pcap"
            empty.write_bytes(b"")
            with self.assertRaises(ValueError):
                analyze_pcap(empty, backend_pref="basic")

            bad = Path(tmp) / "bad.pcap"
            bad.write_bytes(b"NOT_A_PCAP_FILE_DATA")
            with self.assertRaises(ValueError):
                analyze_pcap(bad, backend_pref="basic")

    def test_truncated_packet_body_and_snaplen_are_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            good_frame = build_ipv4_tcp("192.168.1.10", "10.0.0.2", 50000, 443, TCP_ACK, b"X" * 100)
            p = write_pcap(Path(tmp) / "trunc.pcap", [(1_700_000_000.0, good_frame, len(good_frame) + 500)])
            # Append a truncated record header at EOF
            with open(p, "ab") as fh:
                fh.write(struct.pack("<II", 1_700_000_001, 0))
            res = analyze_pcap(p, backend_pref="basic")
            self.assertEqual(res.metadata.ip_packet_count, 1)
            self.assertEqual(res.metadata.truncated_packets, 1)
            self.assertGreaterEqual(res.metadata.malformed_count, 1)

    def test_large_capture_streaming_handles_5000_packets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            frames = []
            for i in range(5000):
                src = "192.168.1.10" if i % 2 == 0 else "10.0.0.2"
                dst = "10.0.0.2" if i % 2 == 0 else "192.168.1.10"
                sp = 50000 + (i // 50) % 20 if i % 2 == 0 else 443
                dp = 443 if i % 2 == 0 else 50000 + (i // 50) % 20
                frames.append((1_700_000_000.0 + i * 0.01, build_ipv4_tcp(src, dst, sp, dp, TCP_ACK, b"Z" * 32), None))
            p = write_pcap(Path(tmp) / "large.pcap", frames)
            res = analyze_pcap(p, backend_pref="basic", max_packets=0)
            self.assertEqual(res.metadata.ip_packet_count, 5000)
            self.assertGreaterEqual(len(res.flows), 1)
            for f in res.flows:
                self.assertLessEqual(len(f.packet_numbers), 200)


if __name__ == "__main__":
    unittest.main()
