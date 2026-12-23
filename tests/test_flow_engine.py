"""Unit tests for bidirectional flow reconstruction and TCP state progression."""

from __future__ import annotations

import unittest

from src.analysis.flow_engine import FlowEngine, make_canonical_key, make_flow_id
from src.models import TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, PacketRecord


def _tcp(num: int, ts: float, src: str, sp: int, dst: str, dp: int, flags: int, length: int = 60) -> PacketRecord:
    return PacketRecord(
        packet_number=num,
        timestamp=ts,
        length=length,
        wire_length=length,
        src_ip=src,
        dst_ip=dst,
        src_port=sp,
        dst_port=dp,
        protocol="TCP",
        l4_protocol="TCP",
        tcp_flags=flags,
    )


class TestFlowEngine(unittest.TestCase):
    def test_canonical_flow_id_is_direction_independent(self) -> None:
        k1 = make_canonical_key("TCP", "192.168.1.10", 50000, "10.0.0.5", 443)
        k2 = make_canonical_key("TCP", "10.0.0.5", 443, "192.168.1.10", 50000)
        self.assertEqual(k1, k2)
        self.assertEqual(make_flow_id(k1, 0), make_flow_id(k2, 0))
        self.assertNotEqual(make_flow_id(k1, 0), make_flow_id(k1, 1))

    def test_bidirectional_tcp_lifecycle_and_counters(self) -> None:
        eng = FlowEngine()
        eng.process_packet(_tcp(1, 100.0, "10.0.0.1", 50001, "10.0.0.2", 443, TCP_SYN, 66))
        eng.process_packet(_tcp(2, 100.02, "10.0.0.2", 443, "10.0.0.1", 50001, TCP_SYN | TCP_ACK, 66))
        eng.process_packet(_tcp(3, 100.03, "10.0.0.1", 50001, "10.0.0.2", 443, TCP_ACK, 54))
        eng.process_packet(_tcp(4, 100.10, "10.0.0.1", 50001, "10.0.0.2", 443, TCP_PSH | TCP_ACK, 200))
        eng.process_packet(_tcp(5, 100.20, "10.0.0.2", 443, "10.0.0.1", 50001, TCP_PSH | TCP_ACK, 500))
        eng.process_packet(_tcp(6, 100.50, "10.0.0.1", 50001, "10.0.0.2", 443, TCP_FIN | TCP_ACK, 54))
        eng.process_packet(_tcp(7, 100.52, "10.0.0.2", 443, "10.0.0.1", 50001, TCP_FIN | TCP_ACK, 54))
        flows = eng.finalize()
        self.assertEqual(len(flows), 1)
        f = flows[0]
        self.assertEqual(f.packets_fwd, 4)
        self.assertEqual(f.packets_rev, 3)
        self.assertEqual(f.bytes_fwd, 66 + 54 + 200 + 54)
        self.assertEqual(f.bytes_rev, 66 + 500 + 54)
        self.assertAlmostEqual(f.duration_seconds, 0.52, places=3)
        self.assertTrue(f.terminated)
        self.assertEqual(f.termination_reason, "FIN_BOTH")
        self.assertFalse(f.unanswered_attempt)
        self.assertIn("SYN_SENT", f.state_progression)
        self.assertIn("ESTABLISHED", f.state_progression)
        self.assertIn("CLOSED_FIN", f.state_progression)

    def test_unanswered_syn_and_rst_rollover(self) -> None:
        eng = FlowEngine()
        eng.process_packet(_tcp(1, 10.0, "192.168.1.5", 40000, "10.0.0.9", 8080, TCP_SYN))
        # Second session on same tuple after RST rollover
        eng.process_packet(_tcp(2, 20.0, "192.168.1.5", 40001, "10.0.0.9", 80, TCP_SYN))
        eng.process_packet(_tcp(3, 20.01, "10.0.0.9", 80, "192.168.1.5", 40001, TCP_RST | TCP_ACK))
        eng.process_packet(_tcp(4, 21.0, "192.168.1.5", 40001, "10.0.0.9", 80, TCP_SYN))
        flows = eng.finalize()
        self.assertEqual(len(flows), 3)
        self.assertTrue(flows[0].unanswered_attempt)
        self.assertTrue(flows[0].syn_only)
        self.assertTrue(flows[1].terminated)
        self.assertEqual(flows[1].termination_reason, "RST")
        self.assertEqual(flows[2].session_index, 1)
        self.assertNotEqual(flows[1].flow_id, flows[2].flow_id)

    def test_idle_timeout_splits_session(self) -> None:
        eng = FlowEngine(idle_timeout_sec=30.0)
        eng.process_packet(_tcp(1, 10.0, "10.0.0.1", 5000, "10.0.0.2", 443, TCP_SYN))
        eng.process_packet(_tcp(2, 100.0, "10.0.0.1", 5000, "10.0.0.2", 443, TCP_SYN))
        flows = eng.finalize()
        self.assertEqual(len(flows), 2)
        self.assertNotEqual(flows[0].flow_id, flows[1].flow_id)

    def test_packet_refs_are_bounded(self) -> None:
        eng = FlowEngine(max_packet_refs_per_flow=25)
        for i in range(1, 101):
            eng.process_packet(_tcp(i, 1.0 + i * 0.01, "10.0.0.1", 5000, "10.0.0.2", 443, TCP_ACK))
        flows = eng.finalize()
        self.assertEqual(len(flows[0].packet_numbers), 25)
        self.assertTrue(flows[0].packet_refs_capped)
        self.assertEqual(flows[0].total_packets, 100)


if __name__ == "__main__":
    unittest.main()
